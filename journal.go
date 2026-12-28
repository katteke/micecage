package main

// The journal: what micecage says where its own account cannot rewrite it.
// Run by systemd, each entry goes to the journal with its native protocol,
// so it carries fields a reader matches exactly (MICECAGE_EVENT=anchor),
// next to the ones journald adds itself and no process can forge
// (_SYSTEMD_UNIT, _UID, _PID). Run by hand, the message goes to stderr.
//
// Every entry has MESSAGE, PRIORITY (syslog's: 2 critical, 3 error,
// 4 warning, 6 info), SYSLOG_IDENTIFIER=micecage, MICECAGE_EVENT and
// MICECAGE_STORE (the store's folder). The events and their own fields:
//
//	anchor            MICECAGE_LOG_SEQ, MICECAGE_LOG_HEAD, MICECAGE_STORE_COUNTER,
//	                  MICECAGE_REASON (start, log, change, rotate, accept, day, stop)
//	started           the same three as found at start, MICECAGE_ANCHOR (what the check found)
//	rollback          PRIORITY=2: the store or the log is older than its last anchor;
//	                  MICECAGE_PROBLEM
//	anchor-unchecked  PRIORITY=3: no anchor to check against; MICECAGE_PROBLEM
//	rollback-accepted PRIORITY=4: the owner took the store and log as they are
//	wrong-passphrase  PRIORITY=4: MICECAGE_CALLER_UID, MICECAGE_CALLER_USER,
//	                  MICECAGE_CALLER_PID, MICECAGE_OP, MICECAGE_IN_A_ROW,
//	                  MICECAGE_NEXT_TRY_SECONDS
//	unlocked          MICECAGE_CALLER_UID, MICECAGE_UNTIL
//	locked            MICECAGE_BY (the owner, a signal, the time)
//	problem           PRIORITY=3: something the owner should look at
//	stopped

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type jfield struct{ key, value string }

func jf(key string, value any) jfield { return jfield{key, fmt.Sprint(value)} }

// journalSink receives every entry (a variable: the tests keep their own
// journal and never write to the system's).
var journalSink = sendJournal

var journalSocket = "/run/systemd/journal/socket"

// sendJournal writes one entry with the journal's native protocol when
// systemd runs micecage, else the message and its fields to stderr. Every
// value is one line of plain text (printable), so an entry is never more
// than it says.
func sendJournal(fields []jfield) {
	if os.Getenv("INVOCATION_ID") != "" {
		var b bytes.Buffer
		for _, f := range fields {
			b.WriteString(f.key)
			b.WriteByte('=')
			b.WriteString(printable(f.value))
			b.WriteByte('\n')
		}
		conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: journalSocket, Net: "unixgram"})
		if err == nil {
			_, err = conn.Write(b.Bytes())
			conn.Close()
			if err == nil {
				return
			}
		}
	}
	var prefix, message string
	var rest []string
	for _, f := range fields {
		switch f.key {
		case "MESSAGE":
			message = printable(f.value)
		case "PRIORITY":
			if os.Getenv("JOURNAL_STREAM") != "" {
				// systemd reads a <N> prefix on stderr as the priority.
				prefix = "<" + f.value + ">"
			}
		case "SYSLOG_IDENTIFIER":
		default:
			rest = append(rest, f.key+"="+printable(f.value))
		}
	}
	line := prefix + message
	if len(rest) > 0 {
		line += " (" + strings.Join(rest, " ") + ")"
	}
	os.Stderr.WriteString(line + "\n")
}

// journal writes one entry for this broker's store.
func (b *broker) journal(priority int, event, message string, fields ...jfield) {
	all := append([]jfield{
		{"MESSAGE", message},
		jf("PRIORITY", priority),
		{"SYSLOG_IDENTIFIER", "micecage"},
		{"MICECAGE_EVENT", event},
		{"MICECAGE_STORE", b.store.dir},
	}, fields...)
	journalSink(all)
}

// anchor is what micecage last wrote to the journal about its store: the
// use log's count and head, and the store's counter. A store or log put
// back while micecage was stopped is behind it.
type anchor struct {
	Seq     uint64
	Head    [32]byte
	Counter uint64
}

// errNoService: micecage runs by hand, not as a systemd service, so there
// is no journal of its own to read anchors from.
var errNoService = errors.New("micecage does not run as a systemd service")

// readAnchor finds the newest anchor of a store in the journal (nil, nil
// when the journal holds none); a variable so the tests read their own
// journal.
var readAnchor = journalAnchor

// journalctlDirs are where micecage looks for journalctl: system folders,
// a program root owns, never one from PATH (as for age).
var journalctlDirs = []string{"/usr/bin", "/bin"}

// serviceUnit is the systemd unit micecage runs in, from its cgroup, and
// whether it is a user's unit (systemd-run --user, a test run) rather than
// a system one.
func serviceUnit() (unit string, user bool) {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		_, path, ok := strings.Cut(line, "::")
		if !ok {
			continue
		}
		base := filepath.Base(strings.TrimSpace(path))
		if strings.HasSuffix(base, ".service") {
			return base, strings.Contains(path, "/user@")
		}
	}
	return "", false
}

// journalAnchor asks journalctl for the newest anchor this store's unit
// wrote, matched on the fields journald adds itself (the unit, the uid), so
// no other program's entry is taken for one. micecage's account reads the
// system journal as a member of systemd-journal (deploy/micecage.sysusers).
func journalAnchor(store string) (*anchor, error) {
	unit, user := serviceUnit()
	if unit == "" {
		return nil, errNoService
	}
	jc, err := rootProgram(journalctlDirs, "journalctl")
	if err != nil {
		return nil, err
	}
	unitField := "_SYSTEMD_UNIT="
	if user {
		unitField = "_SYSTEMD_USER_UNIT="
	}
	cmd := exec.Command(jc, "--no-pager", "--quiet", "--output=json", "--lines=1",
		unitField+unit, "_UID="+strconv.Itoa(os.Getuid()), "MICECAGE_EVENT=anchor", "MICECAGE_STORE="+store)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("journalctl: %v %s", err, capText(strings.TrimSpace(errOut.String()), 200))
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, nil
	}
	return parseAnchor(out)
}

// parseAnchor reads one entry of journalctl's JSON output.
func parseAnchor(out []byte) (*anchor, error) {
	var e map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out), &e); err != nil {
		return nil, fmt.Errorf("journalctl's answer is not one JSON entry: %v", err)
	}
	str := func(k string) string { s, _ := e[k].(string); return s }
	var a anchor
	var err1, err2 error
	a.Seq, err1 = strconv.ParseUint(str("MICECAGE_LOG_SEQ"), 10, 64)
	a.Counter, err2 = strconv.ParseUint(str("MICECAGE_STORE_COUNTER"), 10, 64)
	head, err3 := hex.DecodeString(str("MICECAGE_LOG_HEAD"))
	if err1 != nil || err2 != nil || err3 != nil || len(head) != 32 {
		return nil, errors.New("the journal's last anchor is not one micecage writes")
	}
	copy(a.Head[:], head)
	return &a, nil
}

// rootProgram is the first NAME in dirs that root owns and only root can
// change, in a folder of the same kind.
func rootProgram(dirs []string, name string) (string, error) {
	for _, dir := range dirs {
		p := filepath.Join(dir, name)
		if rootOnly(p) && rootOnly(dir) {
			return p, nil
		}
	}
	return "", fmt.Errorf("no %s owned by root in %s", name, strings.Join(dirs, ", "))
}

// anchors is what micecage last anchored and what it will anchor next.
// Its times are the real clock's: they pace what goes to the journal.
type anchors struct {
	mu      sync.Mutex
	seq     uint64
	head    [32]byte
	counter uint64
	written time.Time
	pending bool
	// hold: a rollback waits for the owner, so nothing older than the last
	// anchor is anchored over it.
	hold bool
}

// checkAnchor holds the store and the log against the journal's last anchor
// (the rollback while micecage was stopped that M3 left to the journal's
// reader): a store whose counter is behind it, or a log shorter than it or
// with another entry where it points, is refused until the owner accepts it
// (unlock --accept-rollback). Then it anchors the store as it is.
func (b *broker) checkAnchor() {
	counter, cerr := b.store.counterFile()
	seq, head := b.log.head()
	a := &b.anchors
	a.seq, a.head, a.counter = seq, head, counter
	found, err := readAnchor(b.store.dir)
	var why []string
	switch {
	case errors.Is(err, errNoService):
		b.anchorState = "not checked: micecage runs by hand, not as a systemd service"
	case err != nil:
		b.anchorState = "not checked"
		b.anchorProblem = "the journal could not be read for micecage's last anchor (" + err.Error() + "): a store or log put back while micecage was stopped would not be found; micecage's account reads the journal as a member of systemd-journal (deploy/micecage.sysusers)"
	case found == nil && (counter > 1 || seq > 0):
		b.anchorState = "none"
		b.anchorProblem = "the journal holds no anchor for this store, though it has been used: the journal was emptied or not kept across a restart (a volatile journal), or the store came from another system; a store or log put back while micecage was stopped could not be checked this time"
	case found == nil:
		b.anchorState = "first start"
	default:
		b.anchorState = "checked"
		b.store.anchored = found.Counter
		b.store.saw(found.Counter)
		a.counter = max(counter, found.Counter)
		if cerr != nil {
			why = append(why, "the store's counter file is gone")
		} else if counter < found.Counter {
			why = append(why, fmt.Sprintf("the store's counter is %d, its last anchor says %d", counter, found.Counter))
		}
		_, lseq, headAt, _, lerr := verifyLog(b.log.path, found.Seq)
		switch {
		case lerr != nil:
			why = append(why, "the log could not be read to check its last anchor ("+lerr.Error()+")")
			b.logBehind = true
		case lseq < found.Seq:
			why = append(why, fmt.Sprintf("the log has %d entries, its last anchor says %d (cut or put back)", lseq, found.Seq))
			b.logBehind = true
		case headAt != found.Head:
			why = append(why, fmt.Sprintf("the log's entry %d is not the one its last anchor names (replaced)", found.Seq))
			b.logBehind = true
		}
	}
	if len(why) > 0 {
		b.anchorState = "rollback"
		b.rollback = "micecage's store or log is older than its last anchor in the journal, as if put back while micecage was stopped: " + strings.Join(why, "; ")
		a.hold = true
		if b.logBehind {
			b.log.markBroken("older than its last anchor in the journal (" + strings.Join(why, "; ") + ")")
		}
	}
	b.journal(6, "started", fmt.Sprintf("micecage started: log seq=%d head=%s, store counter=%d; anchor %s", seq, hex.EncodeToString(head[:]), counter, b.anchorState),
		jf("MICECAGE_LOG_SEQ", seq), jf("MICECAGE_LOG_HEAD", hex.EncodeToString(head[:])), jf("MICECAGE_STORE_COUNTER", counter), jf("MICECAGE_ANCHOR", b.anchorState))
	switch {
	case b.rollback != "":
		b.journal(2, "rollback", b.rollback+": nothing is served until the owner runs micecage unlock --accept-rollback", jf("MICECAGE_PROBLEM", b.rollback))
	case b.anchorProblem != "":
		b.journal(3, "anchor-unchecked", "micecage: "+b.anchorProblem, jf("MICECAGE_PROBLEM", b.anchorProblem))
	}
	b.anchorNow("start")
}

// noteHead hears each new head of the log (its lock held): anchored at
// once when the last anchor is a second old or more, else by the timer, so
// the journal gets at most one anchor a second however fast the log grows.
func (b *broker) noteHead(seq uint64, head [32]byte) {
	a := &b.anchors
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seq, a.head, a.pending = seq, head, true
	if now := time.Now(); now.Sub(a.written) >= anchorEvery {
		b.writeAnchorLocked("log", now)
	}
}

// noteCounter hears each counter the store writes: anchored at once.
func (b *broker) noteCounter(n uint64) {
	a := &b.anchors
	a.mu.Lock()
	defer a.mu.Unlock()
	a.counter = n
	b.writeAnchorLocked("change", time.Now())
}

func (b *broker) anchorNow(reason string) {
	b.anchors.mu.Lock()
	defer b.anchors.mu.Unlock()
	b.writeAnchorLocked(reason, time.Now())
}

// anchorTick writes a pending anchor whose second is up, and one a day.
func (b *broker) anchorTick(now time.Time) {
	a := &b.anchors
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.pending && now.Sub(a.written) >= anchorEvery:
		b.writeAnchorLocked("log", now)
	case now.Sub(a.written) >= anchorDaily:
		b.writeAnchorLocked("day", now)
	}
}

// releaseAnchors ends a hold (the owner accepted) and anchors at once.
func (b *broker) releaseAnchors() {
	b.anchors.mu.Lock()
	defer b.anchors.mu.Unlock()
	b.anchors.hold = false
	b.writeAnchorLocked("accept", time.Now())
}

func (b *broker) writeAnchorLocked(reason string, now time.Time) {
	a := &b.anchors
	if a.hold {
		return
	}
	a.written, a.pending = now, false
	head := hex.EncodeToString(a.head[:])
	b.journal(6, "anchor", fmt.Sprintf("micecage anchor: log seq=%d head=%s, store counter=%d (%s)", a.seq, head, a.counter, reason),
		jf("MICECAGE_LOG_SEQ", a.seq), jf("MICECAGE_LOG_HEAD", head), jf("MICECAGE_STORE_COUNTER", a.counter), jf("MICECAGE_REASON", reason))
}
