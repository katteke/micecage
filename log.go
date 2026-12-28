package main

// The use log: one JSON line per unlock, change and use (allowed or
// refused), never a value. Each line carries the SHA-256 of the line before
// it, so a line changed, removed or cut off is found by `micecage log` and
// stops every use until the owner rotates the log. The file is the broker
// account's (0600): a caller's account cannot write it.
//
// While the broker runs it keeps the head, the count and the file as it
// left it in memory, and checks them before each use: an edit, a cut at a
// line boundary or a deleted log is found then, not only at the next start
// (finding M2). Across a restart, the anchors it wrote to the journal hold
// it: a log behind its last anchor is refused at the start (journal.go).

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

type logEntry struct {
	Seq    uint64 `json:"seq"`
	Time   string `json:"t"`
	UID    uint32 `json:"uid"`
	User   string `json:"user,omitempty"`
	PID    int32  `json:"pid,omitempty"`
	Exe    string `json:"exe,omitempty"`
	Op     string `json:"op"`
	Name   string `json:"name,omitempty"`
	Use    string `json:"use,omitempty"`
	Target string `json:"target,omitempty"`
	OK     bool   `json:"ok"`
	Why    string `json:"why,omitempty"`
	Prev   string `json:"prev"`

	logged bool // written already (the broker writes one line per request)
}

// maxLogLine is longer than any line micecage writes (its fields are
// capped); a longer line is a problem the owner sees, never a reason the
// broker cannot start (finding H3).
const maxLogLine = 64 << 10

func genesis() [32]byte { return sha256.Sum256([]byte("micecage log v1")) }

// fileStamp is the log file as micecage last left it.
type fileStamp struct {
	exists       bool
	dev, ino     uint64
	size         int64
	mtime, ctime syscall.Timespec
}

func stampOf(info os.FileInfo) fileStamp {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileStamp{exists: true, size: info.Size()}
	}
	return fileStamp{exists: true, dev: st.Dev, ino: st.Ino, size: st.Size, mtime: st.Mtim, ctime: st.Ctim}
}

type auditLog struct {
	mu   sync.Mutex
	path string
	last [32]byte
	seq  uint64
	ok   bool
	why  string
	seen fileStamp
	// onAppend hears each new head (l.mu held): the broker anchors it in
	// the journal.
	onAppend func(seq uint64, head [32]byte)
}

// readLogLine reads one line of at most maxLogLine bytes; a longer one is
// skipped to its end and reported as too long.
func readLogLine(r *bufio.Reader) (line []byte, tooLong bool, err error) {
	line, err = r.ReadSlice('\n')
	for errors.Is(err, bufio.ErrBufferFull) {
		tooLong = true
		_, err = r.ReadSlice('\n')
	}
	if tooLong {
		return nil, true, err
	}
	return line, false, err
}

// verifyLog walks the chain: the head's hash, the count, and the first
// problem if there is one; at > 0 also asks for the head after entry at
// (genesis when the log is shorter). A broken chain is a problem, never an
// error, so the broker starts and the owner sees it.
func verifyLog(path string, at uint64) (last [32]byte, seq uint64, headAt [32]byte, problem string, err error) {
	last, headAt = genesis(), genesis()
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return last, 0, headAt, "", nil
	}
	if err != nil {
		return last, 0, headAt, "", err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, maxLogLine)
	for {
		line, tooLong, rerr := readLogLine(r)
		if tooLong {
			return last, seq, headAt, fmt.Sprintf("entry %d is longer than %d KiB: not a line micecage writes", seq+1, maxLogLine>>10), nil
		}
		if len(line) > 0 {
			if line[len(line)-1] != '\n' {
				return last, seq, headAt, fmt.Sprintf("entry %d is cut off (no line end)", seq+1), nil
			}
			line = line[:len(line)-1]
			if len(bytes.TrimSpace(line)) == 0 {
				return last, seq, headAt, fmt.Sprintf("an empty line after entry %d", seq), nil
			}
			var e logEntry
			if err := json.Unmarshal(line, &e); err != nil {
				return last, seq, headAt, fmt.Sprintf("entry %d is not a log line", seq+1), nil
			}
			if e.Seq != seq+1 || e.Prev != hex.EncodeToString(last[:]) {
				return last, seq, headAt, fmt.Sprintf("entry %d does not follow entry %d (changed, removed or reordered)", seq+1, seq), nil
			}
			last = sha256.Sum256(line)
			seq = e.Seq
			if seq == at {
				headAt = last
			}
		}
		if errors.Is(rerr, io.EOF) {
			return last, seq, headAt, "", nil
		}
		if rerr != nil {
			return last, seq, headAt, "", rerr
		}
	}
}

func openLog(path string) (*auditLog, error) {
	last, seq, _, problem, err := verifyLog(path, 0)
	if err != nil {
		return nil, err
	}
	l := &auditLog{path: path, last: last, seq: seq, ok: problem == "", why: problem}
	if info, err := os.Lstat(path); err == nil {
		l.seen = stampOf(info)
	}
	return l, nil
}

// state is whether the log is whole, and why not; it checks the file
// against what micecage left first.
func (l *auditLog) state() (bool, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checkLocked()
	return l.ok, l.why
}

// checkLocked compares the file with what micecage last left; when it
// differs, the chain is walked again and must end at the head and count
// micecage holds in memory (l.mu held).
func (l *auditLog) checkLocked() {
	var now fileStamp
	info, err := os.Lstat(l.path)
	switch {
	case err == nil && !info.Mode().IsRegular():
		l.broken("the log is no longer a plain file")
		return
	case err == nil:
		now = stampOf(info)
	case !errors.Is(err, os.ErrNotExist):
		l.broken("the log cannot be read: " + err.Error())
		return
	}
	if now == l.seen {
		return
	}
	l.seen = now
	last, seq, _, problem, err := verifyLog(l.path, 0)
	switch {
	case err != nil:
		l.broken("the log cannot be read: " + err.Error())
	case problem != "":
		l.broken("while micecage ran: " + problem)
	case !now.exists && l.seq > 0:
		l.broken(fmt.Sprintf("while micecage ran: the log is gone (micecage had written %d entries)", l.seq))
	case seq < l.seq:
		l.broken(fmt.Sprintf("while micecage ran: the log has %d entries, micecage had written %d (cut)", seq, l.seq))
	case seq != l.seq || last != l.last:
		l.broken("while micecage ran: the log holds lines micecage did not write")
	}
}

// markBroken stops every use until the owner looks (the start's anchor
// check).
func (l *auditLog) markBroken(why string) {
	l.mu.Lock()
	l.broken(why)
	l.mu.Unlock()
}

func (l *auditLog) broken(why string) {
	if l.ok {
		l.ok, l.why = false, why
	}
}

// capText keeps s under n bytes, cut at a character boundary, so a caller's
// field never makes a log line too long to read back (finding H3).
func capText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...(cut)"
}

// append writes one entry and syncs it; an entry that cannot be written
// means the use it records does not happen.
func (l *auditLog) append(e logEntry, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.appendLocked(e, now)
}

func (l *auditLog) appendLocked(e logEntry, now time.Time) error {
	l.checkLocked()
	e.User, e.Exe, e.Op = capText(e.User, 64), capText(e.Exe, 256), capText(e.Op, 32)
	e.Name, e.Use = capText(e.Name, 160), capText(e.Use, 16)
	e.Target, e.Why = capText(e.Target, 1024), capText(e.Why, 1024)
	e.Seq = l.seq + 1
	e.Time = now.UTC().Format(time.RFC3339)
	e.Prev = hex.EncodeToString(l.last[:])
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	info, serr := f.Stat()
	if err := f.Close(); err != nil {
		return err
	}
	want := int64(len(line) + 1)
	if l.seen.exists {
		want += l.seen.size
	}
	if serr != nil || info.Size() != want {
		// Someone else wrote to the file between micecage's last look and
		// this line.
		l.broken("while micecage ran: another writer added to the log")
	}
	if serr == nil {
		l.seen = stampOf(info)
	}
	l.last = sha256.Sum256(line)
	l.seq = e.Seq
	// The chain shows a changed or missing line before the newest one; the
	// newest line itself, or a cut tail across a restart, only against a
	// head kept where the broker's account cannot write: the journal's
	// anchors (journal.go).
	if l.onAppend != nil {
		l.onAppend(l.seq, l.last)
	}
	return nil
}

// head is the count and the newest head.
func (l *auditLog) head() (uint64, [32]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.last
}

// view is the last n entries (all when n <= 0), the count and the chain's
// state, read in one go with appends held.
func (l *auditLog) view(n int) ([]logEntry, uint64, string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checkLocked()
	_, seq, _, problem, err := verifyLog(l.path, 0)
	if err != nil {
		return nil, 0, "", err
	}
	if problem == "" && !l.ok {
		problem = l.why
	}
	entries, err := l.tailLocked(n)
	return entries, seq, problem, err
}

func (l *auditLog) tailLocked(n int) ([]logEntry, error) {
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []logEntry
	r := bufio.NewReaderSize(f, maxLogLine)
	for {
		line, tooLong, rerr := readLogLine(r)
		var e logEntry
		if !tooLong && json.Unmarshal(bytes.TrimSpace(line), &e) == nil {
			out = append(out, e)
			if n > 0 && len(out) > 2*n {
				out = append(out[:0], out[len(out)-n:]...)
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				return nil, rerr
			}
			break
		}
	}
	if n > 0 && len(out) > n {
		out = out[len(out)-n:]
	}
	return out, nil
}

// rotate sets the log aside (never deleted, never over another set-aside
// log) and starts a new chain whose first line names the old head.
func (l *auditLog) rotate(now time.Time, by logEntry) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	aside := ""
	if _, err := os.Stat(l.path); err == nil {
		if aside, err = setAside(l.path, ".set-aside", now); err != nil {
			return "", err
		}
	}
	old := hex.EncodeToString(l.last[:])
	l.last, l.seq, l.ok, l.why, l.seen = genesis(), 0, true, "", fileStamp{}
	by.Op, by.OK = "log-rotate", true
	by.Target = "the old log set aside as " + aside + ", its last good head " + old
	return aside, l.appendLocked(by, now)
}
