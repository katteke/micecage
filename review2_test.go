package main

// One test per finding of the two independent re-reviews of 339c220 and per
// limit the owner asked to be built (docs/threat-model.md, "The re-reviews
// of 2026-11-13"). Where a reviewer wrote a proof of concept, it is reused
// here; each test failed on 339c220.

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// N2 (both reviews): eight connections of one account asking for 4 MiB of
// control bytes each and not reading the answers took the broker to about
// 750 MiB (JSON writes a control byte as \u0001, six bytes; replies were
// built whole and held), and two accounts past the unit's MemoryMax. Now
// the body goes base64-encoded as it is written, at most four web requests
// run at once (three per account), and the heap stays small with two
// accounts' sixteen connections.
func TestAnHTTPCallerCannotRunTheBrokerOutOfMemory(t *testing.T) {
	h := newHarness(t)
	old := slotWait
	slotWait = 30 * time.Second // the race detector is slow; nobody is refused here
	defer func() { slotWait = old }()
	big := bytes.Repeat([]byte{1}, maxBody)
	h.route("/api/big", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.Write(big)
	})
	h.unlock()
	h.put(h.token(h.me, "other"))
	runtime.GC()
	var peak atomic.Uint64
	var mostInAll, mostOfOne atomic.Int64
	stop, sampled := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			select {
			case <-stop:
				return
			default:
			}
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
			if n := int64(len(h.b.httpSlots)); n > mostInAll.Load() {
				mostInAll.Store(n)
			}
			h.b.connMu.Lock()
			for _, mine := range h.b.httpMine {
				if n := int64(len(mine)); n > mostOfOne.Load() {
					mostOfOne.Store(n)
				}
			}
			h.b.connMu.Unlock()
			time.Sleep(5 * time.Millisecond)
		}
	}()
	line, _ := encodeRequest(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/big"})
	inProgress := func(uid uint32) int {
		h.b.connMu.Lock()
		defer h.b.connMu.Unlock()
		return h.b.conns[uid]
	}
	sizes := make(chan int64, 2*maxConnsPerUID)
	var wg sync.WaitGroup
	for _, uid := range []uint32{myUID, 4711} {
		if uid != myUID {
			defer h.as(uid, "other")()
		}
		for range maxConnsPerUID {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, err := net.Dial("unix", h.sock)
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				c.Write(line)
				time.Sleep(time.Second) // the answers wait in the broker, unread
				n, _ := io.Copy(io.Discard, c)
				sizes <- n
			}()
		}
		for deadline := time.Now().Add(5 * time.Second); inProgress(uid) < maxConnsPerUID && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
	}
	wg.Wait()
	close(stop)
	<-sampled
	close(sizes)
	full := int64(base64.StdEncoding.EncodedLen(maxBody))
	for n := range sizes {
		if n < full {
			t.Errorf("an answer of %d bytes, not the whole body (%d in base64)", n, full)
		}
	}
	p := peak.Load()
	t.Logf("the heap peaked at %d MiB for %d answers of 4 MiB control bytes; web requests at once: %d in all, %d of one account", p>>20, 2*maxConnsPerUID, mostInAll.Load(), mostOfOne.Load())
	if p > 128<<20 {
		t.Fatalf("the heap peaked at %d MiB", p>>20)
	}
	if mostInAll.Load() > maxHTTP || mostOfOne.Load() > maxHTTPPerUID {
		t.Fatalf("web requests at once: %d in all, %d of one account", mostInAll.Load(), mostOfOne.Load())
	}
}

// N2: web requests are limited in all and per account, so another account
// always has one.
func TestHTTPUsesAreLimitedAcrossCallers(t *testing.T) {
	h := newHarness(t)
	old := slotWait
	slotWait = 100 * time.Millisecond
	defer func() { slotWait = old }()
	var mine []func()
	for range maxHTTPPerUID {
		release, ok := h.b.httpSlot(1001)
		if !ok {
			t.Fatal("an account's own slots")
		}
		mine = append(mine, release)
	}
	if _, ok := h.b.httpSlot(1001); ok {
		t.Fatalf("more than %d for one account", maxHTTPPerUID)
	}
	if _, ok := h.b.httpSlot(1002); !ok {
		t.Fatal("another account found none")
	}
	if _, ok := h.b.httpSlot(1003); ok {
		t.Fatalf("more than %d in all", maxHTTP)
	}
	mine[0]()
	mine[0]() // a release frees one slot, once
	if _, ok := h.b.httpSlot(1003); !ok {
		t.Fatal("a released slot")
	}
	if _, ok := h.b.httpSlot(1004); ok {
		t.Fatal("a second release freed a second slot")
	}
}

// N3 (both reviews): Content-Encoding was read from its first line only:
// "identity" then "gzip" gave the gzipped echo back, and the caller
// gunzipped the token out of it.
func TestEveryContentEncodingIsChecked(t *testing.T) {
	h := newHarness(t)
	gz := func(w http.ResponseWriter, s string) {
		z := gzip.NewWriter(w)
		io.WriteString(z, s)
		z.Close()
	}
	h.route("/api/two-lines", func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Content-Encoding"] = []string{"identity", "gzip"}
		gz(w, "auth="+r.Header.Get("Authorization"))
	})
	h.route("/api/one-line", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "identity, gzip")
		gz(w, "auth="+r.Header.Get("Authorization"))
	})
	h.route("/api/plain", func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Content-Encoding"] = []string{"IDENTITY", " identity "}
		io.WriteString(w, "auth="+r.Header.Get("Authorization"))
	})
	h.unlock()
	h.put(h.token())
	for _, path := range []string{"/api/two-lines", "/api/one-line"} {
		raw, err := h.use(h.srv.URL+path, nil, nil)
		mustRefuse(t, err, "refused", "encoded")
		if len(raw) != 0 {
			t.Fatalf("%s: an answer came back: %.100s", path, raw)
		}
	}
	raw, err := h.use(h.srv.URL+"/api/plain", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if body := decodeAnswer(t, raw).Body; !bytes.Contains(body, []byte("[micecage:katteke/api]")) {
		t.Fatalf("identity on every line: %s", body)
	}
}

// N1 (review 2): eight idle connections from the owner's account (an agent
// sharing it) made the owner's lock and status fail "busy". Now a request
// is read before it counts, lock and status never count, and past the cap
// the oldest idle connection goes, not the newest.
func TestIdleConnectionsNeverKeepTheOwnersLockOut(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range maxConns + 16 {
		c, err := net.Dial("unix", h.sock)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(200 * time.Millisecond)
	if raw, err := h.call(request{Op: "status"}); err != nil || !bytes.Contains(raw, []byte(`"locked":false`)) {
		t.Fatalf("status behind %d idle connections: %s %v", len(held), raw, err)
	}
	if _, err := h.call(request{Op: "lock"}); err != nil {
		t.Fatalf("the owner's lock behind %d idle connections: %v", len(held), err)
	}
	if raw, _ := h.call(request{Op: "status"}); !bytes.Contains(raw, []byte(`"locked":true`)) {
		t.Fatalf("after the lock: %s", raw)
	}
	h.unlock()
	held[0].SetReadDeadline(time.Now().Add(2 * time.Second))
	if line, _ := io.ReadAll(held[0]); !bytes.Contains(line, []byte("dropped before its request came")) {
		t.Fatalf("the oldest idle connection: %q", line)
	}
}

// N1: root or systemd lock micecage without the socket (SIGUSR1), and the
// key is wiped.
func TestASignalLocksWithoutTheSocket(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	sigs := make(chan os.Signal, 1)
	stopped := make(chan struct{})
	go h.b.signals(sigs, func() { close(stopped) })
	sigs <- syscall.SIGUSR1
	deadline := time.Now().Add(2 * time.Second)
	for {
		h.b.mu.Lock()
		key := h.b.key
		h.b.mu.Unlock()
		if key == nil && len(tj.events(h.dir, "locked")) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("SIGUSR1 did not lock micecage")
		}
		time.Sleep(10 * time.Millisecond)
	}
	lines := h.logLines()
	if last := lines[len(lines)-1]; last.Op != "lock" || !last.OK || last.User != "signal" {
		t.Fatalf("the log: %+v", last)
	}
	if ev := tj.events(h.dir, "locked"); len(ev) == 0 || ev[len(ev)-1]["MICECAGE_BY"] != "a signal (SIGUSR1)" {
		t.Fatalf("the journal: %v", ev)
	}
	_, err := h.call(request{Op: "use", Name: "katteke/api", Use: "code"})
	mustRefuse(t, err, "locked", "locked")
	sigs <- syscall.SIGTERM
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("SIGTERM did not stop serving")
	}
}

// The owner's ask (2026-11-13): an agent sharing the owner's account must
// not lock the owner out with wrong passphrases. The delay doubled to an
// hour and blocked every change; now it is 30 seconds at most, lock never
// waits, and every wrong one is a log line and a journal entry with fields
// Attention can read.
func TestWrongPassphrasesKeepTheOwnerOutForSecondsOnly(t *testing.T) {
	h := newHarness(t)
	for i := range 20 {
		_, err := h.call(request{Op: "unlock", Passphrase: []byte("an agent's guess")})
		mustRefuse(t, err, "refused", "does not open")
		if i == 9 {
			if _, err := h.call(request{Op: "lock"}); err != nil {
				t.Fatalf("lock during the delay: %v", err)
			}
		}
		h.advance(time.Minute)
	}
	h.advance(-time.Minute)
	if w := h.b.passWait(h.now); w > maxPassDelay || maxPassDelay > 30*time.Second {
		t.Fatalf("after 20 wrong passphrases the owner waits %v", w)
	}
	_, err := h.call(request{Op: "unlock", Passphrase: []byte(testPass)})
	mustRefuse(t, err, "refused", "possible in 30s")
	h.advance(maxPassDelay)
	h.unlock()
	wrong := 0
	for _, e := range h.logLines() {
		if strings.Contains(e.Why, "does not open this keyring") {
			wrong++
		}
	}
	ev := tj.events(h.dir, "wrong-passphrase")
	if wrong != 20 || len(ev) != 20 {
		t.Fatalf("%d log lines, %d journal entries for 20 wrong passphrases", wrong, len(ev))
	}
	last := ev[len(ev)-1]
	for k, want := range map[string]string{
		"PRIORITY": "4", "MICECAGE_CALLER_UID": strconv.Itoa(os.Getuid()), "MICECAGE_OP": "unlock",
		"MICECAGE_IN_A_ROW": "20", "MICECAGE_NEXT_TRY_SECONDS": "30", "SYSLOG_IDENTIFIER": "micecage",
	} {
		if last[k] != want {
			t.Errorf("%s=%q, want %q", k, last[k], want)
		}
	}
}

// snapshot is every file of a store, to put back as a backup would.
func snapshot(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	snap := map[string][]byte{}
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			snap[p], _ = os.ReadFile(p)
		}
		return nil
	})
	return snap
}

func putBack(snap map[string][]byte) {
	for p, raw := range snap {
		os.WriteFile(p, raw, 0o600)
	}
}

// The owner's ask (2026-11-13) and M3's remainder: a store or log put back
// while micecage was stopped was taken at the next start; the journal
// held the old counter for a reader to compare. Now micecage reads its own
// last anchor at start and serves nothing until the owner accepts the
// store as it is, with the passphrase.
func TestARollbackWhileStoppedIsRefusedAtTheStart(t *testing.T) {
	me := strconv.Itoa(os.Getuid())
	t.Run("the whole store", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token(h.me, "lmagent"))
		snap := snapshot(t, h.dir)
		pol := h.token(h.me).Policy
		if _, err := h.call(request{Op: "policy", Name: "katteke/api", Policy: &pol, Passphrase: []byte(testPass)}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.use(h.srv.URL+"/api/a", nil, nil); err != nil {
			t.Fatal(err)
		}
		h.stop()
		putBack(snap) // lmagent may use it again in this copy
		h.start()
		raw, _ := h.call(request{Op: "status"})
		if !bytes.Contains(raw, []byte(`"rollback"`)) || !bytes.Contains(raw, []byte("counter is 2, its last anchor says 3")) || !bytes.Contains(raw, []byte("its last anchor says")) {
			t.Fatalf("status: %s", raw)
		}
		var out, errOut bytes.Buffer
		if code := run([]string{"--socket", h.sock, "--broker-user", me, "health"}, &out, &errOut); code != 4 {
			t.Fatalf("health: exit %d %s", code, out.String())
		}
		if ev := tj.events(h.dir, "rollback"); len(ev) != 1 || ev[0]["PRIORITY"] != "2" {
			t.Fatalf("the journal: %v", ev)
		}
		_, err := h.call(request{Op: "unlock", Passphrase: []byte(testPass)})
		mustRefuse(t, err, "refused", "older than its last anchor")
		if !strings.Contains(err.(*opError).Hint, "--accept-rollback") {
			t.Fatalf("hint: %q", err.(*opError).Hint)
		}
		_, err = h.call(request{Op: "unlock", Passphrase: []byte("a wrong one"), AcceptRollback: true})
		mustRefuse(t, err, "refused", "does not open")
		back := h.as(4711, "lmagent")
		_, err = h.call(request{Op: "unlock", Passphrase: []byte(testPass), AcceptRollback: true})
		back()
		mustRefuse(t, err, "refused", "only the owner")
		raw, err = h.call(request{Op: "unlock", Passphrase: []byte(testPass), TTL: "1h", AcceptRollback: true})
		if err != nil || !bytes.Contains(raw, []byte("sealed again as 4")) || !bytes.Contains(raw, []byte("set aside")) {
			t.Fatalf("accepted: %s %v", raw, err)
		}
		if ev := tj.events(h.dir, "rollback-accepted"); len(ev) != 1 {
			t.Fatalf("the journal: %v", ev)
		}
		// The store as it was put back: lmagent is a caller again, the owner's choice.
		back = h.as(4711, "lmagent")
		_, err = h.use(h.srv.URL+"/api/a", nil, nil)
		back()
		if err != nil {
			t.Fatalf("a use after the owner accepted: %v", err)
		}
		if aside, _ := filepath.Glob(filepath.Join(h.dir, "log.jsonl.set-aside-*")); len(aside) != 1 {
			t.Fatalf("the old log is not kept: %v", aside)
		}
		h.restart()
		raw, _ = h.call(request{Op: "status"})
		if bytes.Contains(raw, []byte(`"rollback"`)) || !bytes.Contains(raw, []byte(`"anchor":"checked"`)) {
			t.Fatalf("after the next restart: %s", raw)
		}
	})
	t.Run("the log cut", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		h.use(h.srv.URL+"/api/a", nil, nil)
		h.stop()
		path := filepath.Join(h.dir, "log.jsonl")
		raw, _ := os.ReadFile(path)
		lines := bytes.SplitAfter(raw, []byte("\n"))
		os.WriteFile(path, bytes.Join(lines[:len(lines)-3], nil), 0o600)
		h.start()
		_, err := h.call(request{Op: "unlock", Passphrase: []byte(testPass)})
		mustRefuse(t, err, "refused", "the log has")
		raw, err = h.call(request{Op: "unlock", Passphrase: []byte(testPass), TTL: "1h", AcceptRollback: true})
		if err != nil || !bytes.Contains(raw, []byte("the log as it is")) || bytes.Contains(raw, []byte("the store as it is")) {
			t.Fatalf("accepted: %s %v", raw, err)
		}
		if _, err := h.use(h.srv.URL+"/api/a", nil, nil); err != nil {
			t.Fatalf("after the owner accepted: %v", err)
		}
	})
	t.Run("the log replaced", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		h.stop()
		// A chain of its own, longer than the one anchored.
		path := filepath.Join(h.dir, "log.jsonl")
		os.Remove(path)
		other, _ := openLog(path)
		for range 10 {
			other.append(logEntry{Op: "status", OK: true}, time.Now())
		}
		h.start()
		raw, _ := h.call(request{Op: "status"})
		if !bytes.Contains(raw, []byte("is not the one its last anchor names")) {
			t.Fatalf("status: %s", raw)
		}
	})
	t.Run("the counter file gone", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		h.stop()
		os.Remove(filepath.Join(h.dir, "counter"))
		h.start()
		_, err := h.call(request{Op: "unlock", Passphrase: []byte(testPass)})
		mustRefuse(t, err, "refused", "counter file is gone")
		if _, err := h.call(request{Op: "unlock", Passphrase: []byte(testPass), TTL: "1h", AcceptRollback: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.use(h.srv.URL+"/api/a", nil, nil); err != nil {
			t.Fatalf("after the owner accepted: %v", err)
		}
	})
	t.Run("no anchor to check against", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		h.stop()
		oldRead := readAnchor
		readAnchor = func(string) (*anchor, error) { return nil, nil }
		defer func() { readAnchor = oldRead }()
		h.start()
		raw, _ := h.call(request{Op: "status"})
		if !bytes.Contains(raw, []byte("holds no anchor for this store")) || bytes.Contains(raw, []byte(`"rollback"`)) {
			t.Fatalf("status: %s", raw)
		}
		if ev := tj.events(h.dir, "anchor-unchecked"); len(ev) != 1 || ev[0]["PRIORITY"] != "3" {
			t.Fatalf("the journal: %v", ev)
		}
		h.unlock() // said loudly, not refused: nothing says the store is older
		readAnchor = func(string) (*anchor, error) { return nil, fmt.Errorf("journalctl: exit status 1") }
		h.restart()
		raw, _ = h.call(request{Op: "status"})
		if !bytes.Contains(raw, []byte("could not be read")) {
			t.Fatalf("status: %s", raw)
		}
	})
}

// N7 (review 2): every log line went to the journal, so a flood of uses
// or refusals could trip journald's rate limit and drop the anchors. Now
// the unit turns the limit off for micecage, and micecage writes an
// anchor a second at most, the newest head last.
func TestAnchorsArePacedNotOneALine(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(recordInput{Name: "katteke/otp", Kind: "login", TOTP: []byte("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), Policy: policy{Callers: []string{h.me}, Uses: []string{"code"}}})
	time.Sleep(anchorEvery)
	before := len(tj.events(h.dir, "anchor"))
	start := time.Now()
	for range 50 {
		if _, err := h.call(request{Op: "use", Name: "katteke/otp", Use: "code"}); err != nil {
			t.Fatal(err)
		}
	}
	added := len(tj.events(h.dir, "anchor")) - before
	if most := int(time.Since(start)/anchorEvery) + 1; added > most {
		t.Fatalf("50 log lines wrote %d anchors in %v", added, time.Since(start))
	}
	h.b.anchorTick(time.Now().Add(anchorEvery))
	seq, head := h.b.log.head()
	if a, _ := tj.anchor(h.dir); a == nil || a.Seq != seq || a.Head != head {
		t.Fatalf("the newest anchor %+v, the log at %d", a, seq)
	}
	unit, _ := os.ReadFile("deploy/micecage.service")
	users, _ := os.ReadFile("deploy/micecage.sysusers")
	if !bytes.Contains(unit, []byte("\nLogRateLimitIntervalSec=0\n")) || !bytes.Contains(users, []byte("\nm micecage systemd-journal\n")) {
		t.Fatal("the unit turns journald's rate limit off, and micecage reads the journal as a member of systemd-journal")
	}
}

// The anchor is read back as journalctl gives it: one JSON entry, its
// fields as strings.
func TestTheJournalAnchorIsReadAsJournalctlGivesIt(t *testing.T) {
	head := strings.Repeat("ab", 32)
	entry := `{"__CURSOR":"s=1","_SYSTEMD_UNIT":"micecage.service","_UID":"990","MICECAGE_EVENT":"anchor","MICECAGE_STORE":"/var/lib/micecage","MICECAGE_LOG_SEQ":"41","MICECAGE_LOG_HEAD":"` + head + `","MICECAGE_STORE_COUNTER":"7","MESSAGE":"micecage anchor: ..."}` + "\n"
	a, err := parseAnchor([]byte(entry))
	if err != nil || a.Seq != 41 || a.Counter != 7 || fmt.Sprintf("%x", a.Head) != head {
		t.Fatalf("%+v %v", a, err)
	}
	for _, bad := range []string{`{"MICECAGE_LOG_SEQ":"x"}`, `not json`, strings.Replace(entry, head, "abcd", 1)} {
		if _, err := parseAnchor([]byte(bad)); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
}

// N6 (both reviews): refusals were thinned per account, so 25 refusals of
// anything hid the next probe of a real secret, and the count came only
// with the account's next refusal.
func TestAProbeIsNeverHiddenByOtherRefusals(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token(h.me, "agent"))
	undo := h.as(55555, "agent")
	for range 25 {
		h.call(request{Op: "status-x"})
	}
	h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: "https://evil.example/steal"})
	undo()
	found := false
	for _, e := range h.logLines() {
		if e.UID == 55555 && e.Name == "katteke/api" && strings.Contains(e.Why, "evil.example") {
			found = true
		}
	}
	if !found {
		t.Fatal("the probe of katteke/api was not written")
	}
	h.advance(refusalWindow)
	h.b.tick(h.now)
	lines := h.logLines()
	if last := lines[len(lines)-1]; last.UID != 55555 || last.Op != "refusals" || !strings.Contains(last.Why, "24 more refusals") {
		t.Fatalf("the count, by the timer: %+v", last)
	}
}

// N5 (both reviews): ..%3B and ; passed the path check; Tomcat reads both
// as parameters that hide a "..".
func TestASemicolonOrItsEscapeIsRefusedInAPath(t *testing.T) {
	rec := &record{Name: "a", Value: "v-12345678", Policy: policy{HTTP: &httpPolicy{Hosts: []string{"api.example.com"}, Paths: []string{"/v1/"}}}}
	for _, p := range []string{"/v1/..%3B/admin", "/v1/..%3b/admin", "/v1/x;y/z", "/v1/%3B", "/v1/%C0%AE%C0%AE/admin", "/v1/.%C0%AE/admin"} {
		if _, _, err := buildHTTP(rec, &request{Method: "GET", URL: "https://api.example.com" + p}); err == nil {
			t.Errorf("%s was allowed", p)
		}
	}
	for _, p := range []string{"/v1/caf%C3%A9", "/v1/a%20b", "/v1/x"} {
		if _, _, err := buildHTTP(rec, &request{Method: "GET", URL: "https://api.example.com" + p}); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if err := checkPolicy("a", policy{Callers: []string{"x"}, Uses: []string{"http"}, HTTP: &httpPolicy{Hosts: []string{"a.example"}, Paths: []string{"/v1;x/"}}}, 10, false, false); err == nil {
		t.Error("a policy path with ;")
	}
}

// L3 (review 1): frameworks such as Rails and Laravel take a method from a
// form body (_method=DELETE), and Symfony from the query: a policy that
// allows POST then allows DELETE. The owner can pin the Content-Type every
// body goes with, and ?_method is refused.
func TestAPolicyPinsTheContentType(t *testing.T) {
	h := newHarness(t)
	got := make(chan string, 4)
	h.route("/api/pinned", func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("Content-Type")
		io.WriteString(w, "ok")
	})
	h.unlock()
	rec := h.token()
	rec.Policy.HTTP.Methods, rec.Policy.HTTP.ContentType = []string{"POST"}, "application/json"
	h.put(rec)
	u := h.srv.URL + "/api/pinned"
	_, err := h.use(u, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte("_method=DELETE"))
	mustRefuse(t, err, "refused", "Content-Type application/json only")
	for _, ct := range []map[string]string{nil, {"Content-Type": "Application/JSON; charset=utf-8"}} {
		if _, err := h.use(u, ct, []byte(`{"a":1}`)); err != nil {
			t.Fatal(err)
		}
		if sent := <-got; sent != "application/json" {
			t.Fatalf("sent with %q", sent)
		}
	}
	_, err = h.use(u+"?_method=DELETE", nil, nil)
	mustRefuse(t, err, "refused", "_method")
	bad := h.token()
	bad.Name, bad.Policy.HTTP.ContentType = "katteke/bad", "json"
	_, err = h.call(request{Op: "put", Passphrase: []byte(testPass), Records: []recordInput{bad}})
	mustRefuse(t, err, "usage", "not a content type")
	pol, _, _ := policyFlags([]string{"--hosts", "a.example", "--content-type", "application/json"})
	if pol.HTTP == nil || pol.HTTP.ContentType != "application/json" {
		t.Fatalf("--content-type: %+v", pol.HTTP)
	}
}

// joinLines is an answer as the scrubber reads a wrapped run: without line
// ends, with JSON's \/ as /.
func joinLines(b []byte) []byte {
	for _, r := range []struct{ from, to string }{{"\r", ""}, {"\n", ""}, {`\r`, ""}, {`\n`, ""}, {`\/`, "/"}} {
		b = bytes.ReplaceAll(b, []byte(r.from), []byte(r.to))
	}
	return b
}

// N4 (review 2): base64 wrapped in lines (MIME, PEM) or written with JSON's
// escapes hid the secret's forms from the scrubber.
func TestWrappedBase64IsScrubbed(t *testing.T) {
	h := newHarness(t)
	const v = "tok?>?>-3c1f9a7e5b2d48e6"
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	if !strings.Contains(b64(v), "/") {
		t.Fatal("the test value's base64 has no /")
	}
	wrap := func(s string, width int, sep string) string {
		var parts []string
		for len(s) > width {
			parts, s = append(parts, s[:width]), s[width:]
		}
		return strings.Join(append(parts, s), sep)
	}
	h.route("/api/wrapped", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		tok := strings.TrimPrefix(auth, "Bearer ")
		pad := strings.Repeat("x", 50)
		// 40 bytes before "Bearer ": MIME's line end falls inside the token.
		io.WriteString(w, "mime:\r\n"+wrap(b64(pad[:40]+auth+"\n"), 76, "\r\n")+"\r\n")
		io.WriteString(w, "pem:\n"+wrap(b64(tok), 16, "\n")+"\n")
		io.WriteString(w, `{"json":"`+wrap(b64(pad+auth), 20, `\n`)+`",`)
		io.WriteString(w, `"php":"`+strings.ReplaceAll(b64(tok), "/", `\/`)+`",`)
		io.WriteString(w, `"both":"`+strings.ReplaceAll(wrap(b64(auth), 16, `\r\n`), "/", `\/`)+`"}`)
	})
	h.route("/api/wrapcut", func(w http.ResponseWriter, r *http.Request) {
		form := wrap(b64("Bearer "+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")), 76, "\r\n")
		io.WriteString(w, strings.Repeat(" ", maxBody-12)+form+strings.Repeat(" ", 200))
	})
	h.unlock()
	rec := h.token()
	rec.Value = []byte(v)
	h.put(rec)
	forms := secretForms(&record{Value: v, User: "bot"})
	for _, path := range []string{"/api/wrapped", "/api/wrapcut"} {
		raw, err := h.use(h.srv.URL+path, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		body := decodeAnswer(t, raw).Body
		joined := joinLines(body)
		for _, f := range forms {
			for i := 0; i+12 <= len(f); i++ {
				if bytes.Contains(joined, f[i:i+12]) {
					t.Fatalf("%s: a part of the form %q came back: %q", path, f, body[max(0, len(body)-400):])
				}
			}
		}
		if path == "/api/wrapped" && bytes.Count(body, []byte("[micecage:katteke/api]")) < 5 {
			t.Fatalf("%s: %s", path, body)
		}
	}
}

// The socket carries the body base64-encoded (N2); the CLI gives it as text
// when it is UTF-8, as body_base64 when not, and writes the bytes as they
// came in text mode.
func TestTheCLIGivesTheBodyAsItCame(t *testing.T) {
	h := newHarness(t)
	h.route("/api/text", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "plain \x01 text") })
	h.route("/api/bin", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte{0xff, 0xfe, 0}) })
	h.unlock()
	h.put(h.token())
	me := strconv.Itoa(os.Getuid())
	cli := func(args ...string) (string, int) {
		var out, errOut bytes.Buffer
		code := run(append([]string{"--socket", h.sock, "--broker-user", me}, args...), &out, &errOut)
		return out.String(), code
	}
	out, code := cli("-o", "json", "http", "katteke/api", "GET", h.srv.URL+"/api/text")
	var j map[string]any
	json.Unmarshal([]byte(out), &j)
	if code != 0 || j["body"] != "plain \x01 text" || j["body_base64"] != nil || j["status"] != float64(200) {
		t.Fatalf("exit %d: %s", code, out)
	}
	if out, code = cli("http", "katteke/api", "GET", h.srv.URL+"/api/text"); code != 0 || out != "plain \x01 text" {
		t.Fatalf("text: exit %d %q", code, out)
	}
	out, _ = cli("-o", "json", "http", "katteke/api", "GET", h.srv.URL+"/api/bin")
	j = nil
	json.Unmarshal([]byte(out), &j)
	if j["body"] != nil || j["body_base64"] != base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe, 0}) {
		t.Fatalf("binary: %s", out)
	}
}
