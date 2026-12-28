package main

// One test per finding of the independent security review of 9d7a768
// (docs/threat-model.md, "The review of 9d7a768").

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// Finding 1 (high): non-owner status and lock previously skipped enter(),
// bypassing per-account and total in-progress caps, and arrive() could
// self-evict or drop the owner's incoming connection when non-owner
// connections filled maxConns.
func TestNonOwnerStatusAndLockAreCappedAndNeverEvictTheOwner(t *testing.T) {
	t.Run("non-owner status and lock count against caps", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		oldRetry := retrySleep
		retrySleep = func(time.Duration) {}
		defer func() { retrySleep = oldRetry }()
		const otherUID uint32 = 4711
		for range maxConnsPerUID {
			if !h.b.enter(otherUID) {
				t.Fatal("could not fill non-owner slots")
			}
		}
		t.Cleanup(func() {
			for range maxConnsPerUID {
				h.b.leave(otherUID)
			}
		})
		undo := h.as(otherUID, "caller")
		_, err := h.call(request{Op: "status"})
		mustRefuse(t, err, "busy", "too many requests in progress")
		_, err = h.call(request{Op: "lock"})
		mustRefuse(t, err, "busy", "too many requests in progress")
		undo()

		// Fill remaining total slots (including the owner's own slots):
		// only the owner's status and lock remain exempt.
		var held []uint32
		for uid := uint32(5000); h.b.enter(uid); uid++ {
			held = append(held, uid)
		}
		t.Cleanup(func() {
			for _, uid := range held {
				h.b.leave(uid)
			}
		})
		if raw, err := h.call(request{Op: "status"}); err != nil || !bytes.Contains(raw, []byte(`"locked":false`)) {
			t.Fatalf("owner status with caps full: %s %v", raw, err)
		}
		if _, err := h.call(request{Op: "lock"}); err != nil {
			t.Fatalf("owner lock with caps full: %v", err)
		}
	})

	t.Run("arrive never self-evicts the owner when non-owners fill open", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		// Simulate maxConns non-owner connections already past readRequest
		// (so b.reading is empty while b.open == maxConns).
		h.b.connMu.Lock()
		h.b.open += maxConns
		h.b.connMu.Unlock()
		t.Cleanup(func() {
			h.b.connMu.Lock()
			h.b.open -= maxConns
			h.b.connMu.Unlock()
		})
		if raw, err := h.call(request{Op: "status"}); err != nil || !bytes.Contains(raw, []byte(`"locked":false`)) {
			t.Fatalf("owner status with maxConns open: %s %v", raw, err)
		}
		if _, err := h.call(request{Op: "lock"}); err != nil {
			t.Fatalf("owner lock with maxConns open: %v", err)
		}
	})

	t.Run("non-owner flood never evicts an owner connection in reading", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.b.connMu.Lock()
		h.b.open += maxConns
		h.b.connMu.Unlock()
		t.Cleanup(func() {
			h.b.connMu.Lock()
			h.b.open -= maxConns
			h.b.connMu.Unlock()
		})

		// Owner opens a connection and pauses before sending its request.
		ownerConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: h.sock, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer ownerConn.Close()
		deadline := time.Now().Add(2 * time.Second)
		for {
			h.b.connMu.Lock()
			n := len(h.b.reading[myUID])
			h.b.connMu.Unlock()
			if n == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("owner connection never entered reading")
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Non-owner with a higher UID (so old u < most tie-breaking would
		// have picked the owner) floods connections.
		undo := h.as(myUID+1000, "flooder")
		var flood []net.Conn
		t.Cleanup(func() {
			for _, c := range flood {
				c.Close()
			}
		})
		for range 16 {
			c, err := net.Dial("unix", h.sock)
			if err != nil {
				t.Fatal(err)
			}
			flood = append(flood, c)
		}
		for _, c := range flood {
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			line, _ := io.ReadAll(c)
			if !bytes.Contains(line, []byte("dropped before its request came")) {
				t.Fatalf("flood connection was not dropped: %q", line)
			}
		}
		undo()

		// The owner's connection must still be alive and lock micecage.
		line, err := encodeRequest(request{Op: "lock"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ownerConn.Write(line); err != nil {
			t.Fatalf("write owner lock: %v", err)
		}
		ownerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		respLine, err := bufio.NewReader(ownerConn).ReadBytes('\n')
		if err != nil {
			t.Fatalf("read owner lock response: %v", err)
		}
		var resp response
		if err := json.Unmarshal(respLine, &resp); err != nil || !resp.OK {
			t.Fatalf("owner lock response: %q (%v)", respLine, err)
		}
		if raw, err := h.call(request{Op: "status"}); err != nil || !bytes.Contains(raw, []byte(`"locked":true`)) {
			t.Fatalf("after owner lock: %s %v", raw, err)
		}
	})
}

// Finding 2 (medium): checkAnchor() previously skipped rollback checks when
// verifyLog reported a corrupt tail (problem != ""), letting anchorNow("start")
// overwrite the journal's last anchor with the rolled-back log.
func TestCorruptLogTailCannotMaskARollbackOrOverwriteTheAnchor(t *testing.T) {
	t.Run("truncated log with corrupt tail", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		if _, err := h.use(h.srv.URL+"/api/a", nil, nil); err != nil {
			t.Fatal(err)
		}
		h.stop()

		wantAnchor, err := tj.anchor(h.dir)
		if err != nil || wantAnchor == nil || wantAnchor.Seq < 3 {
			t.Fatalf("anchor before rollback: %+v %v", wantAnchor, err)
		}
		path := filepath.Join(h.dir, "log.jsonl")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.SplitAfter(raw, []byte("\n"))
		corrupt := append(bytes.Clone(lines[0]), []byte("corrupt tail\n")...)
		if err := os.WriteFile(path, corrupt, 0o600); err != nil {
			t.Fatal(err)
		}

		h.start()
		rawStatus, err := h.call(request{Op: "status"})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(rawStatus, []byte(`"rollback"`)) || !bytes.Contains(rawStatus, []byte(`"anchor":"rollback"`)) {
			t.Fatalf("status did not report rollback: %s", rawStatus)
		}
		if ev := tj.events(h.dir, "rollback"); len(ev) != 1 || ev[0]["PRIORITY"] != "2" {
			t.Fatalf("journal rollback events: %v", ev)
		}
		gotAnchor, err := tj.anchor(h.dir)
		if err != nil || gotAnchor == nil || gotAnchor.Seq != wantAnchor.Seq || gotAnchor.Head != wantAnchor.Head {
			t.Fatalf("anchor was overwritten: got %+v, want %+v (%v)", gotAnchor, wantAnchor, err)
		}
		_, err = h.call(request{Op: "unlock", Passphrase: []byte(testPass)})
		mustRefuse(t, err, "refused", "older than its last anchor")
		if _, err := h.call(request{Op: "unlock", Passphrase: []byte(testPass), TTL: "1h", AcceptRollback: true}); err != nil {
			t.Fatalf("accept rollback: %v", err)
		}
		h.restart()
		rawStatus, _ = h.call(request{Op: "status"})
		if bytes.Contains(rawStatus, []byte(`"rollback"`)) || !bytes.Contains(rawStatus, []byte(`"anchor":"checked"`)) {
			t.Fatalf("after accepting rollback and restarting: %s", rawStatus)
		}
	})

	t.Run("replaced log chain with corrupt tail", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		h.stop()

		wantAnchor, err := tj.anchor(h.dir)
		if err != nil || wantAnchor == nil || wantAnchor.Seq < 2 {
			t.Fatalf("anchor before replace: %+v %v", wantAnchor, err)
		}
		path := filepath.Join(h.dir, "log.jsonl")
		os.Remove(path)
		other, err := openLog(path)
		if err != nil {
			t.Fatal(err)
		}
		for range wantAnchor.Seq + 2 {
			if err := other.append(logEntry{Op: "status", OK: true}, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("not json\n")
		f.Close()

		h.start()
		rawStatus, _ := h.call(request{Op: "status"})
		if !bytes.Contains(rawStatus, []byte(`"rollback"`)) || !bytes.Contains(rawStatus, []byte("is not the one its last anchor names")) {
			t.Fatalf("status did not report replaced log rollback: %s", rawStatus)
		}
		if ev := tj.events(h.dir, "rollback"); len(ev) != 1 {
			t.Fatalf("journal rollback events: %v", ev)
		}
		gotAnchor, _ := tj.anchor(h.dir)
		if gotAnchor == nil || gotAnchor.Seq != wantAnchor.Seq || gotAnchor.Head != wantAnchor.Head {
			t.Fatalf("anchor was overwritten: got %+v, want %+v", gotAnchor, wantAnchor)
		}
	})

	t.Run("corrupt tail after anchor is not a false rollback", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		h.stop()

		path := filepath.Join(h.dir, "log.jsonl")
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("{cut off")
		f.Close()

		h.start()
		rawStatus, _ := h.call(request{Op: "status"})
		if bytes.Contains(rawStatus, []byte(`"rollback"`)) || !bytes.Contains(rawStatus, []byte(`"anchor":"checked"`)) || !bytes.Contains(rawStatus, []byte(`"log_ok":false`)) {
			t.Fatalf("status with corrupt tail after anchor: %s", rawStatus)
		}
		if _, err := h.call(request{Op: "log-rotate", Passphrase: []byte(testPass)}); err != nil {
			t.Fatalf("log-rotate: %v", err)
		}
	})
}

// pageLocked reports whether the VMA containing addr has the "lo" (locked)
// flag in /proc/self/smaps.
func pageLocked(t *testing.T, addr uintptr) bool {
	t.Helper()
	raw, err := os.ReadFile("/proc/self/smaps")
	if err != nil {
		t.Fatal(err)
	}
	inRange := false
	for _, line := range strings.Split(string(raw), "\n") {
		if len(line) > 0 && !strings.HasPrefix(line, "Vm") && strings.Contains(line, "-") {
			fields := strings.Fields(line)
			if len(fields) >= 1 {
				startHex, endHex, ok := strings.Cut(fields[0], "-")
				if ok {
					start, err1 := strconv.ParseUint(startHex, 16, 64)
					end, err2 := strconv.ParseUint(endHex, 16, 64)
					if err1 == nil && err2 == nil {
						inRange = uint64(addr) >= start && uint64(addr) < end
					}
				}
			}
			continue
		}
		if inRange && strings.HasPrefix(line, "VmFlags:") {
			for _, f := range strings.Fields(strings.TrimPrefix(line, "VmFlags:")) {
				if f == "lo" {
					return true
				}
			}
			return false
		}
	}
	t.Fatalf("address %#x not found in /proc/self/smaps", addr)
	return false
}

// Finding 3 (medium): lockLocked() previously called syscall.Munlock(b.key)
// before wiping b.key, clearing VM_LOCKED on Go's mlockall heap page.
func TestLockWipesKeyWithoutUnlockingMemoryPages(t *testing.T) {
	h := newHarness(t)
	h.unlock()

	h.b.mu.Lock()
	keyRef := h.b.key
	h.b.mu.Unlock()
	if len(keyRef) == 0 {
		t.Fatal("unlocked broker has empty key")
	}
	nonZero := false
	for _, b := range keyRef {
		if b != 0 {
			nonZero = true
			break
		}
	}
	if !nonZero {
		t.Fatal("key is unexpectedly all zeroes before lock")
	}
	if err := syscall.Mlock(keyRef); err != nil {
		t.Skipf("mlock unavailable in this environment: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Munlock(keyRef) })

	addr := uintptr(unsafe.Pointer(&keyRef[0]))
	if !pageLocked(t, addr) {
		t.Fatal("page not locked after mlock")
	}

	if _, err := h.call(request{Op: "lock"}); err != nil {
		t.Fatalf("lock: %v", err)
	}
	for i, b := range keyRef {
		if b != 0 {
			t.Fatalf("key byte %d not wiped after lock: %#x", i, b)
		}
	}
	if !pageLocked(t, addr) {
		t.Fatal("lock unlocked the heap page containing b.key (punched a hole in mlockall)")
	}
}

// Finding 4 (low-medium): u.Query() discarded parse errors from url.ParseQuery,
// allowing semicolons or malformed %-escapes to bypass the ?_method= check.
func TestMalformedQueryOrSemicolonCannotBypassMethodCheck(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	rec := h.token()
	rec.Name = "app/api"
	h.put(rec)

	badURLs := []string{
		h.srv.URL + "/api/a?x=1;_method=DELETE",
		h.srv.URL + "/api/a?_method=DELETE;x=1",
		h.srv.URL + "/api/a?%ZZ=1&_method=DELETE",
		h.srv.URL + "/api/a?_method=%ZZ",
		h.srv.URL + "/api/a?%5Fmethod=DELETE",
		h.srv.URL + "/api/a?a=1;b=2",
		h.srv.URL + "/api/a?bad=%2",
	}
	for _, u := range badURLs {
		_, err := h.call(request{Op: "use", Name: "app/api", Use: "http", Method: "GET", URL: u})
		if err == nil {
			t.Errorf("%s: allowed", u)
		}
	}
	h.mu.Lock()
	hits := h.hits["/api/a"]
	h.mu.Unlock()
	if hits != 0 {
		t.Fatalf("server received %d requests from malformed/override queries", hits)
	}

	if _, err := h.call(request{Op: "use", Name: "app/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/a?page=1&sort=asc"}); err != nil {
		t.Fatalf("valid query refused: %v", err)
	}
}

// Finding 5a (low): put, setPolicy, remove (and logRotate) must refuse
// changes while b.rollback is active.
func TestChangesAreRefusedDuringARollback(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	rec := h.token(h.me, "caller")
	rec.Name = "app/api"
	h.put(rec)
	snap := snapshot(t, h.dir)
	pol := h.token(h.me).Policy
	if _, err := h.call(request{Op: "policy", Name: "app/api", Policy: &pol, Passphrase: []byte(testPass)}); err != nil {
		t.Fatal(err)
	}
	h.stop()
	putBack(snap)
	h.start()

	newRec := h.token(h.me)
	newRec.Name = "app/second"
	for _, tc := range []struct {
		name string
		req  request
	}{
		{"put", request{Op: "put", Passphrase: []byte(testPass), Records: []recordInput{newRec}}},
		{"policy", request{Op: "policy", Name: "app/api", Policy: &pol, Passphrase: []byte(testPass)}},
		{"remove", request{Op: "remove", Name: "app/api", Passphrase: []byte(testPass)}},
		{"log-rotate", request{Op: "log-rotate", Passphrase: []byte(testPass)}},
	} {
		_, err := h.call(tc.req)
		mustRefuse(t, err, "refused", "older than its last anchor")
		if oe, ok := err.(*opError); !ok || !strings.Contains(oe.Hint, "--accept-rollback") {
			t.Errorf("%s: missing --accept-rollback hint: %v", tc.name, err)
		}
	}
}

// Finding 5b (low): logRotate must anchor immediately so a crash within
// anchorEvery (1s) of rotation does not leave a higher old anchor in the
// journal and cause a false rollback on restart.
func TestLogRotateAnchorsImmediately(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	for range 3 {
		if _, err := h.use(h.srv.URL+"/api/a", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	// Force the 1s anchor pacing window to be active right before rotating.
	h.b.anchors.mu.Lock()
	h.b.anchors.written = time.Now()
	h.b.anchors.mu.Unlock()

	if _, err := h.call(request{Op: "log-rotate", Passphrase: []byte(testPass)}); err != nil {
		t.Fatalf("log-rotate: %v", err)
	}
	anchors := tj.events(h.dir, "anchor")
	if len(anchors) == 0 {
		t.Fatal("no anchor written")
	}
	last := anchors[len(anchors)-1]
	if last["MICECAGE_REASON"] != "rotate" || last["MICECAGE_LOG_SEQ"] != "1" {
		t.Fatalf("last anchor after rotate: %v", last)
	}

	// Simulate a crash immediately after rotate (no graceful close/stop anchor).
	h.l.Close()
	h.b.store.release()
	h.start()

	rawStatus, err := h.call(request{Op: "status"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawStatus, []byte(`"rollback"`)) || !bytes.Contains(rawStatus, []byte(`"anchor":"checked"`)) {
		t.Fatalf("false rollback after crash following log-rotate: %s", rawStatus)
	}
}

// Finding 5c (low): importCmd must sanitize terminal control codes in
// refused item names and reasons with printable().
func TestImportRefusalPrintsNoTerminalCodes(t *testing.T) {
	if _, err := exec.LookPath("age"); err != nil {
		t.Skip("age is not installed")
	}
	base := t.TempDir()
	key := filepath.Join(base, "demo.key")
	if err := os.WriteFile(key, []byte("AGE-SECRET-KEY-DUMMY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vaultDir := filepath.Join(base, "data", "demo")
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Valid filename whose .toml parse error echoes raw ESC / BEL bytes.
	if err := os.WriteFile(filepath.Join(vaultDir, "badtoml.age"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	badTOML := fmt.Sprintf("broken\x1b[31mBOOM\x1b[0m\x07\n")
	if err := os.WriteFile(filepath.Join(vaultDir, "badtoml.toml"), []byte(badTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	// Invalid filename containing an ANSI escape sequence.
	if err := os.WriteFile(filepath.Join(vaultDir, "evil\x1b[31m.age"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	code := run([]string{"import", "lmice", "--vault", "demo", "--data", filepath.Join(base, "data"), "--key", key, "-n"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("import -n exit %d: out=%q err=%q", code, out.String(), errOut.String())
	}
	got := out.String()
	if !strings.Contains(got, "not imported") {
		t.Fatalf("expected refused items in output: %q", got)
	}
	if strings.ContainsAny(got, "\x1b\x07") {
		t.Fatalf("raw terminal escape codes leaked in import output: %q", got)
	}
}
