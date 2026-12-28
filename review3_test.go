package main

// The last corrections after the two reviews of f2e4532
// (docs/threat-model.md, "The reviews of f2e4532"); each test failed on
// f2e4532.

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// listenFull is a listener at path whose queue holds one connection
// (backlog 0) and is full already, as under a flood of connect(): the next
// connect gets EAGAIN. It gives the connections that fill it.
func listenFull(t *testing.T, path string) (*net.UnixListener, []*net.UnixConn) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		syscall.Close(fd)
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		syscall.Close(fd)
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), path)
	fl, err := net.FileListener(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	l := fl.(*net.UnixListener)
	t.Cleanup(func() { l.Close() })
	var fillers []*net.UnixConn
	t.Cleanup(func() {
		for _, c := range fillers {
			c.Close()
		}
	})
	for range 8 {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if errors.Is(err, syscall.EAGAIN) {
			return l, fillers
		}
		if err != nil {
			t.Fatal(err)
		}
		fillers = append(fillers, c)
	}
	t.Fatal("the queue never filled")
	return nil, nil
}

// Review 2 of f2e4532: with another process flooding connect() on the
// socket, its listen queue was full and `micecage lock` failed 19 times in
// 30 at its one connect ("resource temporarily unavailable"). Now lock and
// status try again for a few seconds: once the queue has room, the lock
// gets through. Other operations still fail at once.
func TestTheLockGetsThroughAFullSocketQueue(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	sock := filepath.Join(h.base, "q")
	l, fillers := listenFull(t, sock)
	if _, err := call(sock, myUID, request{Op: "list"}, -1); err == nil || !strings.Contains(err.Error(), "temporarily unavailable") {
		t.Fatalf("list on a full queue: %v", err)
	}
	old := retrySleep
	defer func() { retrySleep = old }()
	var tries atomic.Int32
	retrySleep = func(d time.Duration) {
		if tries.Add(1) == 1 {
			// The flood ends: its connections close and the broker
			// takes the queue.
			for _, c := range fillers {
				c.Close()
			}
			go h.b.serve(l)
		}
		time.Sleep(d)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"--socket", sock, "--broker-user", strconv.Itoa(os.Getuid()), "lock"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "micecage is locked") {
		t.Fatalf("lock: exit %d %s %s", code, out.String(), errOut.String())
	}
	if tries.Load() == 0 {
		t.Fatal("the lock never met the full queue")
	}
	if raw, err := h.call(request{Op: "status"}); err != nil || !bytes.Contains(raw, []byte(`"locked":true`)) {
		t.Fatalf("not locked: %s %v", raw, err)
	}
}

// The tries are bounded: a queue that stays full, or a socket nobody
// listens on, fails after connectRetry of waiting (a full one naming the
// lock by SIGUSR1); a missing socket, and operations other than lock and
// status, fail at once.
func TestTheLockRetriesAreBounded(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "kb-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	full := filepath.Join(base, "full")
	listenFull(t, full)
	refused := filepath.Join(base, "refused")
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: refused}); err != nil {
		t.Fatal(err)
	}
	old := retrySleep
	defer func() { retrySleep = old }()
	for _, c := range []struct {
		name, sock, op, want string
		retried              bool
	}{
		{"a full queue", full, "lock", "USR1", true},
		{"a full queue", full, "status", "temporarily unavailable", true},
		{"nobody listening", refused, "status", "connection refused", true},
		{"no socket", filepath.Join(base, "none"), "lock", "no such file", false},
		{"a full queue", full, "list", "temporarily unavailable", false},
	} {
		var slept time.Duration
		retrySleep = func(d time.Duration) { slept += d }
		var out, errOut bytes.Buffer
		code := run([]string{"--socket", c.sock, "--broker-user", strconv.Itoa(os.Getuid()), c.op}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%s, %s: exit %d %s", c.name, c.op, code, errOut.String())
		}
		if c.retried && (slept < connectRetry || slept > connectRetry+200*time.Millisecond) || !c.retried && slept != 0 {
			t.Errorf("%s, %s: waited %v between tries", c.name, c.op, slept)
		}
	}
}

// Under the same flood from the owner's own account, a lock that got
// through the queue was still dropped unread ("busy": more than 128
// connections open, the oldest still sending of the account with the most
// goes first) 5 to 9 times in 30, measured with the connect retry alone.
// Lock and status, which hold nothing and do nothing twice, send a dropped
// request again within the same few seconds; other operations do not.
func TestADroppedLockIsSentAgain(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "kb-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	sock := filepath.Join(base, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var busy atomic.Int32 // how many more requests are dropped
	go func() {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				bufio.NewReader(c).ReadBytes('\n')
				if busy.Add(-1) >= 0 {
					writeResponse(c, response{Error: &errBody{Code: "busy", Message: "dropped before its request came"}})
					return
				}
				writeResponse(c, response{OK: true, Data: map[string]any{"locked": true}})
			}()
		}
	}()
	old := retrySleep
	defer func() { retrySleep = old }()
	for _, c := range []struct {
		op      string
		drops   int32
		code    int
		retried bool
	}{
		{"lock", 3, 0, true},
		{"status", 3, 0, true},
		{"lock", 1000, 1, true},
		{"list", 1, 1, false},
	} {
		busy.Store(c.drops)
		var slept time.Duration
		retrySleep = func(d time.Duration) { slept += d }
		var out, errOut bytes.Buffer
		code := run([]string{"--socket", sock, "--broker-user", strconv.Itoa(os.Getuid()), c.op}, &out, &errOut)
		if code != c.code {
			t.Errorf("%s, %d dropped: exit %d %s", c.op, c.drops, code, errOut.String())
		}
		if c.retried != (slept > 0) || slept > connectRetry+200*time.Millisecond {
			t.Errorf("%s, %d dropped: waited %v between tries", c.op, c.drops, slept)
		}
	}
}
