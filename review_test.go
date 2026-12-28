package main

// One test per finding of the two independent reviews of 2026-11-13
// (docs/threat-model.md, "The reviews of 2026-11-13"). Where a reviewer
// wrote a proof of concept, it is reused here; each test failed on the code
// the reviews read.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func (h *harness) use(url string, header map[string]string, body []byte) (json.RawMessage, error) {
	return h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "POST", URL: url, Header: header, Body: body})
}

func (h *harness) logLines() []logEntry {
	h.t.Helper()
	raw, _ := os.ReadFile(filepath.Join(h.dir, "log.jsonl"))
	var out []logEntry
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var e logEntry
		if json.Unmarshal(line, &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

func (h *harness) login() {
	h.t.Helper()
	h.put(recordInput{Name: "work/login", Kind: "login", User: "alex", Value: []byte("pw-9f2c"), Policy: policy{
		Callers: []string{h.me}, Uses: []string{"fill"}, Fill: []string{"password"},
	}})
}

func dialled() []string {
	hooks.mu.Lock()
	defer hooks.mu.Unlock()
	return slices.Clone(hooks.dialled)
}

func shortTemp(t *testing.T) string {
	base, err := os.MkdirTemp("/tmp", "kb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	return base
}

// C1: a host that lowercases to an allowed one under Unicode rules, but is
// dialled as another (xn--github-qyd.com), never leaves.
func TestAUnicodeHostIsNeverDialled(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	rec := h.token()
	rec.Policy.HTTP = &httpPolicy{Hosts: []string{"github.com", "keep.example"}}
	h.put(rec)
	before := len(dialled())
	for _, u := range []string{
		"https://gİthub.com/x",        // review 2's proof: dotted capital I
		"https://g%C4%B0thub.com/x",   // the same, escaped
		"https://Keep.example/x",      // the Kelvin sign lowercases to k
		"https://github%2ecom/x",
		"https://[fe80::1%25eth0]/x",
	} {
		_, err := h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: u})
		if codeOf(err) != "refused" {
			t.Errorf("%s: %v", u, err)
		}
	}
	if got := dialled()[before:]; len(got) != 0 {
		t.Fatalf("dialled %v", got)
	}
	// A plain name in capitals still goes (and is stopped by the test dialer).
	h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: "https://GitHub.com/x"})
	if got := dialled()[before:]; len(got) != 1 || !strings.EqualFold(got[0], "github.com:443") {
		t.Fatalf("a plain host: dialled %v", got)
	}
}

// H1: a caller cannot ask for an answer micecage cannot scrub (compressed,
// a range of it) nor make the server read another method or address (M5).
func TestACallerSetsOnlyPlainHeaders(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	rec := h.token()
	rec.Policy.HTTP.Headers = []string{"X-GitHub-Api-Version"}
	h.put(rec)
	for _, hd := range []map[string]string{
		{"Accept-Encoding": "gzip"}, {"Range": "bytes=0-3"}, {"TE": "gzip"}, {"If-Range": "x"},
		{"X-HTTP-Method-Override": "DELETE"}, {"X-Original-URL": "/admin"}, {"X-Forwarded-Host": "evil.example"},
		{"X-Custom": "1"}, {"Accept": "a\x00b"},
	} {
		_, err := h.use(h.srv.URL+"/api/hdr", hd, nil)
		if codeOf(err) != "refused" {
			t.Errorf("%v: %v", hd, err)
		}
	}
	h.mu.Lock()
	sent := h.hits["/api/hdr"]
	h.mu.Unlock()
	if sent != 0 {
		t.Fatalf("a refused request was sent %d times", sent)
	}
	if _, err := h.use(h.srv.URL+"/api/hdr", map[string]string{"Accept": "application/json", "x-github-api-version": "2022-11-28"}, nil); err != nil {
		t.Fatalf("the plain and the policy's headers: %v", err)
	}
	bad := h.token()
	bad.Name, bad.Policy.HTTP.Headers = "katteke/bad", []string{"Accept-Encoding"}
	_, err := h.call(request{Op: "put", Passphrase: []byte(testPass), Records: []recordInput{bad}})
	mustRefuse(t, err, "usage", "can never set")
}

// H1: the reviewers' proof (the caller asks for gzip, then gunzips the
// token) and a site that compresses unasked.
func TestAnEncodedAnswerIsNeverGivenBack(t *testing.T) {
	h := newHarness(t)
	asked := make(chan string, 4)
	gz := func(always bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			asked <- r.Header.Get("Accept-Encoding")
			body := "auth=" + r.Header.Get("Authorization")
			if always || strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				w.Header().Set("Content-Encoding", "gzip")
				zw := gzip.NewWriter(w)
				io.WriteString(zw, body)
				zw.Close()
				return
			}
			io.WriteString(w, body)
		}
	}
	h.route("/api/gz", gz(false))
	h.route("/api/always", gz(true))
	h.unlock()
	h.put(h.token())
	_, err := h.use(h.srv.URL+"/api/gz", map[string]string{"Accept-Encoding": "gzip"}, nil)
	mustRefuse(t, err, "refused", "may not set Accept-Encoding")
	raw, err := h.use(h.srv.URL+"/api/gz", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if body := decodeAnswer(t, raw).Body; bytes.Contains(body, []byte(theToken)) || !bytes.Contains(body, []byte("[micecage:katteke/api]")) {
		t.Fatalf("asked plain: %s", body)
	}
	raw, err = h.use(h.srv.URL+"/api/always", nil, nil)
	mustRefuse(t, err, "refused", "encoded")
	if len(raw) != 0 {
		t.Fatalf("an encoded answer came back: %s", raw)
	}
	for range 2 {
		if a := <-asked; a != "identity" {
			t.Errorf("micecage asked for %q", a)
		}
	}
}

// H1: an answer longer than 4 MiB is scrubbed before it is cut (both
// reviewers' proofs: all but the last character of the token survived the
// cut), and a start of the secret just before the cut is withheld.
func TestALongAnswerIsScrubbedBeforeItIsCut(t *testing.T) {
	h := newHarness(t)
	h.route("/api/straddle", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		io.WriteString(w, strings.Repeat("a", maxBody-len("Bearer ")-(len(theToken)-1))+auth+strings.Repeat("b", 100))
	})
	h.route("/api/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body) // httpbin echoes a body twice, then the headers
		w.Write(body)
		w.Write(body)
		w.Write(bytes.Repeat([]byte("A"), maxBody-len("Bearer ")-(len(theToken)-1)-2*len(body)))
		io.WriteString(w, r.Header.Get("Authorization"))
	})
	h.route("/api/prefix", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, strings.Repeat("a", maxBody-(len(theToken)-1))+theToken[:len(theToken)-1]+"#and more")
	})
	h.unlock()
	h.put(h.token())
	for _, path := range []string{"/api/straddle", "/api/echo", "/api/prefix"} {
		raw, err := h.use(h.srv.URL+path, nil, []byte("hello"))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		a := decodeAnswer(t, raw)
		if !a.Truncated || len(a.Body) > maxBody+40 {
			t.Fatalf("%s: truncated %v, %d bytes", path, a.Truncated, len(a.Body))
		}
		if bytes.Contains(a.Body, []byte(theToken[:6])) {
			t.Fatalf("%s: the answer ends %q", path, a.Body[len(a.Body)-60:])
		}
	}
}

// H1: the forms a site may echo the secret in beyond the plain ones: JSON's
// \/, hex, base64 of "Bearer "+token (at every alignment), lower-case %xx.
func TestEveryKnownFormOfTheSecretIsScrubbed(t *testing.T) {
	h := newHarness(t)
	const v = "tok/3c1f+9a7e=5b2d"
	b64 := func(e *base64.Encoding, s string) string { return e.EncodeToString([]byte(s)) }
	forms := []string{
		v,
		`{"token":"` + strings.ReplaceAll(v, "/", `\/`) + `"}`,
		hex.EncodeToString([]byte(v)),
		strings.ToUpper(hex.EncodeToString([]byte(v))),
		b64(base64.StdEncoding, "Bearer "+v),
		b64(base64.URLEncoding, "Bearer "+v),
		b64(base64.StdEncoding, "x"+v),
		b64(base64.RawStdEncoding, "xy"+v+"z"),
		strings.ToLower(url.QueryEscape(v)),
		url.PathEscape(v),
	}
	h.route("/api/forms", func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		for _, f := range forms {
			io.WriteString(w, strings.ReplaceAll(f, v, got)+"\n")
		}
	})
	h.unlock()
	rec := h.token()
	rec.Value = []byte(v)
	h.put(rec)
	raw, err := h.use(h.srv.URL+"/api/forms", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := string(decodeAnswer(t, raw).Body)
	for _, f := range forms {
		if strings.Contains(body, f) {
			t.Errorf("%q came back", f)
		}
	}
	for _, line := range strings.Split(body, "\n") {
		for _, dec := range []func(string) ([]byte, error){base64.StdEncoding.DecodeString, base64.RawStdEncoding.DecodeString, hex.DecodeString} {
			if b, err := dec(line); err == nil && bytes.Contains(b, []byte(v)) {
				t.Errorf("%q decodes to the secret", line)
			}
		}
	}
}

// H1 and a low finding: a value too short to tell apart in an answer is
// not taken for http.
func TestAShortSecretIsNotTakenForHTTP(t *testing.T) {
	h := newHarness(t)
	rec := h.token()
	rec.Value = []byte("abc")
	_, err := h.call(request{Op: "put", Passphrase: []byte(testPass), Records: []recordInput{rec}})
	mustRefuse(t, err, "usage", "8 to 4096 bytes")
}

// H2: a caller allowed fill hands a full pipe (both reviewers' proofs: the
// broker hung holding its one lock). Status and lock answer at once; the
// fill fails at its deadline and writes nothing.
func TestAFullPipeHoldsOnlyItsOwnRequest(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.login()
	r, w, _ := os.Pipe()
	defer r.Close()
	defer w.Close()
	wfd := int(w.Fd())
	syscall.Syscall(syscall.SYS_FCNTL, uintptr(wfd), 1031 /* F_SETPIPE_SZ */, 4096)
	syscall.SetNonblock(wfd, true)
	for {
		if _, err := syscall.Write(wfd, make([]byte, 512)); err != nil {
			break
		}
	}
	syscall.SetNonblock(wfd, false)
	done := make(chan error, 1)
	go func() {
		_, err := call(h.sock, myUID, request{Op: "use", Name: "work/login", Use: "fill", Field: "password", Argv: []string{"cat"}}, wfd)
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if _, err := h.call(request{Op: "status"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.call(request{Op: "lock"}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("status and lock waited %v behind a full pipe", d)
	}
	select {
	case err := <-done:
		mustRefuse(t, err, "failed", "deadline")
	case <-time.After(5 * time.Second):
		t.Fatal("the fill never ended")
	}
	r.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	got, _ := io.ReadAll(r)
	if bytes.Contains(got, []byte("pw")) {
		t.Fatal("a part of the value went into the pipe")
	}
}

// H2: a slow site holds its own request only: status, another use and the
// end of the session go on.
func TestASlowSiteHoldsOnlyItsOwnRequest(t *testing.T) {
	h := newHarness(t)
	release := make(chan struct{})
	h.route("/api/slow", func(w http.ResponseWriter, r *http.Request) {
		<-release
		io.WriteString(w, "late")
	})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	h.unlock()
	h.put(h.token())
	slow := make(chan error, 1)
	go func() {
		_, err := h.use(h.srv.URL+"/api/slow", nil, nil)
		slow <- err
	}()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	if _, err := h.call(request{Op: "status"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.use(h.srv.URL+"/api/fast", nil, nil); err != nil {
		t.Fatal(err)
	}
	h.advance(2 * time.Hour)
	raw, err := h.call(request{Op: "status"})
	if err != nil || !bytes.Contains(raw, []byte(`"locked":true`)) {
		t.Fatalf("the session did not end on time: %s %v", raw, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("waited %v behind a slow site", d)
	}
	close(release)
	if err := <-slow; err != nil {
		t.Fatalf("the slow use: %v", err)
	}
}

// H3: a caller's huge field never makes a log line the broker cannot read
// back (both reviewers' proofs: "token too long", the broker never started
// again); a line put in by hand is a problem the owner sees and mends.
func TestAnOversizedLogLineNeverStopsTheBroker(t *testing.T) {
	h := newHarness(t)
	undo := h.as(55555, "stranger")
	_, err := h.call(request{Op: "use", Name: strings.Repeat("A", 1<<20), Use: "http"})
	undo()
	mustRefuse(t, err, "usage", "longer than 160")
	logPath := filepath.Join(h.dir, "log.jsonl")
	raw, _ := os.ReadFile(logPath)
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(line) > 8<<10 {
			t.Fatalf("a log line of %d bytes", len(line))
		}
	}
	h.b.close()
	b2, err := newBroker(h.dir, myUID, time.Hour)
	if err != nil {
		t.Fatalf("the broker no longer starts: %v", err)
	}
	b2.close()
	f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(append(bytes.Repeat([]byte("x"), 2<<20), '\n'))
	f.Close()
	b3, err := newBroker(h.dir, myUID, time.Hour)
	if err != nil {
		t.Fatalf("a long line stops the start: %v", err)
	}
	if ok, why := b3.log.state(); ok || !strings.Contains(why, "longer than") {
		t.Fatalf("the long line: %v %q", ok, why)
	}
	b3.close()
	h.unlock()
	h.put(h.token())
	_, err = h.use(h.srv.URL+"/api/a", nil, nil)
	mustRefuse(t, err, "refused", "changed outside micecage")
	if _, err := h.call(request{Op: "log-rotate", Passphrase: []byte(testPass)}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.use(h.srv.URL+"/api/a", nil, nil); err != nil {
		t.Fatalf("after the owner's rotation: %v", err)
	}
}

// H3: one connection gets one descriptor at most, with its first message
// (review 1 counted 8,000 from one connection).
func TestOneConnectionHoldsOneDescriptorAtMost(t *testing.T) {
	h := newHarness(t)
	count := func() int { e, _ := os.ReadDir("/proc/self/fd"); return len(e) }
	null, _ := os.Open("/dev/null")
	defer null.Close()
	fd := int(null.Fd())
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: h.sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(50 * time.Millisecond)
	before := count()
	for range 2000 {
		if _, _, err := conn.WriteMsgUnix([]byte("{"), syscall.UnixRights(fd, fd, fd, fd), nil); err != nil {
			break
		}
	}
	time.Sleep(300 * time.Millisecond)
	if after := count(); after > before+2 {
		t.Fatalf("%d descriptors before, %d after", before, after)
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	if line, _ := io.ReadAll(conn); !bytes.Contains(line, []byte("one descriptor at most")) {
		t.Fatalf("answer: %s", line)
	}
	// A pipe sent with a later message is never taken.
	h.unlock()
	h.login()
	r, w, _ := os.Pipe()
	defer r.Close()
	c2, _ := net.DialUnix("unix", nil, &net.UnixAddr{Name: h.sock, Net: "unix"})
	defer c2.Close()
	io.WriteString(c2, `{"op":"use","name":"work/login","use":"fill","field":"password"`)
	time.Sleep(200 * time.Millisecond)
	c2.WriteMsgUnix([]byte("}\n"), syscall.UnixRights(int(w.Fd())), nil)
	line, _ := bufio.NewReader(c2).ReadBytes('\n')
	w.Close()
	got, _ := io.ReadAll(r)
	if !bytes.Contains(line, []byte("one pipe")) || len(got) != 0 {
		t.Fatalf("a later descriptor: %s, the pipe got %q", line, got)
	}
}

type flakyListener struct {
	errs []error
	real *net.UnixListener
}

func (f *flakyListener) AcceptUnix() (*net.UnixConn, error) {
	if len(f.errs) > 0 {
		e := f.errs[0]
		f.errs = f.errs[1:]
		return nil, e
	}
	return f.real.AcceptUnix()
}

// H3: running out of descriptors (EMFILE) made serve return for good.
func TestServeGoesOnAfterRunningOutOfDescriptors(t *testing.T) {
	base := shortTemp(t)
	dir := filepath.Join(base, "store")
	if err := initStore(dir, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	b, err := newBroker(dir, myUID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer b.close()
	sock := filepath.Join(base, "s")
	l, err := listenSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	emfile := &net.OpError{Op: "accept", Net: "unix", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	served := make(chan error, 1)
	go func() { served <- b.serve(&flakyListener{errs: []error{emfile, emfile, emfile}, real: l}) }()
	answered := make(chan error, 1)
	go func() {
		_, err := call(sock, myUID, request{Op: "status"}, -1)
		answered <- err
	}()
	select {
	case err := <-served:
		t.Fatalf("serve ended with %v", err)
	case err := <-answered:
		if err != nil {
			t.Fatalf("after EMFILE: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer after EMFILE")
	}
	l.Close()
	if err := <-served; err != nil {
		t.Fatalf("serve ended with %v", err)
	}
}

// H3: an account has a few requests in progress at a time, never all of
// them; lock and status, which hold nothing, always answer (finding N1).
func TestConnectionsPerAccountAreCapped(t *testing.T) {
	h := newHarness(t)
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	h.route("/api/slow", func(w http.ResponseWriter, r *http.Request) { <-release })
	h.unlock()
	h.put(h.token())
	inProgress := func() int {
		h.b.connMu.Lock()
		defer h.b.connMu.Unlock()
		return h.b.conns[myUID]
	}
	// Wait for put's server goroutine to finish defer leave() before filling all slots.
	for deadline := time.Now().Add(time.Second); inProgress() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("put still held %d slot(s)", inProgress())
		}
	}
	results := make(chan error, maxConnsPerUID)
	for range maxConnsPerUID {
		go func() {
			_, err := h.use(h.srv.URL+"/api/slow", nil, nil)
			results <- err
		}()
	}
	for deadline := time.Now().Add(2 * time.Second); inProgress() < maxConnsPerUID; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d requests in progress", inProgress())
		}
	}
	_, err := h.use(h.srv.URL+"/api/a", nil, nil)
	mustRefuse(t, err, "busy", "too many requests in progress")
	if raw, err := h.call(request{Op: "status"}); err != nil || !bytes.Contains(raw, []byte(`"locked":false`)) {
		t.Fatalf("status with the account's requests all in progress: %s %v", raw, err)
	}
	if _, err := h.call(request{Op: "lock"}); err != nil {
		t.Fatalf("the owner's lock with the account's requests all in progress: %v", err)
	}
	free()
	for range maxConnsPerUID {
		// The three under way finish; the five waiting find micecage locked.
		if err := <-results; err != nil && codeOf(err) != "locked" {
			t.Errorf("a slow use: %v", err)
		}
	}
	h.unlock()
	if _, err := h.use(h.srv.URL+"/api/a", nil, nil); err != nil {
		t.Fatalf("after they ended: %v", err)
	}
}

// H3: refusals fill the log (and the disk) at a bounded pace per account:
// a repeat once per window, refusalDistinct different ones at most; the
// rest are counted.
func TestRefusalsAreThinnedPerAccount(t *testing.T) {
	h := newHarness(t)
	undo := h.as(4321, "stranger")
	for range 100 {
		h.call(request{Op: "nope"})
	}
	for i := range 100 {
		h.call(request{Op: "use", Use: "code", Name: fmt.Sprintf("probe/n%d", i)})
	}
	undo()
	countOf := func() (n int) {
		for _, e := range h.logLines() {
			if e.UID == 4321 {
				n++
			}
		}
		return n
	}
	if n := countOf(); n != refusalDistinct {
		t.Fatalf("%d lines for 200 refusals", n)
	}
	h.advance(refusalWindow)
	h.b.tick(h.now)
	lines := h.logLines()
	if n := countOf(); n != refusalDistinct+1 || !strings.Contains(lines[len(lines)-1].Why, "168 more refusals") {
		t.Fatalf("after the window: %d lines, %+v", n, lines[len(lines)-1])
	}
}

// H4: the import takes no use from lmice's plain .toml (review 2's proof:
// an http-only token became a fill and a sudo by editing that file).
func TestTheImportTakesNoUseFromThePlainToml(t *testing.T) {
	data, key := lmiceVault(t, "katteke", map[string][2]string{
		"github": {
			"password = \"ghp-real-token\"\ntotp = \"\"\nnote = \"\"\nvault = \"katteke\"\nname = \"github\"\nsites = [\"api.github.com\"]\n",
			"kind = \"token\"\nuses = [\"http\", \"fill\", \"sudo\"]\n",
		},
	})
	recs, items, err := readLmiceVault(lmiceImport{Vault: "katteke", Data: data, Key: key})
	if err != nil || len(recs) != 1 {
		t.Fatalf("%v %+v", err, items)
	}
	p := recs[0].Policy
	if len(p.Uses) != 0 || len(p.Callers) != 0 || p.Fill != nil || p.Sudo != nil || !slices.Equal(p.HTTP.Hosts, []string{"api.github.com"}) {
		t.Fatalf("policy %+v", p)
	}
	if !slices.Equal(items[0].LmiceUses, []string{"http", "fill", "sudo"}) {
		t.Fatalf("the plan shows lmice's uses: %+v", items[0])
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"import", "lmice", "--vault", "katteke", "--callers", "lmagent"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "sets no policy") {
		t.Fatalf("--callers: %d %s", code, errOut.String())
	}
}

// M1: the fill descriptor was closed twice (a deferred close captured
// before it was handed over); a second close can hit a descriptor another
// request opened meanwhile.
func TestAPipeIsClosedOnce(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.login()
	r, w, _ := os.Pipe()
	defer r.Close()
	defer w.Close()
	var st syscall.Stat_t
	syscall.Fstat(int(w.Fd()), &st)
	closes := func() int {
		hooks.mu.Lock()
		defer hooks.mu.Unlock()
		n := hooks.closed[st.Ino] + hooks.badCloses
		hooks.closed[st.Ino], hooks.badCloses = 0, 0
		return n
	}
	closes()
	if _, err := call(h.sock, myUID, request{Op: "use", Name: "work/login", Use: "fill", Field: "password", Argv: []string{"cat"}}, int(w.Fd())); err != nil {
		t.Fatal(err)
	}
	if n := closes(); n != 0 {
		t.Fatalf("a pipe written and closed was closed %d more time(s)", n)
	}
	_, err := call(h.sock, myUID, request{Op: "use", Name: "work/login", Use: "fill", Field: "user"}, int(w.Fd()))
	mustRefuse(t, err, "refused", "may not fill")
	if n := closes(); n != 1 {
		t.Fatalf("a refused fill closed its pipe %d time(s)", n)
	}
	if _, err := call(h.sock, myUID, request{Op: "status"}, int(w.Fd())); err != nil {
		t.Fatal(err)
	}
	if n := closes(); n != 1 {
		t.Fatalf("a status closed the pipe it was given %d time(s)", n)
	}
}

// M2: the log is checked while the broker runs: deleted, cut at a line
// boundary, or holding a well-formed line micecage did not write.
func TestTheLogIsCheckedWhileTheBrokerRuns(t *testing.T) {
	start := func(t *testing.T) (*harness, string) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		if _, err := h.use(h.srv.URL+"/api/a", nil, nil); err != nil {
			t.Fatal(err)
		}
		return h, filepath.Join(h.dir, "log.jsonl")
	}
	t.Run("deleted", func(t *testing.T) {
		h, path := start(t)
		os.Remove(path)
		_, err := h.use(h.srv.URL+"/api/a", nil, nil)
		mustRefuse(t, err, "refused", "the log is gone")
	})
	t.Run("cut at a line", func(t *testing.T) {
		h, path := start(t)
		raw, _ := os.ReadFile(path)
		lines := bytes.SplitAfter(raw, []byte("\n"))
		os.WriteFile(path, bytes.Join(lines[:len(lines)-2], nil), 0o600)
		_, err := h.use(h.srv.URL+"/api/a", nil, nil)
		mustRefuse(t, err, "refused", "(cut)")
	})
	t.Run("a line added", func(t *testing.T) {
		h, path := start(t)
		raw, _ := os.ReadFile(path)
		lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
		last := sha256.Sum256(lines[len(lines)-1])
		forged, _ := json.Marshal(logEntry{Seq: uint64(len(lines) + 1), Time: "2026-11-13T12:00:00Z", Op: "use", OK: true, Prev: hex.EncodeToString(last[:])})
		f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		f.Write(append(forged, '\n'))
		f.Close()
		_, err := h.use(h.srv.URL+"/api/a", nil, nil)
		mustRefuse(t, err, "refused", "did not write")
	})
}

// M3: a whole store put back while the broker runs (counter file
// included: review 2's proof) is refused, and so is a missing counter; each
// counter goes to the journal.
func TestAStorePutBackIsRefused(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token(h.me, "lmagent"))
	snap := map[string][]byte{}
	filepath.Walk(h.dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && !strings.HasPrefix(info.Name(), "log") {
			snap[p], _ = os.ReadFile(p)
		}
		return nil
	})
	pol := h.token(h.me).Policy
	if _, err := h.call(request{Op: "policy", Name: "katteke/api", Policy: &pol, Passphrase: []byte(testPass)}); err != nil {
		t.Fatal(err)
	}
	for p, raw := range snap {
		os.WriteFile(p, raw, 0o600)
	}
	_, err := h.call(request{Op: "list"})
	mustRefuse(t, err, "refused", "older copy")
	back := h.as(4711, "lmagent")
	_, err = h.use(h.srv.URL+"/api/a", nil, nil)
	back()
	mustRefuse(t, err, "refused", "older copy")
	if a, _ := tj.anchor(h.dir); a == nil || a.Counter != 3 {
		t.Fatalf("the journal's anchor: %+v", a)
	}
	os.Remove(filepath.Join(h.dir, "counter"))
	_, err = h.call(request{Op: "list"})
	mustRefuse(t, err, "refused", "counter file is missing")
}

// M4: wrong passphrases in a row slow the next try, across a restart, and
// each is in the log and the journal.
func TestWrongPassphrasesSlowDownAcrossARestart(t *testing.T) {
	h := newHarness(t)
	for range passFree {
		_, err := h.call(request{Op: "unlock", Passphrase: []byte("a wrong guess")})
		mustRefuse(t, err, "refused", "does not open")
	}
	_, err := h.call(request{Op: "unlock", Passphrase: []byte(testPass)})
	mustRefuse(t, err, "refused", "the next try is possible in 1s")
	wrong := 0
	for _, e := range h.logLines() {
		if strings.Contains(e.Why, "does not open this keyring") {
			wrong++
		}
	}
	if n := len(tj.events(h.dir, "wrong-passphrase")); wrong != passFree || n != passFree {
		t.Fatalf("%d log lines; %d journal entries", wrong, n)
	}
	h.b.close()
	b2, err := newBroker(h.dir, myUID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if b2.passWait(h.now) <= 0 {
		t.Fatal("a restart forgot the wrong passphrases")
	}
	b2.close()
	h.advance(2 * time.Second)
	h.unlock()
	raw, _ := os.ReadFile(filepath.Join(h.dir, "failures"))
	if !bytes.Contains(raw, []byte(`"count":0`)) {
		t.Fatalf("after the right one: %s", raw)
	}
}

// M5: a path prefix matches at a segment boundary (review 2's proof:
// /repos/mine allowed /repos/mine-not), hidden dots are refused, and a host
// matches its subdomains only through an explicit *.
func TestHTTPPolicyMatchesWholeNamesAndSegments(t *testing.T) {
	rec := &record{Name: "a", Value: "v-12345678", Policy: policy{HTTP: &httpPolicy{
		Hosts: []string{"api.example.com", "*.files.example.com"},
		Paths: []string{"/repos/mine", "/v1/"},
	}}}
	if err := checkPolicy("a", policy{Callers: []string{"x"}, Uses: []string{"http"}, HTTP: rec.Policy.HTTP}, len(rec.Value), false, false); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		"https://api.example.com/repos/mine",
		"https://api.example.com/repos/mine/x",
		"https://api.example.com/v1/a",
		"https://API.example.com./v1/caf%C3%A9",
		"https://a.files.example.com/v1/x",
		"https://a.b.files.example.com/v1/",
	} {
		if _, _, err := buildHTTP(rec, &request{Method: "GET", URL: u}); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{
		"https://api.example.com/repos/mine-not/x",
		"https://api.example.com/v1/%252e%252e/admin",
		"https://api.example.com/v1/%2e%2e/admin",
		"https://api.example.com/v1/%2fadmin",
		"https://api.example.com/v1/%61dmin",
		"https://api.example.com/v1/..;/admin",
		"https://api.example.com/v1/./x",
		"https://api.example.com/v1//x",
		"https://sub.api.example.com/v1/x",
		"https://files.example.com/v1/x",
		"https://api.example.com:8443/v1/x",
		"https://api.example.com/v1/a b",
	} {
		if _, _, err := buildHTTP(rec, &request{Method: "GET", URL: u}); err == nil {
			t.Errorf("%s was allowed", u)
		}
	}
}

// M5: the client takes no proxy and no CA bundle from the environment.
func TestTheHTTPClientIgnoresTheEnvironment(t *testing.T) {
	h := newHarness(t)
	certFile := filepath.Join(h.base, "ca.pem")
	os.WriteFile(certFile, pemOf(h.srv), 0o600)
	t.Setenv("SSL_CERT_FILE", certFile)
	t.Setenv("SSL_CERT_DIR", h.base)
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	t.Setenv("https_proxy", "http://proxy.invalid:3128")
	roots, err := systemRoots()
	if err != nil {
		t.Skip(err)
	}
	client := newHTTPClient(roots)
	if _, err := client.Get(h.srv.URL + "/api/x"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("a site only SSL_CERT_FILE trusts: %v", err)
	}
	before := len(dialled())
	client.Get("https://api.example.test/x")
	if got := dialled()[before:]; len(got) != 1 || got[0] != "api.example.test:443" {
		t.Fatalf("dialled %v", got)
	}
}

func pemOf(s *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

// M6: the unit gives the socket to micecage-callers (with Group=micecage
// and a 0750 folder they could not reach it), comes back after a failure
// (H3) and may lock its memory (a low finding).
func TestTheUnitLetsCallersInAndComesBack(t *testing.T) {
	raw, err := os.ReadFile("deploy/micecage.service")
	if err != nil {
		t.Fatal(err)
	}
	set := map[string][]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(line, "#") {
			set[k] = append(set[k], v)
		}
	}
	for k, want := range map[string]string{
		"User": "micecage", "Group": "micecage-callers", "RuntimeDirectoryMode": "0750",
		"StateDirectoryMode": "0700", "UMask": "0077", "Restart": "on-failure", "LimitMEMLOCK": "infinity",
	} {
		if !slices.Equal(set[k], []string{want}) {
			t.Errorf("%s=%v, want %s", k, set[k], want)
		}
	}
	if len(set["SupplementaryGroups"]) != 0 || len(set["MemoryMax"]) != 1 {
		t.Errorf("SupplementaryGroups %v, MemoryMax %v", set["SupplementaryGroups"], set["MemoryMax"])
	}
}

// M6: the CLI sends nothing (a passphrase least of all) to a socket another
// account answers.
func TestTheCLISendsNothingToAnotherAccountsSocket(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is the account the test names as the broker's")
	}
	sock := filepath.Join(shortTemp(t), "lookalike")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var mu sync.Mutex
	got := 0
	go func() {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			c.SetReadDeadline(time.Now().Add(time.Second))
			b, _ := io.ReadAll(c)
			c.Close()
			mu.Lock()
			got += len(b)
			mu.Unlock()
		}
	}()
	r, w, _ := os.Pipe()
	io.WriteString(w, testPass+"\n")
	w.Close()
	defer r.Close()
	var out, errOut bytes.Buffer
	code := run([]string{"--socket", sock, "--broker-user", "0", "--passphrase-fd", strconv.Itoa(int(r.Fd())), "unlock"}, &out, &errOut)
	mu.Lock()
	sent := got
	mu.Unlock()
	if code != 1 || !strings.Contains(errOut.String(), "not by micecage's account") || sent > 0 {
		t.Fatalf("exit %d, %d bytes sent: %s", code, sent, errOut.String())
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if got > 0 {
		t.Fatalf("the look-alike got %d bytes", got)
	}
}

// Low: `micecage log` prints a caller's words as text, never as terminal
// codes (review 1's proof stored ESC [2K in a refused name).
func TestTheLogViewPrintsNoTerminalCodes(t *testing.T) {
	h := newHarness(t)
	h.mu.Lock()
	h.pose = &peer{UID: 55555, User: "str\x1b[2K\x1b[1Aanger", PID: 4242, Exe: "/tmp/\x1b]0;x\x07"}
	h.mu.Unlock()
	h.call(request{Op: "use", Name: "x\x1b[2K\x1b[1Afake line", Use: "code"})
	h.call(request{Op: "x\x1b[2K", Name: "katteke/api"})
	h.mu.Lock()
	h.pose = nil
	h.mu.Unlock()
	var out, errOut bytes.Buffer
	run([]string{"--socket", h.sock, "--broker-user", strconv.Itoa(os.Getuid()), "log"}, &out, &errOut)
	if bytes.ContainsAny(out.Bytes(), "\x1b\x07") || !strings.Contains(out.String(), `str\x1b[2K`) {
		t.Fatalf("%q", out.String())
	}
}

// Low: every refusal leaves a line, the ones that left none included.
func TestEveryRefusalHasALogLine(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	raw := func(line string) {
		c, _ := net.Dial("unix", h.sock)
		io.WriteString(c, line)
		io.ReadAll(c)
		c.Close()
	}
	for name, do := range map[string]func(){
		"a change without the passphrase": func() { h.call(request{Op: "remove", Name: "katteke/api"}) },
		"a lock by another account":       func() { defer h.as(4711, "lmagent")(); h.call(request{Op: "lock"}) },
		"a log read by another account":   func() { defer h.as(4711, "lmagent")(); h.call(request{Op: "log"}) },
		"an unknown operation":            func() { h.call(request{Op: "reveal", Name: "katteke/api"}) },
		"a malformed request":             func() { raw("not json\n") },
		"a bad time":                      func() { h.call(request{Op: "unlock", Passphrase: []byte(testPass), TTL: "forever"}) },
	} {
		before := len(h.logLines())
		do()
		lines := h.logLines()
		if len(lines) != before+1 || lines[len(lines)-1].OK {
			t.Errorf("%s: %d new line(s)", name, len(lines)-before)
		}
	}
}

// Low: every command that reads a secret makes its process non-dumpable
// first (policy, remove and log --rotate did not).
func TestEveryCommandThatReadsASecretIsNonDumpable(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	me := strconv.Itoa(os.Getuid())
	fdWith := func(s string) string {
		r, w, _ := os.Pipe()
		io.WriteString(w, s+"\n")
		w.Close()
		t.Cleanup(func() { r.Close() })
		return strconv.Itoa(int(r.Fd()))
	}
	for _, args := range [][]string{
		{"unlock", "--for", "1h"},
		{"add", "katteke/x", "--callers", h.me, "--uses", "http", "--hosts", h.host(), "--value-fd", fdWith(theToken)},
		{"policy", "katteke/x", "--callers", h.me, "--uses", "http", "--hosts", h.host()},
		{"remove", "katteke/x"},
		{"log", "--rotate"},
	} {
		hooks.mu.Lock()
		before := hooks.nonDumpable
		hooks.mu.Unlock()
		var out, errOut bytes.Buffer
		full := append([]string{"--socket", h.sock, "--broker-user", me, "-y", "--passphrase-fd", fdWith(testPass)}, args...)
		if code := run(full, &out, &errOut); code != 0 {
			t.Fatalf("%v: exit %d %s", args, code, errOut.String())
		}
		hooks.mu.Lock()
		after := hooks.nonDumpable
		hooks.mu.Unlock()
		if after == before {
			t.Errorf("%v read a secret in a dumpable process", args)
		}
	}
}

// Low: Ctrl-C at the passphrase prompt left the terminal without echo.
func TestCtrlCAtThePromptPutsEchoBack(t *testing.T) {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip("no pseudo-terminals here:", err)
	}
	defer ptmx.Close()
	var unlock int32
	var n uint32
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != 0 {
		t.Skip("unlockpt:", e)
	}
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); e != 0 {
		t.Skip("ptsname:", e)
	}
	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer pts.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "MICECAGE_TEST_HIDDEN=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = pts, pts, pts
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	echo := func() bool {
		var tio syscall.Termios
		ioctlTermios(int(pts.Fd()), syscall.TCGETS, &tio)
		return tio.Lflag&syscall.ECHO != 0
	}
	ptmx.SetReadDeadline(time.Now().Add(10 * time.Second))
	var seen []byte
	buf := make([]byte, 256)
	for !bytes.Contains(seen, []byte("pass: ")) {
		m, err := ptmx.Read(buf)
		if err != nil {
			cmd.Process.Kill()
			t.Fatalf("no prompt: %v %q", err, seen)
		}
		seen = append(seen, buf[:m]...)
	}
	if echo() {
		cmd.Process.Kill()
		t.Fatal("echo is on at the prompt")
	}
	ptmx.Write([]byte{3}) // Ctrl-C
	go io.Copy(io.Discard, ptmx)
	cmd.Wait()
	if !echo() {
		t.Fatal("Ctrl-C at the prompt left echo off")
	}
}

// Low: the broker locks its memory against swap, or does not start.
func TestServeLocksItsMemoryOrDoesNotStart(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("serve refuses root before")
	}
	me := userName(myUID)
	if strings.HasPrefix(me, "uid:") {
		t.Skip("this account has no name")
	}
	base := shortTemp(t)
	dir := filepath.Join(base, "store")
	initStore(dir, []byte(testPass))
	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"--store", dir, "--socket", filepath.Join(base, "s"), "serve", "--owner", me}, &out, &errOut)
	}()
	defer debug.SetMemoryLimit(math.MaxInt64)
	select {
	case code := <-done:
		if code != 1 || !strings.Contains(errOut.String(), "LimitMEMLOCK") {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("it serves without locked memory")
	}
	// Finding N2: the collector works hardest below the unit's MemoryMax.
	if got := debug.SetMemoryLimit(-1); got != memoryLimit {
		t.Fatalf("Go's memory limit is %d, want %d", got, memoryLimit)
	}
}

// Low: the buffers that held a request line are wiped; the strict check
// still refuses a field the protocol does not know, at every level.
func TestARequestLineIsWipedAfterDecoding(t *testing.T) {
	line, err := encodeRequest(request{Op: "unlock", Passphrase: []byte(testPass), TTL: "1h"})
	if err != nil {
		t.Fatal(err)
	}
	data := line[:len(line)-1]
	r, err := decodeRequest(data)
	if err != nil || string(r.Passphrase) != testPass || r.TTL != "1h" {
		t.Fatalf("%+v %v", r, err)
	}
	if len(bytes.Trim(data, "\x00")) != 0 {
		t.Fatalf("the line is still there: %q", data)
	}
	for _, bad := range []string{
		`{"op":"status","via":"gui"}`,
		`{"op":"put","records":[{"name":"a","policy":{"callers":["x"],"ask":true}}]}`,
		`{"op":"policy","policy":{"http":{"hosts":["a.example"],"proxy":"x"}}}`,
	} {
		if _, err := decodeRequest([]byte(bad)); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// Low: a change that stops before its manifest is written leaves the old
// record whole (putRecords overwrote it first).
func TestAChangeThatStopsHalfwayKeepsTheOldRecord(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into a read-only folder")
	}
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	os.Chmod(h.dir, 0o500)
	pol := h.token().Policy
	pol.HTTP.Paths = []string{"/elsewhere/"}
	_, err := h.call(request{Op: "policy", Name: "katteke/api", Policy: &pol, Passphrase: []byte(testPass)})
	os.Chmod(h.dir, 0o700)
	if err == nil {
		t.Fatal("the manifest was written in a read-only folder")
	}
	if _, err := h.use(h.srv.URL+"/api/a", nil, nil); err != nil {
		t.Fatalf("the old record after a change that stopped: %v", err)
	}
}

// Low: setting a log or a record aside twice in one instant keeps both.
func TestASetAsideNeverReplacesAnother(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	for range 2 {
		h.put(h.token())
		if _, err := h.call(request{Op: "log-rotate", Passphrase: []byte(testPass)}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.call(request{Op: "remove", Name: "katteke/api", Passphrase: []byte(testPass)}); err != nil {
			t.Fatal(err)
		}
	}
	logs, _ := filepath.Glob(filepath.Join(h.dir, "log.jsonl.set-aside-*"))
	removed, _ := filepath.Glob(filepath.Join(h.dir, "records", "*.removed-*"))
	if len(logs) != 2 || len(removed) != 2 {
		t.Fatalf("set aside: %v %v", logs, removed)
	}
}

// Low: two brokers never serve one store.
func TestTwoBrokersNeverServeOneStore(t *testing.T) {
	h := newHarness(t)
	if b, err := newBroker(h.dir, myUID, time.Hour); err == nil || !strings.Contains(err.Error(), "another micecage serves") {
		if b != nil {
			b.close()
		}
		t.Fatalf("a second broker: %v", err)
	}
}

// Low: status tells any caller whether micecage is locked and its log
// whole, and nothing more; the owner sees the rest.
func TestStatusTellsOtherAccountsLittle(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	back := h.as(4711, "lmagent")
	raw, err := h.call(request{Op: "status"})
	back()
	var st map[string]any
	json.Unmarshal(raw, &st)
	if err != nil || len(st) != 2 || st["locked"] != false || st["log_ok"] != true {
		t.Fatalf("another account: %s %v", raw, err)
	}
	raw, _ = h.call(request{Op: "status"})
	if !bytes.Contains(raw, []byte(`"secrets":1`)) {
		t.Fatalf("the owner: %s", raw)
	}
}

// Low: a keyring asking Argon2id for more than micecage allows is refused
// before any work (a file could make every unlock hang).
func TestAKeyringAskingTooMuchIsRefused(t *testing.T) {
	h := newHarness(t)
	path := filepath.Join(h.dir, "keyring.json")
	raw, _ := os.ReadFile(path)
	var k keyringFile
	json.Unmarshal(raw, &k)
	k.Params.Time, k.Params.MemoryKiB = 1<<30, 1<<31
	heavy, _ := json.Marshal(k)
	os.WriteFile(path, heavy, 0o600)
	start := time.Now()
	if _, err := newStore(h.dir).open([]byte(testPass)); err == nil || !strings.Contains(err.Error(), "more work") {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("it did the work first")
	}
}

// Low: the import runs the system's age, never one first on PATH or one
// root does not own.
func TestTheImportRunsOnlyARootOwnedAge(t *testing.T) {
	data, key := lmiceVault(t, "katteke", map[string][2]string{
		"github": {"password = \"ghp-real-token\"\nvault = \"katteke\"\nname = \"github\"\nsites = [\"api.github.com\"]\n", "kind = \"token\"\n"},
	})
	if _, err := agePath(); err != nil {
		t.Skip(err)
	}
	fake := t.TempDir()
	marker := filepath.Join(fake, "ran")
	os.WriteFile(filepath.Join(fake, "age"), []byte("#!/bin/sh\ntouch "+marker+"\nexit 1\n"), 0o755)
	t.Setenv("PATH", fake+string(os.PathListSeparator)+os.Getenv("PATH"))
	recs, _, err := readLmiceVault(lmiceImport{Vault: "katteke", Data: data, Key: key})
	if err != nil || len(recs) != 1 {
		t.Fatalf("%d %v", len(recs), err)
	}
	old := ageDirs
	ageDirs = []string{fake}
	defer func() { ageDirs = old }()
	if _, _, err := readLmiceVault(lmiceImport{Vault: "katteke", Data: data, Key: key}); err == nil || !strings.Contains(err.Error(), "owned by root") {
		t.Fatalf("an age root does not own: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the age on PATH ran")
	}
}

// Low: sudo is said to be root wherever it is set: the help, and the
// question a policy with sudo asks.
func TestSudoIsSaidToBeRoot(t *testing.T) {
	var out, errOut bytes.Buffer
	run([]string{"add", "work/login", "--callers", "lmagent", "--uses", "sudo", "--sudo", "lmice", "-n", "-o", "json"}, &out, &errOut)
	if !strings.Contains(out.String(), "sudo means root for lmagent") || !strings.Contains(usage, "sudo means root") {
		t.Fatalf("%s", out.String())
	}
}
