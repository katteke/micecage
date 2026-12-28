package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const testPass = "correct horse battery staple"

func TestMain(m *testing.M) {
	// The child TestCtrlCAtThePromptPutsEchoBack starts on a terminal.
	if os.Getenv("MICECAGE_TEST_HIDDEN") == "1" {
		readHidden("pass: ")
		os.Exit(0)
	}
	// Argon2id at 64 MiB per derivation would make the suite slow; the
	// tests use 1 MiB, and TestAWeakerKeyringIsRefused checks the rule.
	kdfDefault = kdfParams{Time: 3, MemoryKiB: 1024, Threads: 1}
	kdfMinimum = kdfDefault
	// The tests keep their own journal, never the system's.
	journalSink = tj.send
	readAnchor = tj.anchor
	lockAllMemory = func() error { return errors.New("the tests never lock their own memory") }
	pipeTimeout = 300 * time.Millisecond
	slotWait = 2 * time.Second
	// The hooks below are set once, here, and only read after: a test
	// never races a broker of another test for them.
	realDial := dialContext
	dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		hooks.mu.Lock()
		hooks.dialled = append(hooks.dialled, addr)
		hooks.mu.Unlock()
		// Tests reach their own sites only, never the network.
		if host, _, _ := net.SplitHostPort(addr); host != "127.0.0.1" && host != "::1" {
			return nil, fmt.Errorf("a test dials loopback only, not %s", addr)
		}
		return realDial(ctx, network, addr)
	}
	closeFD = func(fd int) error {
		var st syscall.Stat_t
		known := syscall.Fstat(fd, &st) == nil
		err := syscall.Close(fd)
		hooks.mu.Lock()
		if known {
			hooks.closed[st.Ino]++
		}
		if errors.Is(err, syscall.EBADF) {
			hooks.badCloses++ // a descriptor closed already
		}
		hooks.mu.Unlock()
		return err
	}
	makeNonDumpable = func() error {
		hooks.mu.Lock()
		hooks.nonDumpable++
		hooks.mu.Unlock()
		return noDumps()
	}
	os.Exit(m.Run())
}

// testJournal is the tests' journal: what micecage writes there, and the
// newest anchor of a store read back from it, as journalctl would.
type testJournal struct {
	mu      sync.Mutex
	entries []map[string]string
}

var tj testJournal

func (j *testJournal) send(fields []jfield) {
	e := map[string]string{}
	for _, f := range fields {
		e[f.key] = f.value
	}
	j.mu.Lock()
	j.entries = append(j.entries, e)
	j.mu.Unlock()
}

// events are a store's entries of one event, oldest first.
func (j *testJournal) events(store, event string) []map[string]string {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []map[string]string
	for _, e := range j.entries {
		if e["MICECAGE_STORE"] == store && e["MICECAGE_EVENT"] == event {
			out = append(out, e)
		}
	}
	return out
}

func (j *testJournal) anchor(store string) (*anchor, error) {
	ev := j.events(store, "anchor")
	if len(ev) == 0 {
		return nil, nil
	}
	raw, _ := json.Marshal(ev[len(ev)-1])
	return parseAnchor(raw)
}

// hooks is what the test hooks saw.
var hooks = struct {
	mu          sync.Mutex
	dialled     []string
	closed      map[uint64]int
	badCloses   int
	nonDumpable int
}{closed: map[uint64]int{}}

type harness struct {
	t      *testing.T
	base   string
	dir    string
	sock   string
	b      *broker
	l      *net.UnixListener
	mu     sync.Mutex
	now    time.Time
	pose   *peer
	me     string
	srv    *httptest.Server
	other  *httptest.Server
	hits   map[string]int
	routes map[string]http.HandlerFunc
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "kb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	h := &harness{t: t, base: base, dir: filepath.Join(base, "store"), sock: filepath.Join(base, "s"), now: time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC), hits: map[string]int{}, routes: map[string]http.HandlerFunc{}}
	h.me = userName(uint32(os.Getuid()))
	if err := initStore(h.dir, []byte(testPass)); err != nil {
		t.Fatal(err)
	}
	// The site a secret is sent to: it echoes what it was sent, so a test
	// sees whether the secret would come back.
	h.other = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.hits["other"]++
		h.mu.Unlock()
		io.WriteString(w, "other got "+r.Header.Get("Authorization"))
	}))
	h.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.hits[r.URL.Path]++
		route := h.routes[r.URL.Path]
		h.mu.Unlock()
		if route != nil {
			route(w, r)
			return
		}
		if r.URL.Path == "/api/redirect" {
			http.Redirect(w, r, h.other.URL+"/steal", http.StatusFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Echo", r.Header.Get("Authorization")+r.Header.Get("X-Api-Key"))
		fmt.Fprintf(w, "auth=%s key=%s query=%s body=%s", r.Header.Get("Authorization"), r.Header.Get("X-Api-Key"), r.URL.RawQuery, body)
	}))
	t.Cleanup(h.srv.Close)
	t.Cleanup(h.other.Close)
	h.start()
	t.Cleanup(h.stop)
	return h
}

// start runs a broker on the harness's store and socket.
func (h *harness) start() {
	h.t.Helper()
	b, err := newBroker(h.dir, myUID, 24*time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	b.now = func() time.Time { h.mu.Lock(); defer h.mu.Unlock(); return h.now }
	b.peerOf = func(c *net.UnixConn) (peer, error) {
		h.mu.Lock()
		pose := h.pose
		h.mu.Unlock()
		if pose != nil {
			return *pose, nil
		}
		return peerCred(c)
	}
	// micecage's own client, trusting the test sites only.
	b.client = newHTTPClient(testRoots(h.srv, h.other))
	l, err := listenSocket(h.sock)
	if err != nil {
		b.close()
		h.t.Fatal(err)
	}
	h.b, h.l = b, l
	go b.serve(l)
}

// stop ends the broker as systemd's stop would: no more connections, the
// store anchored and let go.
func (h *harness) stop() {
	h.l.Close()
	h.b.close()
}

// restart is a stop and a start on the same store.
func (h *harness) restart() {
	h.t.Helper()
	h.stop()
	h.start()
}

// answer is an http use's answer as the socket carries it, its body
// decoded.
type answer struct {
	Status    int
	Header    map[string][]string
	Truncated bool
	Body      []byte
}

func decodeAnswer(t *testing.T, raw json.RawMessage) answer {
	t.Helper()
	var a struct {
		Status    int                 `json:"status"`
		Header    map[string][]string `json:"header"`
		Truncated bool                `json:"truncated"`
		Body64    *string             `json:"body_base64"`
		Body      *string             `json:"body"`
	}
	if err := json.Unmarshal(raw, &a); err != nil || a.Body64 == nil || a.Body != nil {
		t.Fatalf("not an answer with body_base64 alone: %v %.200s", err, raw)
	}
	body, err := base64.StdEncoding.DecodeString(*a.Body64)
	if err != nil {
		t.Fatalf("body_base64: %v", err)
	}
	return answer{a.Status, a.Header, a.Truncated, body}
}

func testRoots(servers ...*httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, s := range servers {
		pool.AddCert(s.Certificate())
	}
	return pool
}

// route answers one path of the test site with f.
func (h *harness) route(path string, f http.HandlerFunc) {
	h.mu.Lock()
	h.routes[path] = f
	h.mu.Unlock()
}

var myUID = uint32(os.Getuid())

func (h *harness) host() string { return strings.TrimPrefix(h.srv.URL, "https://") }

func (h *harness) call(r request) (json.RawMessage, error) { return call(h.sock, myUID, r, -1) }

func (h *harness) as(uid uint32, name string) func() {
	h.mu.Lock()
	h.pose = &peer{UID: uid, User: name, PID: 4242}
	h.mu.Unlock()
	return func() { h.mu.Lock(); h.pose = nil; h.mu.Unlock() }
}

func (h *harness) advance(d time.Duration) { h.mu.Lock(); h.now = h.now.Add(d); h.mu.Unlock() }

func (h *harness) unlock() {
	h.t.Helper()
	if _, err := h.call(request{Op: "unlock", Passphrase: []byte(testPass), TTL: "1h"}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) put(in ...recordInput) {
	h.t.Helper()
	if _, err := h.call(request{Op: "put", Passphrase: []byte(testPass), Records: in}); err != nil {
		h.t.Fatal(err)
	}
}

const theToken = "test-token-value"

func (h *harness) token(callers ...string) recordInput {
	if len(callers) == 0 {
		callers = []string{h.me}
	}
	return recordInput{Name: "katteke/api", Kind: "token", User: "bot", Value: []byte(theToken), Policy: policy{
		Callers: callers, Uses: []string{"http"},
		HTTP: &httpPolicy{Hosts: []string{h.host()}, Paths: []string{"/api/"}, Methods: []string{"GET", "POST"}},
	}}
}

func codeOf(err error) string {
	var oe *opError
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}

func mustRefuse(t *testing.T, err error, code, says string) {
	t.Helper()
	if err == nil || codeOf(err) != code || !strings.Contains(err.Error(), says) {
		t.Fatalf("want %s %q, got %v (%s)", code, says, err, codeOf(err))
	}
}

// Finding 1 (no password protects anything): the key exists only wrapped
// by the passphrase, and nothing opens without it.
func TestTheKeyringOpensOnlyWithThePassphrase(t *testing.T) {
	h := newHarness(t)
	s := newStore(h.dir)
	if _, err := s.open([]byte("wrong passphrase")); !errors.Is(err, errPassphrase) {
		t.Fatalf("a wrong passphrase: %v", err)
	}
	key, err := s.open([]byte(testPass))
	if err != nil || len(key) != 32 {
		t.Fatalf("the passphrase: %v", err)
	}
	_, err = h.call(request{Op: "unlock", Passphrase: []byte("wrong passphrase")})
	mustRefuse(t, err, "refused", "does not open")
	if err := initStore(filepath.Join(h.base, "short"), []byte("short")); err == nil {
		t.Fatal("a passphrase under 12 characters was taken")
	}
	if err := initStore(h.dir, []byte(testPass)); err == nil {
		t.Fatal("a second keyring over the first")
	}
}

// A keyring someone wrote with less Argon2id work is refused, so the cost
// of guessing never drops.
func TestAWeakerKeyringIsRefused(t *testing.T) {
	h := newHarness(t)
	path := filepath.Join(h.dir, "keyring.json")
	raw, _ := os.ReadFile(path)
	var k keyringFile
	json.Unmarshal(raw, &k)
	k.Params.MemoryKiB = 8
	weak, _ := json.Marshal(k)
	os.WriteFile(path, weak, 0o600)
	if _, err := newStore(h.dir).open([]byte(testPass)); err == nil || !strings.Contains(err.Error(), "less work") {
		t.Fatalf("weaker settings: %v", err)
	}
	old := kdfMinimum
	defer func() { kdfMinimum = old }()
	kdfMinimum = kdfParams{Time: 3, MemoryKiB: 64 * 1024, Threads: 1}
	os.WriteFile(path, raw, 0o600)
	if _, err := newStore(h.dir).open([]byte(testPass)); err == nil || !strings.Contains(err.Error(), "less work") {
		t.Fatalf("below the shipped minimum: %v", err)
	}
}

// Findings 1 and 10: no file holds a value, the passphrase or a key in
// plain, files are 0600 and folders 0700; a store others can enter is
// refused.
func TestNothingIsWrittenInPlain(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	if _, err := h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/x"}); err != nil {
		t.Fatal(err)
	}
	filepath.Walk(h.dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		if info.IsDir() && info.Mode().Perm() != 0o700 || !info.IsDir() && info.Mode().Perm() != 0o600 {
			t.Errorf("%s is %v", p, info.Mode().Perm())
		}
		if !info.IsDir() {
			raw, _ := os.ReadFile(p)
			for _, plain := range []string{theToken, testPass, base64.StdEncoding.EncodeToString([]byte(theToken))} {
				if bytes.Contains(raw, []byte(plain)) {
					t.Errorf("%s holds %q", p, plain)
				}
			}
		}
		return nil
	})
	os.Chmod(h.dir, 0o750)
	if _, err := newBroker(h.dir, uint32(os.Getuid()), time.Hour); err == nil || !strings.Contains(err.Error(), "only its own account") {
		t.Fatalf("a store others can enter: %v", err)
	}
}

// Findings 2, 3 and 4: who asks is the kernel's answer, never a label; only
// the owner's account unlocks and changes, and a change needs the
// passphrase each time, so an agent sharing the account can use but never
// change.
func TestOnlyTheOwnerUnlocksAndChanges(t *testing.T) {
	h := newHarness(t)
	back := h.as(4711, "lmagent")
	_, err := h.call(request{Op: "unlock", Passphrase: []byte(testPass)})
	mustRefuse(t, err, "refused", "only the owner")
	_, err = h.call(request{Op: "put", Passphrase: []byte(testPass), Records: []recordInput{h.token("lmagent")}})
	mustRefuse(t, err, "refused", "only the owner")
	_, err = h.call(request{Op: "lock"})
	mustRefuse(t, err, "refused", "only the owner")
	_, err = h.call(request{Op: "log"})
	mustRefuse(t, err, "refused", "only the owner")
	back()
	h.unlock()
	// Unlocked, the owner's own account still needs the passphrase to change.
	_, err = h.call(request{Op: "put", Records: []recordInput{h.token()}})
	mustRefuse(t, err, "refused", "needs the passphrase")
	_, err = h.call(request{Op: "put", Passphrase: []byte("guess"), Records: []recordInput{h.token()}})
	mustRefuse(t, err, "refused", "does not open")
	h.put(h.token())
	_, err = h.call(request{Op: "policy", Name: "katteke/api", Policy: &policy{Callers: []string{"lmagent"}, Uses: []string{"http"}, HTTP: &httpPolicy{Hosts: []string{"evil.example"}}}})
	mustRefuse(t, err, "refused", "needs the passphrase")
	_, err = h.call(request{Op: "remove", Name: "katteke/api"})
	mustRefuse(t, err, "refused", "needs the passphrase")
	// A request naming who it is, as the old vault's labels did, is refused.
	conn, _ := net.Dial("unix", h.sock)
	io.WriteString(conn, `{"op":"status","via":"gui","asked_by":"alex"}`+"\n")
	line, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.Contains(string(line), "unknown field") {
		t.Fatalf("a labelled request: %s", line)
	}
}

func TestALockedBrokerUsesNothingAndLocksByItself(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	if _, err := h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/a"}); err != nil {
		t.Fatal(err)
	}
	h.advance(61 * time.Minute)
	_, err := h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/a"})
	mustRefuse(t, err, "locked", "locked")
	h.unlock()
	if _, err := h.call(request{Op: "lock"}); err != nil {
		t.Fatal(err)
	}
	_, err = h.call(request{Op: "list"})
	mustRefuse(t, err, "locked", "locked")
	// An unlock never lasts longer than the broker's limit.
	h.b.mu.Lock()
	h.b.maxUnlock = 2 * time.Hour
	h.b.mu.Unlock()
	raw, _ := h.call(request{Op: "unlock", Passphrase: []byte(testPass), TTL: "999h"})
	var st struct{ Until string }
	json.Unmarshal(raw, &st)
	if until, _ := time.Parse(time.RFC3339, st.Until); until.Sub(h.now) != 2*time.Hour {
		t.Fatalf("unlocked until %s", st.Until)
	}
}

// Finding 5: there is no reveal. No operation returns a value, and list
// shows what a secret is for, never what it is.
func TestThereIsNoWayToReadAValue(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	for _, op := range []string{"reveal", "show", "get", "value", "export", "dump"} {
		_, err := h.call(request{Op: op, Name: "katteke/api"})
		mustRefuse(t, err, "usage", "no operation")
	}
	raw, err := h.call(request{Op: "list"})
	if err != nil || bytes.Contains(raw, []byte(theToken)) || !bytes.Contains(raw, []byte("katteke/api")) {
		t.Fatalf("list: %s %v", raw, err)
	}
	_, err = h.call(request{Op: "use", Name: "katteke/api", Use: "run"})
	mustRefuse(t, err, "usage", "http, code, fill or sudo")
}

func TestCallersAndUsesComeFromThePolicy(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token("lmagent"))
	_, err := h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/a"})
	mustRefuse(t, err, "refused", "may not use")
	back := h.as(4711, "lmagent")
	defer back()
	if _, err := h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/a"}); err != nil {
		t.Fatal(err)
	}
	_, err = h.call(request{Op: "use", Name: "katteke/api", Use: "code"})
	mustRefuse(t, err, "refused", "has no code use")
	raw, _ := h.call(request{Op: "list"})
	if !bytes.Contains(raw, []byte("katteke/api")) {
		t.Fatalf("a caller sees its secrets: %s", raw)
	}
	back()
	h.as(4712, "someone")
	raw, _ = h.call(request{Op: "list"})
	if bytes.Contains(raw, []byte("katteke/api")) {
		t.Fatalf("another account sees it: %s", raw)
	}
	_, err = h.call(request{Op: "use", Name: "nope/none", Use: "code"})
	mustRefuse(t, err, "not_found", "no secret")
}

// Findings 4 and 8: a secret goes only to its hosts and paths over https,
// with its methods; a caller cannot add a host, change the auth or send it
// elsewhere.
func TestHTTPGoesOnlyWhereThePolicySays(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	u, _ := url.Parse(h.srv.URL)
	cases := map[string]request{
		"http:// address":        {Method: "GET", URL: "http://" + h.host() + "/api/a"},
		"another host":           {Method: "GET", URL: "https://example.com/api/a"},
		"a lookalike host":       {Method: "GET", URL: "https://evil" + u.Hostname() + ":" + u.Port() + "/api/a"},
		"another port":           {Method: "GET", URL: "https://" + u.Hostname() + ":1/api/a"},
		"a path outside":         {Method: "GET", URL: h.srv.URL + "/admin"},
		"a dot-dot path":         {Method: "GET", URL: h.srv.URL + "/api/../admin"},
		"an encoded dot":         {Method: "GET", URL: h.srv.URL + "/api/%2e%2e/admin"},
		"a user name":            {Method: "GET", URL: "https://x@" + h.host() + "/api/a"},
		"a method not allowed":   {Method: "DELETE", URL: h.srv.URL + "/api/a"},
		"a caller's auth header": {Method: "GET", URL: h.srv.URL + "/api/a", Header: map[string]string{"authorization": "Bearer mine"}},
		"a caller's cookie":      {Method: "GET", URL: h.srv.URL + "/api/a", Header: map[string]string{"Cookie": "a=b"}},
		"a header with a CRLF":   {Method: "GET", URL: h.srv.URL + "/api/a", Header: map[string]string{"X-A": "b\r\nAuthorization: x"}},
	}
	for name, r := range cases {
		r.Op, r.Name, r.Use = "use", "katteke/api", "http"
		if _, err := h.call(r); err == nil || codeOf(err) != "refused" {
			t.Errorf("%s: %v", name, err)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hits["/admin"] != 0 || h.hits["other"] != 0 {
		t.Fatalf("a refused request was sent: %v", h.hits)
	}
}

// Finding 5's spirit for http: the answer comes back with every form of
// the secret replaced, whatever the site echoes.
func TestTheAnswerNeverCarriesTheSecret(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	basic := h.token()
	basic.Name, basic.Policy.HTTP = "katteke/basic", &httpPolicy{Hosts: []string{h.host()}, Auth: "basic"}
	header := h.token()
	header.Name, header.Policy.HTTP = "katteke/header", &httpPolicy{Hosts: []string{h.host()}, Auth: "header:X-Api-Key"}
	query := h.token()
	query.Name, query.Policy.HTTP = "katteke/query", &httpPolicy{Hosts: []string{h.host()}, Auth: "query:key"}
	h.put(h.token(), basic, header, query)
	for _, name := range []string{"katteke/api", "katteke/basic", "katteke/header", "katteke/query"} {
		raw, err := h.call(request{Op: "use", Name: name, Use: "http", Method: "POST", URL: h.srv.URL + "/api/echo", Body: []byte("hello")})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		a := decodeAnswer(t, raw)
		for _, text := range [][]byte{raw, a.Body} {
			if bytes.Contains(text, []byte(theToken)) || bytes.Contains(text, []byte(base64.StdEncoding.EncodeToString([]byte("bot:"+theToken)))) {
				t.Fatalf("%s: the answer carries the secret: %s", name, text)
			}
		}
		// The site echoes the secret in a header too, unless it went in the query.
		echoed := name == "katteke/query" || strings.Contains(fmt.Sprint(a.Header["X-Echo"]), "[micecage:"+name+"]")
		if !bytes.Contains(a.Body, []byte("[micecage:"+name+"]")) || !bytes.Contains(a.Body, []byte("body=hello")) || !echoed {
			t.Fatalf("%s: %s %v", name, a.Body, a.Header)
		}
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	raw, err := h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/redirect"})
	if err != nil || !bytes.Contains(raw, []byte(`"status":302`)) {
		t.Fatalf("%s %v", raw, err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hits["other"] != 0 {
		t.Fatal("the redirect was followed, with the secret")
	}
}

// Finding 9: a record file changed, swapped for another's, or put back as
// an older copy is refused, and so is an older manifest.
func TestASecretFileChangedSwappedOrOldIsRefused(t *testing.T) {
	use := func(h *harness, name string) error {
		_, err := h.call(request{Op: "use", Name: name, Use: "http", Method: "GET", URL: h.srv.URL + "/api/a"})
		return err
	}
	// The file the manifest names now (each version has its own).
	file := func(h *harness, name string) string {
		m, _ := filepath.Glob(filepath.Join(h.dir, "records", recordID(name)+"-*.json"))
		if len(m) != 1 {
			t.Fatalf("%s: record files %v", name, m)
		}
		return m[0]
	}
	t.Run("changed", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		raw, _ := os.ReadFile(file(h, "katteke/api"))
		raw[len(raw)/2] ^= 1
		os.WriteFile(file(h, "katteke/api"), raw, 0o600)
		mustRefuse(t, use(h, "katteke/api"), "refused", "not the one the manifest names")
	})
	t.Run("swapped", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		other := h.token()
		other.Name = "katteke/other"
		h.put(h.token(), other)
		a, _ := os.ReadFile(file(h, "katteke/api"))
		b, _ := os.ReadFile(file(h, "katteke/other"))
		os.WriteFile(file(h, "katteke/api"), b, 0o600)
		os.WriteFile(file(h, "katteke/other"), a, 0o600)
		mustRefuse(t, use(h, "katteke/api"), "refused", "refused")
	})
	t.Run("older record", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		old, _ := os.ReadFile(file(h, "katteke/api"))
		changed := h.token()
		changed.Policy.HTTP.Paths = []string{"/api/v2/"}
		h.put(changed)
		os.WriteFile(file(h, "katteke/api"), old, 0o600)
		mustRefuse(t, use(h, "katteke/api"), "refused", "older copy")
	})
	t.Run("older manifest", func(t *testing.T) {
		h := newHarness(t)
		h.unlock()
		h.put(h.token())
		oldManifest, _ := os.ReadFile(filepath.Join(h.dir, "manifest.json"))
		other := h.token()
		other.Name = "katteke/other"
		h.put(other)
		os.WriteFile(filepath.Join(h.dir, "manifest.json"), oldManifest, 0o600)
		mustRefuse(t, use(h, "katteke/api"), "refused", "an older copy")
	})
}

// The use log: every use, allowed or refused, without the value; an edited
// log stops every use until the owner rotates it.
func TestTheLogRecordsEveryUseAndAnEditStopsUses(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/a"})
	h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: "https://example.com/"})
	logPath := filepath.Join(h.dir, "log.jsonl")
	raw, _ := os.ReadFile(logPath)
	if bytes.Contains(raw, []byte(theToken)) || bytes.Contains(raw, []byte(testPass)) {
		t.Fatalf("the log holds a value: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"op":"unlock"`)) || !bytes.Contains(raw, []byte(`"ok":true`)) || !bytes.Contains(raw, []byte("not one of its hosts")) {
		t.Fatalf("the log: %s", raw)
	}
	data, err := h.call(request{Op: "log"})
	if err != nil || !bytes.Contains(data, []byte(`"chain_ok":true`)) {
		t.Fatalf("%s %v", data, err)
	}
	// Someone with the broker's rights edits a line that has others after
	// it, while the broker runs: found before the next use (finding M2).
	edited := bytes.Replace(raw, []byte(`"ok":true`), []byte(`"ok":false`), 1)
	os.WriteFile(logPath, edited, 0o600)
	_, err = h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/a"})
	mustRefuse(t, err, "refused", "changed outside micecage")
	data, _ = h.call(request{Op: "log"})
	if !bytes.Contains(data, []byte(`"chain_ok":false`)) {
		t.Fatalf("%s", data)
	}
	if _, err := h.call(request{Op: "log-rotate", Passphrase: []byte(testPass)}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/a"}); err != nil {
		t.Fatalf("after rotating: %v", err)
	}
	if matches, _ := filepath.Glob(logPath + ".set-aside-*"); len(matches) != 1 {
		t.Fatalf("the old log is not kept: %v", matches)
	}
}

func TestAUseThatCannotBeLoggedDoesNotHappen(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes a read-only file")
	}
	h := newHarness(t)
	h.unlock()
	h.put(h.token())
	os.Chmod(filepath.Join(h.dir, "log.jsonl"), 0o400)
	_, err := h.call(request{Op: "use", Name: "katteke/api", Use: "http", Method: "GET", URL: h.srv.URL + "/api/logless"})
	mustRefuse(t, err, "failed", "nothing was sent")
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hits["/api/logless"] != 0 {
		t.Fatal("sent without a log line")
	}
}

// RFC 6238's test vectors (SHA-1), and otpauth addresses.
func TestCodesFollowRFC6238(t *testing.T) {
	seed := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890"
	for unix, want := range map[int64]string{59: "94287082", 1111111109: "07081804", 2000000000: "69279037"} {
		got, _, err := totpNow("otpauth://totp/x?secret="+seed+"&digits=8", time.Unix(unix, 0))
		if err != nil || got != want {
			t.Errorf("%d: %s %v, want %s", unix, got, err, want)
		}
	}
	if got, left, _ := totpNow(strings.ToLower(seed), time.Unix(59, 0)); got != "287082" || left != 1 {
		t.Errorf("six digits: %s %d", got, left)
	}
	for _, bad := range []string{"", "not base32!", "otpauth://hotp/x?secret=" + seed, "otpauth://totp/x?secret=" + seed + "&algorithm=MD5"} {
		if _, _, err := totpNow(bad, time.Unix(59, 0)); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	h := newHarness(t)
	h.unlock()
	h.put(recordInput{Name: "katteke/otp", Kind: "login", TOTP: []byte(seed), Policy: policy{Callers: []string{h.me}, Uses: []string{"code"}}})
	raw, err := h.call(request{Op: "use", Name: "katteke/otp", Use: "code"})
	if err != nil || bytes.Contains(raw, []byte(seed)) || !bytes.Contains(raw, []byte(`"code":"`)) {
		t.Fatalf("%s %v", raw, err)
	}
}

func callWithFD(t *testing.T, h *harness, r request, f *os.File) error {
	t.Helper()
	fd := -1
	if f != nil {
		fd = int(f.Fd())
	}
	_, err := call(h.sock, myUID, r, fd)
	return err
}

// Fill and sudo write only into a pipe (never a file), only the fields and
// commands the policy names.
func TestFillAndSudoWriteOnlyIntoAPipe(t *testing.T) {
	h := newHarness(t)
	h.unlock()
	h.put(recordInput{Name: "work/login", Kind: "login", User: "alex", Value: []byte("pw-9f2c"), Policy: policy{
		Callers: []string{h.me}, Uses: []string{"fill", "sudo"}, Fill: []string{"password"}, Sudo: []string{"lmice"},
	}})
	file, _ := os.Create(filepath.Join(h.base, "plain"))
	err := callWithFD(t, h, request{Op: "use", Name: "work/login", Use: "fill", Field: "password", Argv: []string{"cat"}}, file)
	file.Close()
	mustRefuse(t, err, "refused", "not a pipe")
	if raw, _ := os.ReadFile(filepath.Join(h.base, "plain")); len(raw) != 0 {
		t.Fatal("written into a file")
	}
	mustRefuse(t, callWithFD(t, h, request{Op: "use", Name: "work/login", Use: "fill", Field: "password"}, nil), "usage", "one pipe")
	r, w, _ := os.Pipe()
	mustRefuse(t, callWithFD(t, h, request{Op: "use", Name: "work/login", Use: "fill", Field: "user"}, w), "refused", "may not fill")
	mustRefuse(t, callWithFD(t, h, request{Op: "use", Name: "work/login", Use: "sudo", Argv: []string{"/bin/sh", "-c", "id"}}, w), "refused", "for lmice only")
	if err := callWithFD(t, h, request{Op: "use", Name: "work/login", Use: "sudo", Argv: []string{"/home/x/.local/bin/lmice", "ssh"}}, w); err != nil {
		t.Fatal(err)
	}
	w.Close()
	got, _ := io.ReadAll(r)
	if string(got) != "pw-9f2c\n" {
		t.Fatalf("the pipe got %q", got)
	}
}

func TestTheProcessIsNotDumpable(t *testing.T) {
	if err := noDumps(); err != nil || dumpable() != 0 {
		t.Fatalf("dumpable %d %v", dumpable(), err)
	}
}

func TestTheCLIAsksBeforeAChange(t *testing.T) {
	h := newHarness(t)
	var out, errOut bytes.Buffer
	me := strconv.Itoa(os.Getuid())
	args := []string{"--socket", h.sock, "--broker-user", me, "add", "katteke/x", "--callers", h.me, "--uses", "http", "--hosts", "example.com"}
	if code := run(args, &out, &errOut); code != 3 {
		t.Fatalf("no -y and no terminal: exit %d %s", code, errOut.String())
	}
	out.Reset()
	if code := run(append(args, "-n", "-o", "json"), &out, &errOut); code != 0 || !strings.Contains(out.String(), `"dry_run":true`) {
		t.Fatalf("-n: exit %d %s", code, out.String())
	}
	for _, bad := range [][]string{{"reveal", "katteke/x"}, {"show", "katteke/x"}, {"add"}, {"add", "bad name!"}, {"add", "k/x", "--uses", "teleport", "--callers", h.me}} {
		if code := run(append([]string{"--socket", h.sock, "--broker-user", me}, bad...), &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d", bad, code)
		}
	}
	if code := run([]string{"--socket", h.sock, "--broker-user", me, "health"}, &out, &errOut); code != 0 {
		t.Fatalf("health: exit %d", code)
	}
	if code := run([]string{"--socket", filepath.Join(h.base, "none"), "--broker-user", me, "status"}, &out, &errOut); code != 1 {
		t.Fatalf("no broker: exit %d", code)
	}
}

func TestASocketPathTooLongIsSaidPlainly(t *testing.T) {
	_, err := listenSocket("/tmp/" + strings.Repeat("x", 110))
	if err == nil || !strings.Contains(err.Error(), "longer than Linux allows") {
		t.Fatalf("%v", err)
	}
}

func TestServeRefusesRoot(t *testing.T) {
	if os.Getuid() != 0 {
		var out, errOut bytes.Buffer
		if code := run([]string{"serve"}, &out, &errOut); code != 2 {
			t.Fatalf("serve without --store and --owner: exit %d", code)
		}
		return
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"--store", "/tmp/x", "serve", "--owner", "root"}, &out, &errOut); code != 1 {
		t.Fatalf("as root: exit %d", code)
	}
}
