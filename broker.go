package main

// The broker: a process running as its own account, the only one that can
// read the store. Callers talk to it over a Unix socket; the kernel says who
// they are (SO_PEERCRED). The owner unlocks it with the passphrase for a
// limited time, and changes (adding a secret, a policy, an import, a
// removal) need the passphrase again, each time, so a caller sharing the
// owner's account can use secrets its policy allows but never change one.
// No operation returns a secret: the broker makes the web request itself,
// gives the current one-time code, or writes a value into a pipe the caller
// hands it (fill and sudo, which are reveals to whatever reads that pipe and
// are off unless a secret's policy names them).
//
// No lock is held across a web request, a pipe write or a passphrase
// derivation (finding H2): the session lock guards the key and its time, the
// store's lock orders reads and changes, the log has its own.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

var knownUses = []string{"http", "code", "fill", "sudo"}

var knownOps = []string{"status", "unlock", "lock", "list", "put", "policy", "remove", "use", "log", "log-rotate"}

const (
	defaultUnlock = 8 * time.Hour
	httpTimeout   = 30 * time.Second
	// readWait is how long a connection may take to send its request:
	// short, so an idle connection holds little for long (finding N1).
	readWait = 3 * time.Second
	// replyWait is how long a web answer may take to be read by its caller.
	replyWait = 10 * time.Second
	maxBody   = 4 << 20
	// A value for http is a token or a password: long enough that its
	// scrubbed forms are distinctive, short enough to scrub quickly.
	minHTTPValue = 8
	maxHTTPValue = 4096
	// A pipe write up to PIPE_BUF bytes is atomic: all of it or none.
	pipeAtomic = 4096
	// Connections open in all: past it, the oldest one still sending its
	// request, of the account with the most such, is dropped, so idle
	// connections never keep a new request out (finding N1). Up to
	// ownerReserve incoming connections of the owner's account are kept
	// from eviction when other accounts have filled maxConns.
	maxConns     = 128
	ownerReserve = maxConnsPerUID
	// Requests in progress, per account and in all (finding H3); the
	// owner's lock and status hold nothing and never count (finding N1).
	maxConnsPerUID = 8
	maxBusy        = 64
	// Web requests under way, in all and per account: each holds up to two
	// copies of a 4 MiB answer (finding N2).
	maxHTTP       = 4
	maxHTTPPerUID = 3
	// A request line longer than smallRequest is read only while one of
	// maxBigReads slots is free.
	smallRequest = 64 << 10
	maxBigReads  = 4
	// Refusal lines: one per distinct operation, name, use and reason per
	// account and window, refusalDistinct at most; the rest are counted in a
	// line written when the window ends (findings H3, N6).
	refusalWindow   = 30 * time.Second
	refusalDistinct = 32
	// Wrong passphrases in a row before the delay starts, and its ceiling
	// (finding M4): low, so an agent sharing the owner's account cannot keep
	// the owner out for long (docs/threat-model.md).
	passFree     = 3
	maxPassDelay = 30 * time.Second
	// The log's head is anchored in the journal at most once a second, and
	// the anchor written again at least once a day (journal.go).
	anchorEvery = time.Second
	anchorDaily = 24 * time.Hour
	// tickEvery: the session's end, the refusal counts, the anchors.
	tickEvery = 5 * time.Second
	// memoryLimit is where Go's collector works hardest, below the unit's
	// MemoryMax=1G: under mlockall memory once used is never given back.
	memoryLimit = 512 << 20
)

// pipeTimeout bounds a pipe write, slotWait the wait for a web request's
// slot (variables so a test waits less).
var (
	pipeTimeout = 5 * time.Second
	slotWait    = httpTimeout
)

type peer struct {
	UID  uint32
	PID  int32
	User string
	Exe  string
}

func (p peer) entry() logEntry {
	return logEntry{UID: p.UID, User: p.User, PID: p.PID, Exe: p.Exe}
}

type broker struct {
	store     *store
	ownerUID  uint32
	maxUnlock time.Duration
	now       func() time.Time
	client    *http.Client
	// peerOf names the caller; a variable so a test can pose as another
	// account.
	peerOf func(*net.UnixConn) (peer, error)
	log    *auditLog

	// mu guards the session: never held across I/O.
	mu    sync.Mutex
	key   []byte
	until time.Time

	// rollback is what the start found older than the journal's last
	// anchor (logBehind: the log is), until the owner's --accept-rollback;
	// anchorState and anchorProblem what the check found, for status.
	rollback      string
	logBehind     bool
	anchorState   string
	anchorProblem string

	// passSlot lets one passphrase be checked at a time; fails and failAt
	// (wrong passphrases in a row, and the last) belong to whoever holds it.
	passSlot chan struct{}
	fails    int
	failAt   time.Time

	// connMu guards the connections: open ones, those still sending their
	// request (oldest first, per account), requests in progress (conns per
	// account, connTotal in all) and the web request slots per account.
	connMu    sync.Mutex
	open      int
	reading   map[uint32][]*arrival
	conns     map[uint32]int
	connTotal int
	httpMine  map[uint32]chan struct{}
	httpSlots chan struct{}
	bigReads  chan struct{}

	rateMu   sync.Mutex
	refusals map[uint32]*refusalTally

	anchors anchors
}

// refusalTally is one account's refusals in the window that began at start:
// the lines written, and how many were not.
type refusalTally struct {
	start   time.Time
	user    string
	seen    map[string]bool
	skipped int
}

// arrival is a connection still sending its request.
type arrival struct {
	c       *net.UnixConn
	dropped atomic.Bool
}

func newBroker(dir string, owner uint32, maxUnlock time.Duration) (*broker, error) {
	if err := checkStoreDir(dir); err != nil {
		return nil, err
	}
	s := newStore(dir)
	if _, err := os.Stat(s.path("keyring.json")); err != nil {
		return nil, fmt.Errorf("%s has no keyring: micecage init --store %s first", dir, dir)
	}
	roots, err := systemRoots()
	if err != nil {
		return nil, err
	}
	if err := s.claim(); err != nil {
		return nil, err
	}
	l, err := openLog(s.path("log.jsonl"))
	if err != nil {
		s.release()
		return nil, err
	}
	if n, err := s.seen(); err == nil {
		s.saw(n)
	}
	if maxUnlock <= 0 || maxUnlock > 24*time.Hour {
		maxUnlock = 24 * time.Hour
	}
	b := &broker{
		store:     s,
		ownerUID:  owner,
		maxUnlock: maxUnlock,
		now:       time.Now,
		client:    newHTTPClient(roots),
		peerOf:    peerCred,
		log:       l,
		passSlot:  make(chan struct{}, 1),
		reading:   map[uint32][]*arrival{},
		conns:     map[uint32]int{},
		httpMine:  map[uint32]chan struct{}{},
		httpSlots: make(chan struct{}, maxHTTP),
		bigReads:  make(chan struct{}, maxBigReads),
		refusals:  map[uint32]*refusalTally{},
	}
	b.loadFailures()
	b.checkAnchor()
	l.onAppend = b.noteHead
	s.onCounter = b.noteCounter
	return b, nil
}

// close anchors the store as it is and lets another broker serve it.
func (b *broker) close() {
	b.anchorNow("stop")
	b.store.release()
}

// systemRootFiles are where Linux systems keep their CA bundle. micecage
// reads the first one once, at start, and never SSL_CERT_FILE or
// SSL_CERT_DIR: an environment is not a trust decision (finding M5).
var systemRootFiles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

func systemRoots() (*x509.CertPool, error) {
	for _, f := range systemRootFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(raw) {
			return pool, nil
		}
	}
	return nil, fmt.Errorf("no CA bundle in %s: micecage needs the system's certificates for https", strings.Join(systemRootFiles, ", "))
}

// dialContext connects to a site (a variable so a test sees where).
var dialContext = (&net.Dialer{Timeout: 10 * time.Second}).DialContext

// newHTTPClient is micecage's own client: no proxy from the environment,
// the given roots, no transparent compression (the answer is scrubbed as
// it arrives), redirects answered, never followed (the next address could
// be anywhere, and the secret would go with it).
func newHTTPClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: httpTimeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialContext(ctx, network, addr)
			},
			TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2:      true,
			DisableCompression:     true,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  httpTimeout,
			MaxResponseHeaderBytes: 64 << 10,
			IdleConnTimeout:        30 * time.Second,
			MaxIdleConns:           16,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// peerCred is the caller as the kernel names it.
func peerCred(c *net.UnixConn) (peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return peer{}, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return peer{}, err
	}
	if cerr != nil {
		return peer{}, cerr
	}
	p := peer{UID: cred.Uid, PID: cred.Pid, User: userName(cred.Uid)}
	// Best effort: another account's /proc/PID/exe is not readable.
	p.Exe, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", cred.Pid))
	return p, nil
}

func userName(uid uint32) string {
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		return u.Username
	}
	return "uid:" + strconv.FormatUint(uint64(uid), 10)
}

type acceptor interface {
	AcceptUnix() (*net.UnixConn, error)
}

// serve answers on the listener until it is closed; a timer locks the
// session when its time is up, writes the refusal counts and the anchors.
// An accept that fails for want of descriptors or memory is tried again
// (finding H3); another failure ends serve, and systemd starts the broker
// again.
func (b *broker) serve(l acceptor) error {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(tickEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				b.tick(b.now())
			}
		}
	}()
	var delay time.Duration
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			if !passing(err) {
				return err
			}
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			b.journal(3, "problem", fmt.Sprintf("micecage: accept: %v; trying again in %v", err, delay))
			time.Sleep(delay)
			continue
		}
		delay = 0
		go b.handle(c)
	}
}

// passing is an accept error that goes away by itself.
func passing(err error) bool {
	for _, e := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.ECONNABORTED, syscall.EINTR, syscall.EAGAIN, syscall.EPROTO} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func asOpError(err error) *opError {
	var oe *opError
	if !errors.As(err, &oe) {
		oe = fail("failed", err.Error(), "")
	}
	return oe
}

// handle answers one connection. Its request is read before any cap is
// counted, so the owner's lock and status always get through (finding N1):
// a connection still sending its request can be dropped for a newer one
// (arrive), a request in progress is counted against the caps (enter),
// and the owner's lock and status, which hold nothing, never are.
func (b *broker) handle(c *net.UnixConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(readWait))
	p, err := b.peerOf(c)
	if err != nil {
		writeResponse(c, response{Error: &errBody{Code: "failed", Message: "the caller could not be named: " + err.Error()}})
		return
	}
	arr := b.arrive(p.UID, c)
	defer b.depart()
	req, fd, err := readRequest(c, b.bigReads)
	b.readDone(p.UID, arr)
	e := p.entry()
	if err != nil {
		e.Op = "malformed"
		oe := asOpError(err)
		switch {
		case arr.dropped.Load():
			e.Op = "connect"
			oe = fail("busy", fmt.Sprintf("dropped before its request came: more than %d connections were open, and the oldest one still sending, of the account with the most, goes first", maxConns), "send the request as soon as the connection is open")
		case errors.Is(err, os.ErrDeadlineExceeded):
			oe = fail("usage", fmt.Sprintf("no request within %v of connecting", readWait), "")
		}
		b.refused(e, oe)
		writeResponse(c, response{Error: &oe.errBody})
		return
	}
	defer req.wipe()
	// What a refusal line names is checked first: a caller's field goes into
	// the log only as a known word or a valid name (finding H3).
	e.Op = "unknown"
	if slices.Contains(knownOps, req.Op) {
		e.Op = req.Op
	}
	if validName(req.Name) {
		e.Name = req.Name
	}
	if slices.Contains(knownUses, req.Use) {
		e.Use = req.Use
	}
	if !(b.isOwner(p) && (req.Op == "lock" || req.Op == "status")) {
		if !b.enter(p.UID) {
			if fd >= 0 {
				closeFD(fd)
			}
			oe := fail("busy", fmt.Sprintf("too many requests in progress (%d per account, %d in all): wait for one to end", maxConnsPerUID, maxBusy), "")
			b.refused(e, oe)
			writeResponse(c, response{Error: &oe.errBody})
			return
		}
		defer b.leave(p.UID)
	}
	c.SetDeadline(time.Now().Add(slotWait + httpTimeout + replyWait + 5*time.Second))
	data, err := b.dispatch(p, &req, fd, &e)
	if err != nil {
		oe := asOpError(err)
		if !e.logged {
			b.refused(e, oe)
		}
		writeResponse(c, response{Error: &oe.errBody})
		return
	}
	if a, ok := data.(*httpAnswer); ok {
		defer a.done()
		c.SetWriteDeadline(time.Now().Add(replyWait))
		a.stream(c)
		return
	}
	writeResponse(c, response{OK: true, Data: data})
}

// arrive counts a new connection as one still sending its request. Past
// maxConns open, the oldest one still sending, of the account with the
// most such, is dropped: idle connections never keep a new request out,
// and an account that floods the socket drops its own first (finding N1).
// Up to ownerReserve incoming connections of the owner's account are kept
// from eviction so a flood from other accounts never drops or self-evicts
// the owner's lock or status.
func (b *broker) arrive(uid uint32, c *net.UnixConn) *arrival {
	a := &arrival{c: c}
	b.connMu.Lock()
	defer b.connMu.Unlock()
	b.open++
	b.reading[uid] = append(b.reading[uid], a)
	if b.open <= maxConns {
		return a
	}
	var most uint32
	n := 0
	for u, list := range b.reading {
		if u == b.ownerUID && len(list) <= ownerReserve {
			continue
		}
		if len(list) > n || len(list) == n && u < most {
			most, n = u, len(list)
		}
	}
	if n == 0 {
		return a
	}
	victim := b.reading[most][0]
	b.notReadingLocked(most, victim)
	victim.dropped.Store(true)
	victim.c.SetReadDeadline(time.Now())
	return a
}

func (b *broker) readDone(uid uint32, a *arrival) {
	b.connMu.Lock()
	b.notReadingLocked(uid, a)
	b.connMu.Unlock()
}

func (b *broker) notReadingLocked(uid uint32, a *arrival) {
	list := b.reading[uid]
	if i := slices.Index(list, a); i >= 0 {
		list = slices.Delete(list, i, i+1)
	}
	if len(list) == 0 {
		delete(b.reading, uid)
	} else {
		b.reading[uid] = list
	}
}

func (b *broker) depart() {
	b.connMu.Lock()
	b.open--
	b.connMu.Unlock()
}

func (b *broker) enter(uid uint32) bool {
	b.connMu.Lock()
	defer b.connMu.Unlock()
	if b.connTotal >= maxBusy || b.conns[uid] >= maxConnsPerUID {
		return false
	}
	b.conns[uid]++
	b.connTotal++
	return true
}

func (b *broker) leave(uid uint32) {
	b.connMu.Lock()
	defer b.connMu.Unlock()
	b.conns[uid]--
	b.connTotal--
	if b.conns[uid] == 0 {
		delete(b.conns, uid)
	}
}

// httpSlot waits up to slotWait for one of maxHTTP web requests, at most
// maxHTTPPerUID of them per account, so another account always has one
// (finding N2: each holds up to two copies of a 4 MiB answer). It returns
// the slot's release.
func (b *broker) httpSlot(uid uint32) (func(), bool) {
	b.connMu.Lock()
	mine := b.httpMine[uid]
	if mine == nil {
		mine = make(chan struct{}, maxHTTPPerUID)
		b.httpMine[uid] = mine
	}
	b.connMu.Unlock()
	t := time.NewTimer(slotWait)
	defer t.Stop()
	select {
	case mine <- struct{}{}:
	case <-t.C:
		return nil, false
	}
	select {
	case b.httpSlots <- struct{}{}:
	case <-t.C:
		<-mine
		return nil, false
	}
	var once sync.Once
	return func() { once.Do(func() { <-b.httpSlots; <-mine }) }, true
}

// tick is the timer's work: the session's end, the refusal counts of the
// windows that ended, the anchors due.
func (b *broker) tick(now time.Time) {
	b.mu.Lock()
	b.expireLocked()
	b.mu.Unlock()
	b.flushRefusals(now)
	b.anchorTick(time.Now())
}

// signals handles what root and systemd send: SIGUSR1 locks micecage and
// wipes the key, a lock that needs no socket (systemctl kill
// --kill-whom=main -s USR1 micecage; finding N1); SIGINT and SIGTERM end
// serve through stop.
func (b *broker) signals(sigs <-chan os.Signal, stop func()) {
	for s := range sigs {
		if s == syscall.SIGUSR1 {
			b.lockNow(&logEntry{User: "signal", Op: "lock", Target: "SIGUSR1"}, "a signal (SIGUSR1)")
			continue
		}
		stop()
		return
	}
}

// lockNow wipes the session key, then logs it: a log that cannot be
// written never keeps micecage unlocked.
func (b *broker) lockNow(e *logEntry, by string) {
	b.mu.Lock()
	b.lockLocked()
	b.mu.Unlock()
	e.OK = true
	b.record(e)
	b.journal(6, "locked", "micecage locked by "+by, jf("MICECAGE_BY", by))
}

// expireLocked wipes the session key once its time is up (b.mu held).
func (b *broker) expireLocked() {
	if b.key != nil && !b.now().Before(b.until) {
		b.lockLocked()
	}
}

func (b *broker) lockLocked() {
	if b.key != nil {
		wipe(b.key)
	}
	b.key, b.until = nil, time.Time{}
}

// session is a copy of the session key (nil when locked) for one request,
// which wipes it when done; a lock meanwhile wipes the broker's own copy.
func (b *broker) session() ([]byte, time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireLocked()
	if b.key == nil {
		return nil, time.Time{}
	}
	return slices.Clone(b.key), b.until
}

func (b *broker) isOwner(p peer) bool { return p.UID == b.ownerUID }

// record writes an allowed change or use before it happens; the request
// then has its line.
func (b *broker) record(e *logEntry) error {
	e.logged = true
	return b.log.append(*e, b.now())
}

// refused writes a refusal's line: one per distinct operation, name, use
// and reason per account in each window of refusalWindow, refusalDistinct
// at most, so a probe never hides behind repeats of another refusal; the
// others are counted, and the count is written when the window ends, by
// the timer, not only with the account's next refusal (findings H3, N6).
func (b *broker) refused(e logEntry, oe *opError) {
	e.OK, e.Why = false, oe.Message
	now := b.now()
	key := e.Op + "\x00" + e.Name + "\x00" + e.Use + "\x00" + capText(e.Why, 1024)
	b.rateMu.Lock()
	w := b.refusals[e.UID]
	var ended *refusalTally
	if w != nil && now.Sub(w.start) >= refusalWindow {
		ended, w = w, nil
	}
	if w == nil {
		w = &refusalTally{start: now, user: e.User, seen: map[string]bool{}}
		b.refusals[e.UID] = w
	}
	write := !w.seen[key] && len(w.seen) < refusalDistinct
	if write {
		w.seen[key] = true
	} else {
		w.skipped++
	}
	b.rateMu.Unlock()
	if ended != nil {
		b.writeSkipped(e.UID, ended, now)
	}
	if write {
		b.log.append(e, now)
	}
}

// writeSkipped writes how many refusals of a window were not written one
// by one.
func (b *broker) writeSkipped(uid uint32, w *refusalTally, now time.Time) {
	if w.skipped == 0 {
		return
	}
	b.log.append(logEntry{UID: uid, User: w.user, Op: "refusals", Why: fmt.Sprintf("%d more refusals of this account between %s and %s were not written one by one: repeats of a line above, or past %d different ones", w.skipped, w.start.UTC().Format(time.RFC3339), w.start.Add(refusalWindow).UTC().Format(time.RFC3339), refusalDistinct)}, now)
}

// flushRefusals ends the windows whose time is up and writes their counts.
func (b *broker) flushRefusals(now time.Time) {
	type done struct {
		uid uint32
		w   *refusalTally
	}
	var ended []done
	b.rateMu.Lock()
	for uid, w := range b.refusals {
		if now.Sub(w.start) >= refusalWindow {
			ended = append(ended, done{uid, w})
			delete(b.refusals, uid)
		}
	}
	b.rateMu.Unlock()
	slices.SortFunc(ended, func(x, y done) int { return int(int64(x.uid) - int64(y.uid)) })
	for _, d := range ended {
		b.writeSkipped(d.uid, d.w, now)
	}
}

// dispatch runs one request; fd (the descriptor sent with it, -1 when none)
// is closed here unless a use takes it.
func (b *broker) dispatch(p peer, r *request, fd int, e *logEntry) (any, error) {
	if r.Op != "use" && fd >= 0 {
		closeFD(fd)
		fd = -1
	}
	switch r.Op {
	case "status":
		return b.status(p), nil
	case "unlock":
		return b.unlock(p, r, e)
	case "lock":
		if !b.isOwner(p) {
			return nil, fail("refused", "only the owner's account locks micecage", "")
		}
		b.lockNow(e, "the owner")
		return map[string]any{"locked": true}, nil
	case "list":
		return b.list(p)
	case "put":
		return b.put(p, r, e)
	case "policy":
		return b.setPolicy(p, r, e)
	case "remove":
		return b.remove(p, r, e)
	case "use":
		return b.use(p, r, fd, e)
	case "log":
		return b.logView(p, r)
	case "log-rotate":
		return b.logRotate(p, r, e)
	}
	return nil, fail("usage", fmt.Sprintf("no operation %q (there is no way to read a secret's value: micecage uses it for you)", capText(r.Op, 32)), "micecage help")
}

// status is whether micecage is locked and its log whole, for any caller
// (nothing secret); the owner also sees until when, how many secrets, the
// store's counter, what the journal's anchor said and the problems.
func (b *broker) status(p peer) map[string]any {
	key, until := b.session()
	defer wipe(key)
	ok, why := b.log.state()
	out := map[string]any{"locked": key == nil, "log_ok": ok}
	if !b.isOwner(p) {
		return out
	}
	if !ok {
		out["log_problem"] = why
	}
	b.mu.Lock()
	out["anchor"] = b.anchorState
	if b.anchorProblem != "" {
		out["anchor_problem"] = b.anchorProblem
	}
	if b.rollback != "" {
		out["rollback"] = b.rollback
	}
	b.mu.Unlock()
	if key != nil {
		out["until"] = until.UTC().Format(time.RFC3339)
		b.store.mu.RLock()
		m, err := b.store.loadManifest(key)
		b.store.mu.RUnlock()
		if err == nil {
			out["secrets"] = len(m.Records)
			out["counter"] = m.Counter
		} else {
			out["store_problem"] = err.Error()
		}
	}
	return out
}

func (b *broker) unlock(p peer, r *request, e *logEntry) (any, error) {
	if !b.isOwner(p) {
		return nil, fail("refused", "only the owner's account unlocks micecage", "")
	}
	ttl := defaultUnlock
	if r.TTL != "" {
		d, err := time.ParseDuration(r.TTL)
		if err != nil || d <= 0 {
			return nil, fail("usage", "--for takes a time such as 30m or 8h", "")
		}
		ttl = d
	}
	b.mu.Lock()
	ttl = min(ttl, b.maxUnlock)
	rollback := b.rollback
	b.mu.Unlock()
	if len(r.Passphrase) == 0 {
		return nil, fail("refused", "unlocking needs the passphrase", "")
	}
	if rollback != "" && !r.AcceptRollback {
		return nil, fail("refused", rollback+": nothing is served until the owner accepts it", "micecage unlock --accept-rollback takes the store and the log as they are; the log is set aside, not deleted")
	}
	key, err := b.checkPassphrase(p, r.Passphrase, e)
	if err != nil {
		return nil, err
	}
	accepted := ""
	if r.AcceptRollback {
		if accepted, err = b.acceptRollback(p, key); err != nil {
			wipe(key)
			return nil, err
		}
	}
	b.store.mu.RLock()
	_, err = b.store.loadManifest(key)
	b.store.mu.RUnlock()
	if err != nil {
		wipe(key)
		return nil, fail("refused", err.Error(), "")
	}
	e.OK, e.Target = true, "for "+ttl.String()
	if accepted != "" {
		e.Target += "; " + accepted
	}
	if err := b.record(e); err != nil {
		wipe(key)
		return nil, fail("failed", "the use log could not be written, so micecage stays locked: "+err.Error(), "")
	}
	b.mu.Lock()
	b.lockLocked()
	b.key, b.until = key, b.now().Add(ttl)
	until := b.until
	b.mu.Unlock()
	b.journal(6, "unlocked", fmt.Sprintf("micecage unlocked by uid %d until %s", p.UID, until.UTC().Format(time.RFC3339)), jf("MICECAGE_CALLER_UID", p.UID), jf("MICECAGE_UNTIL", until.UTC().Format(time.RFC3339)))
	out := map[string]any{"locked": false, "until": until.UTC().Format(time.RFC3339)}
	if accepted != "" {
		out["accepted"] = accepted
	}
	return out, nil
}

// acceptRollback takes the store and the log as they are, the owner's
// deliberate choice with the passphrase (unlock --accept-rollback): a store
// older than it has shown is sealed again past every counter it showed, a
// log behind its anchor is set aside (kept) and started anew, and the
// anchors go on from there. It says what it did ("" when nothing was
// behind).
func (b *broker) acceptRollback(p peer, key []byte) (string, error) {
	var done []string
	b.store.mu.Lock()
	_, err := b.store.loadManifest(key)
	if errors.Is(err, errStoreBehind) {
		var was, now uint64
		was, now, err = b.store.acceptAsIs(key)
		if err != nil {
			b.store.mu.Unlock()
			return "", fail("failed", "the store could not be sealed again: "+err.Error(), "")
		}
		done = append(done, fmt.Sprintf("the store as it is (counter %d, sealed again as %d)", was, now))
	} else if err != nil {
		b.store.mu.Unlock()
		return "", fail("refused", err.Error(), "")
	}
	b.store.mu.Unlock()
	b.mu.Lock()
	logBehind := b.logBehind
	b.mu.Unlock()
	if logBehind {
		aside, err := b.log.rotate(b.now(), logEntry{UID: p.UID, User: p.User, PID: p.PID, Exe: p.Exe})
		if err != nil {
			return "", fail("failed", "the log could not be set aside: "+err.Error(), "")
		}
		done = append(done, "the log as it is (set aside as "+aside+")")
	}
	b.mu.Lock()
	b.rollback, b.logBehind = "", false
	if b.anchorState == "rollback" {
		b.anchorState = "rollback accepted"
	}
	b.mu.Unlock()
	b.releaseAnchors()
	if len(done) == 0 {
		return "", nil
	}
	msg := "accepted " + strings.Join(done, " and ")
	b.journal(4, "rollback-accepted", "micecage: the owner "+msg, jf("MICECAGE_CALLER_UID", p.UID))
	return msg, nil
}

// checkPassphrase derives the data key, one passphrase at a time, after
// the delay that wrong ones in a row have earned (finding M4). Each wrong
// one gets a log line (never thinned) and a line in the journal.
func (b *broker) checkPassphrase(p peer, pass []byte, e *logEntry) ([]byte, error) {
	select {
	case b.passSlot <- struct{}{}:
	default:
		return nil, fail("busy", "another passphrase is being checked: try again in a moment", "")
	}
	defer func() { <-b.passSlot }()
	now := b.now()
	if wait := b.passWait(now); wait > 0 {
		return nil, fail("refused", fmt.Sprintf("%d wrong passphrases in a row: the next try is possible in %s", b.fails, wait.Round(time.Second)), "")
	}
	key, err := b.store.open(pass)
	if errors.Is(err, errPassphrase) {
		b.fails++
		b.failAt = now
		b.saveFailures()
		next := ""
		wait := b.passWait(now)
		if wait > 0 {
			next = fmt.Sprintf("; the next try is possible in %s", wait.Round(time.Second))
		}
		e.Why = fmt.Sprintf("%s (%d in a row)", errPassphrase, b.fails)
		b.record(e)
		// Loud: a log line and a journal entry each, never thinned.
		b.journal(4, "wrong-passphrase", fmt.Sprintf("micecage: a wrong passphrase from uid %d (%s, pid %d) for %s, %d in a row%s", p.UID, p.User, p.PID, e.Op, b.fails, next),
			jf("MICECAGE_CALLER_UID", p.UID), jf("MICECAGE_CALLER_USER", p.User), jf("MICECAGE_CALLER_PID", p.PID),
			jf("MICECAGE_OP", e.Op), jf("MICECAGE_IN_A_ROW", b.fails), jf("MICECAGE_NEXT_TRY_SECONDS", int(max(wait, 0).Round(time.Second)/time.Second)))
		return nil, fail("refused", errPassphrase.Error()+next, "")
	}
	if err != nil {
		return nil, fail("refused", err.Error(), "")
	}
	if b.fails > 0 {
		b.fails = 0
		b.saveFailures()
	}
	return key, nil
}

// passWait is how long until the next passphrase may be tried: nothing for
// the first few wrong ones, then a second, doubling, up to 30 seconds. At
// most 2,880 guesses a day (about a million a year) get through the socket:
// far from a generated passphrase (160 bits) or four random words (about
// 51), not from a weak one a person picked. A lockout of the owner by an
// agent in the same account lasts 30 seconds per wrong try, and each try is
// a log line and a journal entry.
func (b *broker) passWait(now time.Time) time.Duration {
	if b.fails < passFree {
		return 0
	}
	d := maxPassDelay
	if shift := b.fails - passFree; shift < 5 {
		d = min(time.Second<<shift, maxPassDelay)
	}
	return b.failAt.Add(d).Sub(now)
}

type failures struct {
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
}

// The count of wrong passphrases is kept in the store, so a restart does
// not reset the delay.
func (b *broker) loadFailures() {
	raw, err := os.ReadFile(b.store.path("failures"))
	if err != nil {
		return
	}
	var f failures
	if json.Unmarshal(raw, &f) == nil {
		b.fails, b.failAt = f.Count, f.Last
	} else {
		b.journal(3, "problem", "micecage: the store's failures file is not one micecage writes: the passphrase delay starts from nothing")
	}
}

func (b *broker) saveFailures() {
	raw, _ := json.Marshal(failures{Count: b.fails, Last: b.failAt})
	if err := writeWhole(b.store.path("failures"), raw); err != nil {
		b.journal(3, "problem", "micecage: the passphrase delay could not be saved: "+err.Error())
	}
}

// ownerChange checks a change: the owner's account, no pending rollback,
// and the passphrase again. It returns the key the change is sealed with.
func (b *broker) ownerChange(p peer, r *request, e *logEntry) ([]byte, error) {
	if !b.isOwner(p) {
		return nil, fail("refused", "only the owner's account changes secrets", "")
	}
	b.mu.Lock()
	rollback := b.rollback
	b.mu.Unlock()
	if rollback != "" {
		return nil, fail("refused", rollback+": nothing is served until the owner accepts it", "micecage unlock --accept-rollback takes the store and the log as they are; the log is set aside, not deleted")
	}
	if len(r.Passphrase) == 0 {
		return nil, fail("refused", "a change needs the passphrase, each time (an unlocked micecage only uses secrets)", "")
	}
	return b.checkPassphrase(p, r.Passphrase, e)
}

// checkPolicy refuses a policy that cannot be used as written.
func checkPolicy(name string, pol policy, valueLen int, hasUser, hasTOTP bool) error {
	if err := pol.checkSizes(); err != nil {
		return fmt.Errorf("%s: %v", name, err)
	}
	if len(pol.Uses) > 0 && len(pol.Callers) == 0 {
		return fmt.Errorf("%s: uses without callers (--callers names the accounts)", name)
	}
	for _, c := range pol.Callers {
		if c == "" || strings.ContainsAny(c, " \t\n,") || !utf8.ValidString(c) {
			return fmt.Errorf("%s: %q is not an account name", name, c)
		}
	}
	for _, u := range pol.Uses {
		if !slices.Contains(knownUses, u) {
			return fmt.Errorf("%s: %q is not a use (%s)", name, u, strings.Join(knownUses, ", "))
		}
	}
	uses := func(u string) bool { return slices.Contains(pol.Uses, u) }
	if pol.HTTP != nil {
		for _, h := range pol.HTTP.Hosts {
			if _, _, _, err := parseHostEntry(h); err != nil {
				return fmt.Errorf("%s: %v", name, err)
			}
		}
		for _, p := range pol.HTTP.Paths {
			if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#") {
				return fmt.Errorf("%s: %q is not a path prefix", name, p)
			}
			if err := checkPath(p); err != nil {
				return fmt.Errorf("%s: %q: %v", name, p, err)
			}
		}
		for _, m := range pol.HTTP.Methods {
			if !slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}, m) {
				return fmt.Errorf("%s: %q is not a method", name, m)
			}
		}
		authHeader := ""
		switch a := pol.HTTP.Auth; {
		case a == "" || a == "bearer":
		case a == "basic":
			if !hasUser {
				return fmt.Errorf("%s: basic sign-in needs the user name", name)
			}
		case strings.HasPrefix(a, "header:") && validToken(strings.TrimPrefix(a, "header:")):
			authHeader = http.CanonicalHeaderKey(strings.TrimPrefix(a, "header:"))
			if neverHeader(authHeader) {
				return fmt.Errorf("%s: the secret cannot go in %s", name, authHeader)
			}
		case strings.HasPrefix(a, "query:") && validToken(strings.TrimPrefix(a, "query:")):
		default:
			return fmt.Errorf("%s: auth is bearer, basic, header:NAME or query:NAME", name)
		}
		for _, h := range pol.HTTP.Headers {
			ck := http.CanonicalHeaderKey(h)
			if !validToken(h) || neverHeader(ck) || ck == authHeader {
				return fmt.Errorf("%s: a caller can never set %q", name, h)
			}
		}
		if ct := pol.HTTP.ContentType; ct != "" {
			if mt, _, err := mime.ParseMediaType(ct); err != nil || !strings.Contains(mt, "/") || strings.ContainsFunc(ct, func(r rune) bool { return r < ' ' || r >= 0x7f }) {
				return fmt.Errorf("%s: %q is not a content type (such as application/json)", name, ct)
			}
		}
	}
	if uses("http") {
		if pol.HTTP == nil || len(pol.HTTP.Hosts) == 0 {
			return fmt.Errorf("%s: the http use needs the hosts it may be sent to", name)
		}
		if valueLen < minHTTPValue || valueLen > maxHTTPValue {
			return fmt.Errorf("%s: the http use needs a value of %d to %d bytes (shorter ones cannot be told apart in an answer)", name, minHTTPValue, maxHTTPValue)
		}
	}
	if uses("code") && !hasTOTP {
		return fmt.Errorf("%s: the code use needs a one-time code seed", name)
	}
	if uses("fill") {
		if len(pol.Fill) == 0 {
			return fmt.Errorf("%s: the fill use names its fields (user, password, code)", name)
		}
		for _, f := range pol.Fill {
			if !slices.Contains([]string{"user", "password", "code"}, f) {
				return fmt.Errorf("%s: %q is not a field to fill", name, f)
			}
		}
	}
	if uses("sudo") {
		if len(pol.Sudo) == 0 {
			return fmt.Errorf("%s: the sudo use names the commands it is for", name)
		}
		if valueLen == 0 {
			return fmt.Errorf("%s: the sudo use needs the account's password as its value", name)
		}
	}
	if (uses("fill") || uses("sudo")) && valueLen >= pipeAtomic {
		return fmt.Errorf("%s: fill and sudo write values under %d bytes (one pipe write)", name, pipeAtomic)
	}
	return nil
}

func validToken(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

func (b *broker) put(p peer, r *request, e *logEntry) (any, error) {
	if len(r.Records) == 0 {
		return nil, fail("usage", "nothing to add", "")
	}
	seen := map[string]bool{}
	for _, in := range r.Records {
		if !validName(in.Name) {
			return nil, fail("usage", fmt.Sprintf("%q is not a name (VAULT/NAME or NAME: letters, digits, . _ -)", capText(in.Name, 64)), "")
		}
		if seen[in.Name] {
			return nil, fail("usage", in.Name+" is named twice", "")
		}
		seen[in.Name] = true
		if err := checkPolicy(in.Name, in.Policy, len(in.Value), in.User != "", len(in.TOTP) > 0); err != nil {
			return nil, fail("usage", err.Error(), "")
		}
	}
	plan := make([]map[string]any, 0, len(r.Records))
	names := make([]string, 0, len(r.Records))
	for _, in := range r.Records {
		plan = append(plan, map[string]any{"name": in.Name, "kind": in.Kind, "uses": in.Policy.Uses, "callers": in.Policy.Callers, "origin": in.Origin})
		names = append(names, in.Name)
	}
	if r.DryRun {
		return map[string]any{"dry_run": true, "would_add": plan}, nil
	}
	key, err := b.ownerChange(p, r, e)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	b.store.mu.Lock()
	defer b.store.mu.Unlock()
	m, err := b.store.loadManifest(key)
	if err != nil {
		return nil, fail("refused", err.Error(), "")
	}
	now := b.now().UTC().Format(time.RFC3339)
	var records []record
	for _, in := range r.Records {
		rec := record{Name: in.Name, Kind: in.Kind, User: in.User, Value: string(in.Value), TOTP: string(in.TOTP), Note: in.Note, Policy: in.Policy, Added: now, Changed: now, Origin: in.Origin}
		if old, err := b.store.readRecord(key, m, in.Name); err == nil {
			rec.Added = old.Added
		} else if !errors.Is(err, errNotFound) {
			return nil, fail("refused", err.Error(), "")
		}
		records = append(records, rec)
	}
	e.OK = true
	e.Target = fmt.Sprintf("%d secret(s): %s", len(records), strings.Join(names, ", "))
	if err := b.record(e); err != nil {
		return nil, fail("failed", "the use log could not be written, nothing changed: "+err.Error(), "")
	}
	if err := b.store.putRecords(key, records, b.now()); err != nil {
		return nil, err
	}
	return map[string]any{"added": plan}, nil
}

func (b *broker) setPolicy(p peer, r *request, e *logEntry) (any, error) {
	if r.Policy == nil || !validName(r.Name) {
		return nil, fail("usage", "micecage policy NAME with its new policy", "")
	}
	if r.DryRun {
		return map[string]any{"dry_run": true, "name": r.Name, "would_set": r.Policy}, nil
	}
	key, err := b.ownerChange(p, r, e)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	b.store.mu.Lock()
	defer b.store.mu.Unlock()
	m, err := b.store.loadManifest(key)
	if err != nil {
		return nil, fail("refused", err.Error(), "")
	}
	rec, err := b.store.readRecord(key, m, r.Name)
	if errors.Is(err, errNotFound) {
		return nil, fail("not_found", "no secret "+r.Name, "micecage list")
	} else if err != nil {
		return nil, fail("refused", err.Error(), "")
	}
	if err := checkPolicy(rec.Name, *r.Policy, len(rec.Value), rec.User != "", rec.TOTP != ""); err != nil {
		return nil, fail("usage", err.Error(), "")
	}
	rec.Policy = *r.Policy
	rec.Changed = b.now().UTC().Format(time.RFC3339)
	e.OK = true
	e.Target = "uses " + strings.Join(rec.Policy.Uses, ",") + " for " + strings.Join(rec.Policy.Callers, ",")
	if err := b.record(e); err != nil {
		return nil, fail("failed", "the use log could not be written, nothing changed: "+err.Error(), "")
	}
	if err := b.store.putRecords(key, []record{*rec}, b.now()); err != nil {
		return nil, err
	}
	return map[string]any{"name": rec.Name, "policy": rec.Policy}, nil
}

func (b *broker) remove(p peer, r *request, e *logEntry) (any, error) {
	if !validName(r.Name) {
		return nil, fail("usage", "micecage remove NAME", "")
	}
	if r.DryRun {
		return map[string]any{"dry_run": true, "would_remove": r.Name}, nil
	}
	key, err := b.ownerChange(p, r, e)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	b.store.mu.Lock()
	defer b.store.mu.Unlock()
	m, err := b.store.loadManifest(key)
	if err != nil {
		return nil, fail("refused", err.Error(), "")
	}
	if _, err := b.store.readRecord(key, m, r.Name); errors.Is(err, errNotFound) {
		return nil, fail("not_found", "no secret "+r.Name, "micecage list")
	} else if err != nil {
		return nil, fail("refused", err.Error(), "")
	}
	e.OK = true
	if err := b.record(e); err != nil {
		return nil, fail("failed", "the use log could not be written, nothing changed: "+err.Error(), "")
	}
	if err := b.store.removeRecord(key, r.Name, b.now()); err != nil {
		return nil, fail("refused", err.Error(), "")
	}
	return map[string]any{"removed": r.Name, "kept_sealed": true}, nil
}

// listed is what a caller sees of a secret: never its value.
type listed struct {
	Name    string      `json:"name"`
	Kind    string      `json:"kind,omitempty"`
	User    string      `json:"user,omitempty"`
	HasTOTP bool        `json:"has_totp"`
	Uses    []string    `json:"uses"`
	Callers []string    `json:"callers"`
	HTTP    *httpPolicy `json:"http,omitempty"`
	Fill    []string    `json:"fill,omitempty"`
	Sudo    []string    `json:"sudo,omitempty"`
	Origin  string      `json:"origin,omitempty"`
	Changed string      `json:"changed,omitempty"`
}

func (b *broker) list(p peer) (any, error) {
	key, _ := b.session()
	if key == nil {
		return nil, fail("locked", "micecage is locked", "the owner runs micecage unlock")
	}
	defer wipe(key)
	b.store.mu.RLock()
	recs, err := b.store.allRecords(key)
	b.store.mu.RUnlock()
	if err != nil {
		return nil, fail("refused", err.Error(), "")
	}
	out := []listed{}
	for _, r := range recs {
		if !b.isOwner(p) && !mayCall(r.Policy, p) {
			continue
		}
		out = append(out, listed{Name: r.Name, Kind: r.Kind, User: r.User, HasTOTP: r.TOTP != "", Uses: r.Policy.Uses, Callers: r.Policy.Callers, HTTP: r.Policy.HTTP, Fill: r.Policy.Fill, Sudo: r.Policy.Sudo, Origin: r.Origin, Changed: r.Changed})
	}
	return out, nil
}

func mayCall(pol policy, p peer) bool {
	return slices.Contains(pol.Callers, p.User) || slices.Contains(pol.Callers, "uid:"+strconv.FormatUint(uint64(p.UID), 10))
}

func (b *broker) logView(p peer, r *request) (any, error) {
	if !b.isOwner(p) {
		return nil, fail("refused", "only the owner's account reads the use log", "")
	}
	entries, seq, problem, err := b.log.view(r.Tail)
	if err != nil {
		return nil, err
	}
	return map[string]any{"entries": entries, "count": seq, "chain_ok": problem == "", "problem": problem}, nil
}

func (b *broker) logRotate(p peer, r *request, e *logEntry) (any, error) {
	key, err := b.ownerChange(p, r, e)
	if err != nil {
		return nil, err
	}
	wipe(key)
	e.logged = true
	aside, err := b.log.rotate(b.now(), p.entry())
	if err != nil {
		return nil, err
	}
	b.anchorNow("rotate")
	return map[string]any{"set_aside": aside}, nil
}

// readRecord opens one record under the store's read lock.
func (b *broker) readRecord(key []byte, name string) (*record, error) {
	b.store.mu.RLock()
	defer b.store.mu.RUnlock()
	m, err := b.store.loadManifest(key)
	if err != nil {
		return nil, err
	}
	return b.store.readRecord(key, m, name)
}

// use is the one way a secret is used: never returned, each use checked
// against the secret's sealed policy and logged before it happens. No lock
// is held while the request goes out or the pipe is written.
func (b *broker) use(p peer, r *request, fd int, e *logEntry) (any, error) {
	defer func() {
		if fd >= 0 {
			closeFD(fd)
		}
	}()
	if !validName(r.Name) {
		return nil, fail("usage", fmt.Sprintf("%q is not a name", capText(r.Name, 64)), "micecage list")
	}
	if !slices.Contains(knownUses, r.Use) {
		return nil, fail("usage", "use NAME with http, code, fill or sudo", "")
	}
	key, _ := b.session()
	if key == nil {
		return nil, fail("locked", "micecage is locked", "the owner runs micecage unlock")
	}
	defer wipe(key)
	if ok, why := b.log.state(); !ok {
		return nil, fail("refused", "the use log was changed outside micecage ("+why+"), so nothing is used until the owner looks", "micecage log, then micecage log --rotate")
	}
	rec, err := b.readRecord(key, r.Name)
	if errors.Is(err, errNotFound) {
		return nil, fail("not_found", "no secret "+r.Name, "micecage list")
	} else if err != nil {
		return nil, fail("refused", err.Error(), "")
	}
	if !mayCall(rec.Policy, p) {
		return nil, fail("refused", fmt.Sprintf("%s may not use %s", p.User, r.Name), "the owner names the account: micecage policy "+r.Name+" --callers ...")
	}
	if !slices.Contains(rec.Policy.Uses, r.Use) {
		return nil, fail("refused", fmt.Sprintf("%s has no %s use", r.Name, r.Use), "")
	}
	switch r.Use {
	case "http":
		req, target, err := buildHTTP(rec, r)
		if err != nil {
			return nil, fail("refused", err.Error(), "")
		}
		release, ok := b.httpSlot(p.UID)
		if !ok {
			return nil, fail("busy", fmt.Sprintf("%d web requests were under way for %v (%d per account at most): nothing was sent", maxHTTP, slotWait, maxHTTPPerUID), "try again in a moment")
		}
		// Locked while it waited: nothing goes out.
		if now, _ := b.session(); now == nil {
			release()
			return nil, fail("locked", "micecage was locked while the request waited: nothing was sent", "the owner runs micecage unlock")
		} else {
			wipe(now)
		}
		e.Target, e.OK = target, true
		if err := b.record(e); err != nil {
			release()
			return nil, fail("failed", "the use log could not be written, so nothing was sent: "+err.Error(), "")
		}
		a, err := b.doHTTP(rec, req)
		if err != nil {
			release()
			return nil, err
		}
		a.release = release
		return a, nil
	case "code":
		code, left, err := totpNow(rec.TOTP, b.now())
		if err != nil {
			return nil, fail("refused", r.Name+": "+err.Error(), "")
		}
		e.OK = true
		if err := b.record(e); err != nil {
			return nil, fail("failed", "the use log could not be written, so no code was given: "+err.Error(), "")
		}
		return map[string]any{"code": code, "valid_for_seconds": left}, nil
	}
	// fill and sudo
	if fd < 0 {
		return nil, fail("usage", "fill and sudo take the write end of one pipe", "")
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
		return nil, fail("refused", "the descriptor is not a pipe: micecage writes a value into a pipe only, never into a file", "")
	}
	var value string
	if r.Use == "fill" {
		if !slices.Contains(rec.Policy.Fill, r.Field) {
			return nil, fail("refused", fmt.Sprintf("%s may not fill its %q", r.Name, capText(r.Field, 16)), "")
		}
		switch r.Field {
		case "user":
			value = rec.User
		case "password":
			value = rec.Value
		case "code":
			if value, _, err = totpNow(rec.TOTP, b.now()); err != nil {
				return nil, fail("refused", err.Error(), "")
			}
		}
	} else {
		if len(r.Argv) == 0 || !slices.Contains(rec.Policy.Sudo, filepath.Base(r.Argv[0])) {
			return nil, fail("refused", fmt.Sprintf("%s may give sudo its password for %s only", r.Name, strings.Join(rec.Policy.Sudo, ", ")), "")
		}
		value = rec.Value
	}
	if len(value) >= pipeAtomic {
		return nil, fail("refused", fmt.Sprintf("the value is %d bytes, more than one pipe write takes", len(value)), "")
	}
	e.Target = "a pipe of pid " + strconv.Itoa(int(p.PID)) + ", the caller says for: " + strings.Join(firstWords(r.Argv, 4), " ")
	if r.Use == "fill" {
		e.Target = r.Field + " into " + e.Target
	}
	e.OK = true
	if err := b.record(e); err != nil {
		return nil, fail("failed", "the use log could not be written, so nothing was written: "+err.Error(), "")
	}
	// Written without blocking and with a deadline: a pipe nobody reads
	// holds this request only, never the broker (finding H2). A write under
	// PIPE_BUF is all or nothing.
	if err := syscall.SetNonblock(fd, true); err != nil {
		return nil, fail("failed", "the pipe could not be written: "+err.Error(), "")
	}
	f := os.NewFile(uintptr(fd), "pipe")
	fd = -1
	defer f.Close()
	f.SetWriteDeadline(time.Now().Add(pipeTimeout))
	buf := make([]byte, 0, len(value)+1)
	buf = append(append(buf, value...), '\n')
	defer wipe(buf)
	if _, err := f.Write(buf); err != nil {
		return nil, fail("failed", "the pipe took nothing before its deadline or closed: nothing was written", "")
	}
	return map[string]any{"written": true}, nil
}

func firstWords(argv []string, n int) []string {
	if len(argv) > n {
		return append(slices.Clone(argv[:n]), "...")
	}
	return argv
}

// asciiLower lowercases ASCII letters only: strings.ToLower's Unicode rules
// turn "İ" and the Kelvin sign into ASCII letters a dialer never sees
// (finding C1).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// plainHostName is a DNS name as it is dialled: ASCII letters, digits, '-'
// and '_' in dot-separated labels. A name with any other byte (Unicode, an
// escape) is refused, never mapped: international names are written in
// their xn-- form.
func plainHostName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// plainHost is a request's or a policy's host: a plain name or an IP
// address (an IPv6 one without a zone).
func plainHost(h string) bool {
	if strings.Contains(h, ":") {
		ip := net.ParseIP(h)
		return ip != nil && !strings.Contains(h, "%")
	}
	return plainHostName(h)
}

// parseHostEntry reads one of a policy's hosts: NAME, *.NAME (every name
// under NAME, not NAME itself), an IP address, [IPv6], each with :PORT or
// not (443).
func parseHostEntry(h string) (wild bool, host, port string, err error) {
	bad := func() (bool, string, string, error) {
		return false, "", "", fmt.Errorf("%q is not a host (NAME, *.NAME, an IP address, [IPv6], each with :PORT or not; ASCII only)", h)
	}
	s := asciiLower(h)
	if rest, ok := strings.CutPrefix(s, "*."); ok {
		wild, s = true, rest
	}
	host = s
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 || wild {
			return bad()
		}
		host = s[1:end]
		if rest := s[end+1:]; rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return bad()
			}
			port = rest[1:]
		}
		if !strings.Contains(host, ":") || !plainHost(host) {
			return bad()
		}
	} else if i := strings.LastIndexByte(s, ':'); i >= 0 {
		host, port = s[:i], s[i+1:]
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return bad()
		}
	}
	host = strings.TrimSuffix(host, ".")
	if !strings.Contains(host, ":") && !plainHostName(host) {
		return bad()
	}
	return wild, host, port, nil
}

// hostAllowed: an entry matches its own host, *.NAME the names under NAME;
// on the https port unless the entry names another.
func hostAllowed(u *url.URL, hosts []string) bool {
	host := strings.TrimSuffix(asciiLower(u.Hostname()), ".")
	if !plainHost(host) {
		return false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	for _, h := range hosts {
		wild, eh, ep, err := parseHostEntry(h)
		if err != nil {
			continue
		}
		if ep == "" {
			ep = "443"
		}
		if port != ep {
			continue
		}
		if wild && strings.HasSuffix(host, "."+eh) || !wild && host == eh {
			return true
		}
	}
	return false
}

// checkPath refuses a path a server could read as another one: a "." or
// ".." segment, also once its escapes are decoded; an empty segment (//);
// a ";" or its escape, which servers such as Tomcat read as parameters
// that hide a ".." (..;/ and ..%3B/: finding N5); an escape of a character
// a plain address never escapes (%2e, %2f, %5c, %25, an unreserved letter
// or digit, a control character), which is how %2e%2e and %252e hide a
// ".."; and an escape that decodes to no UTF-8 (%C0%AE, an old way to
// write a dot).
func checkPath(p string) error {
	if strings.Contains(p, ";") {
		return errors.New("the path holds a ;, which some servers read as parameters that hide a ..")
	}
	for i := 0; i < len(p); i++ {
		if p[i] != '%' {
			continue
		}
		if i+2 >= len(p) || !isHex(p[i+1]) || !isHex(p[i+2]) {
			return errors.New("a broken %-escape in the path")
		}
		c := unhex(p[i+1])<<4 | unhex(p[i+2])
		if c < 0x20 || c == 0x7f || c == '%' || c == '/' || c == '\\' || c == '.' || c == ';' || unreserved(c) {
			return fmt.Errorf("the path escapes %q, which a plain address never escapes", string(rune(c)))
		}
		i += 2
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for i, s := range segs {
		dec, err := url.PathUnescape(s)
		if err != nil {
			return errors.New("a broken %-escape in the path")
		}
		if !utf8.ValidString(dec) {
			return errors.New("the path escapes bytes that are no UTF-8 (such as %C0%AE, an old way to hide a dot)")
		}
		if dec == "." || dec == ".." {
			return errors.New("the path holds a . or .. segment")
		}
		if s == "" && i != len(segs)-1 {
			return errors.New("the path holds //")
		}
	}
	return nil
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

func unreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '~'
}

// underPrefix matches a path prefix at a segment boundary: /repos/mine
// matches /repos/mine and /repos/mine/x, never /repos/mine-not; a prefix
// ending in / matches everything under it.
func underPrefix(p, prefix string) bool {
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(p, prefix)
	}
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// plainHeaders are the headers any caller may set; a policy names more
// (--headers). neverHeaders no policy can allow: they carry credentials,
// change how the answer is encoded or cut (Accept-Encoding, Range, TE:
// finding H1), or make a server read another method or address
// (X-HTTP-Method-Override, X-Original-URL: finding M5).
var (
	plainHeaders = []string{"Accept", "Accept-Language", "Content-Type", "User-Agent", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"}
	neverHeaders = []string{"Authorization", "Cookie", "Host", "Accept-Encoding", "Range", "If-Range", "Te", "Transfer-Encoding", "Content-Length", "Content-Encoding", "Connection", "Upgrade", "Expect", "Trailer", "Keep-Alive", "Forwarded", "X-Http-Method-Override", "X-Http-Method", "X-Method-Override", "X-Original-Url", "X-Rewrite-Url", "X-Real-Ip"}
)

func neverHeader(ck string) bool {
	return slices.Contains(neverHeaders, ck) || strings.HasPrefix(ck, "Proxy-") || strings.HasPrefix(ck, "Sec-") || strings.HasPrefix(ck, "X-Forwarded-")
}

func buildHTTP(rec *record, r *request) (*http.Request, string, error) {
	pol := rec.Policy.HTTP
	if pol == nil {
		return nil, "", errors.New("it has no http policy")
	}
	method := strings.ToUpper(r.Method)
	methods := pol.Methods
	if len(methods) == 0 {
		methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}
	}
	if !slices.Contains(methods, method) {
		return nil, "", fmt.Errorf("%q is not one of its methods (%s)", capText(r.Method, 16), strings.Join(methods, ", "))
	}
	for i := 0; i < len(r.URL); i++ {
		if c := r.URL[i]; c <= ' ' || c >= 0x7f {
			return nil, "", errors.New("the address holds a space, a control character or a non-ASCII byte: write it %-escaped (and an international host in its xn-- form)")
		}
	}
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, "", errors.New("the address is not a plain https:// address (no user name, no fragment)")
	}
	// url.Parse unescapes a host: an escape there is refused as written.
	if _, rest, ok := strings.Cut(r.URL, "://"); ok {
		if end := strings.IndexAny(rest, "/?#"); end >= 0 {
			rest = rest[:end]
		}
		if strings.Contains(rest, "%") {
			return nil, "", fmt.Errorf("%q has an escape in its host: nothing was sent", capText(rest, 80))
		}
	}
	if !plainHost(strings.TrimSuffix(asciiLower(u.Hostname()), ".")) || strings.Contains(u.Host, "%") {
		return nil, "", fmt.Errorf("%q is not a plain host (ASCII letters, digits, - and . only; no escapes): nothing was sent", capText(u.Host, 80))
	}
	if !hostAllowed(u, pol.Hosts) {
		return nil, "", fmt.Errorf("%s is not one of its hosts (%s): nothing was sent", u.Host, strings.Join(pol.Hosts, ", "))
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if err := checkPath(p); err != nil {
		return nil, "", fmt.Errorf("%v: refused", err)
	}
	paths := pol.Paths
	if len(paths) == 0 {
		paths = []string{"/"}
	}
	if !slices.ContainsFunc(paths, func(prefix string) bool { return underPrefix(p, prefix) }) {
		return nil, "", fmt.Errorf("%s is outside its paths (%s)", p, strings.Join(paths, ", "))
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, "", fmt.Errorf("the address has a malformed query (%v): nothing was sent", err)
	}
	authHeader := ""
	if strings.HasPrefix(pol.Auth, "header:") {
		authHeader = http.CanonicalHeaderKey(strings.TrimPrefix(pol.Auth, "header:"))
	}
	if strings.HasPrefix(pol.Auth, "query:") && query.Has(strings.TrimPrefix(pol.Auth, "query:")) {
		return nil, "", errors.New("the address already carries the parameter the secret goes in")
	}
	// Some servers (Symfony, Laravel) take a method from ?_method= over the
	// request's own (finding L3).
	for k := range query {
		if strings.EqualFold(k, "_method") {
			return nil, "", errors.New("the address names a method in its query (_method), which some servers take over the request's own")
		}
	}
	for k, v := range r.Header {
		ck := http.CanonicalHeaderKey(k)
		if !validToken(k) {
			return nil, "", fmt.Errorf("the header %q is not a plain header", capText(k, 64))
		}
		if neverHeader(ck) || ck == authHeader {
			return nil, "", fmt.Errorf("a caller may not set %s", ck)
		}
		if ck == "Content-Type" && pol.ContentType != "" && !sameMediaType(v, pol.ContentType) {
			return nil, "", fmt.Errorf("its policy sends Content-Type %s only, not %q", pol.ContentType, capText(v, 64))
		}
		if !slices.Contains(plainHeaders, ck) && !slices.ContainsFunc(pol.Headers, func(h string) bool { return http.CanonicalHeaderKey(h) == ck }) {
			return nil, "", fmt.Errorf("a caller may set %s and the headers its policy names (%s), not %s", strings.Join(plainHeaders, ", "), orNone(pol.Headers), ck)
		}
		for i := 0; i < len(v); i++ {
			if c := v[i]; c < ' ' && c != '\t' || c == 0x7f {
				return nil, "", fmt.Errorf("the header %s holds a control character", ck)
			}
		}
	}
	// The client's Timeout bounds the whole request.
	req, err := http.NewRequest(method, u.String(), bytes.NewReader(r.Body))
	if err != nil {
		return nil, "", err
	}
	for k, v := range r.Header {
		req.Header.Set(k, v)
	}
	// A pinned Content-Type goes with every body: a server that reads a
	// method from a form body (_method) never gets a form (finding L3).
	if pol.ContentType != "" && len(r.Body) > 0 {
		req.Header.Set("Content-Type", pol.ContentType)
	}
	// The answer is scrubbed as it is sent: never compressed.
	req.Header.Set("Accept-Encoding", "identity")
	switch a := pol.Auth; {
	case a == "" || a == "bearer":
		req.Header.Set("Authorization", "Bearer "+rec.Value)
	case a == "basic":
		req.SetBasicAuth(rec.User, rec.Value)
	case strings.HasPrefix(a, "header:"):
		req.Header.Set(authHeader, rec.Value)
	case strings.HasPrefix(a, "query:"):
		q := req.URL.Query()
		q.Set(strings.TrimPrefix(a, "query:"), rec.Value)
		req.URL.RawQuery = q.Encode()
	}
	return req, method + " " + u.Scheme + "://" + u.Host + p, nil
}

// sameMediaType compares two Content-Types by their media type alone.
func sameMediaType(a, b string) bool {
	ma, _, errA := mime.ParseMediaType(a)
	mb, _, errB := mime.ParseMediaType(b)
	return errA == nil && errB == nil && ma == mb
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

// httpAnswer is a web answer, scrubbed, on its way to the caller: the body
// goes base64-encoded as it is written (stream), never built into a whole
// response line, so any byte costs 4/3 of itself, never the 6 a control
// character costs in JSON (finding N2). release frees its web request slot.
type httpAnswer struct {
	Status    int                 `json:"status"`
	Header    map[string][]string `json:"header"`
	Truncated bool                `json:"truncated"`
	body      []byte
	release   func()
}

// stream writes the answer as one response line: {"ok":true,"data":{...,
// "body_base64":"..."}}.
func (a *httpAnswer) stream(w io.Writer) error {
	meta, err := json.Marshal(a)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(w, 32<<10)
	bw.WriteString(`{"ok":true,"data":`)
	bw.Write(meta[:len(meta)-1])
	bw.WriteString(`,"body_base64":"`)
	enc := base64.NewEncoder(base64.StdEncoding, bw)
	enc.Write(a.body)
	enc.Close()
	bw.WriteString("\"}}\n")
	return bw.Flush()
}

func (a *httpAnswer) done() {
	wipe(a.body)
	if a.release != nil {
		a.release()
	}
}

// encodedAs is the answer's Content-Encoding when any of its values, on any
// of its lines, is other than identity (finding N3: the first line alone
// was read, so "identity" then "gzip" passed).
func encodedAs(h http.Header) string {
	values := h.Values("Content-Encoding")
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" && !strings.EqualFold(p, "identity") {
				return strings.Join(values, ", ")
			}
		}
	}
	return ""
}

// lookAhead is how far past a cut an answer is read, and how much before it
// is withheld when no marker ends it: the longest form, and room for the
// line ends of a form wrapped at 16 characters a line or more.
func lookAhead(forms [][]byte) int {
	n := 0
	for _, f := range forms {
		n = max(n, len(f))
	}
	return n + n/4 + 4
}

// readUpTo reads at most limit bytes; each buffer it outgrows is wiped (an
// answer can hold the secret until it is scrubbed).
func readUpTo(r io.Reader, limit int) ([]byte, error) {
	buf := make([]byte, 0, min(64<<10, limit))
	for {
		if len(buf) == cap(buf) {
			if len(buf) >= limit {
				return buf, nil
			}
			grown := make([]byte, len(buf), min(2*cap(buf), limit))
			copy(grown, buf)
			wipe(buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
}

// doHTTP makes the request and gives back the answer with every form of
// the secret replaced. An encoded answer (gzip, br, ...) is refused: what
// micecage cannot read, it cannot scrub. A long answer is scrubbed before
// it is cut, with enough read past the cut to see a form that straddles it,
// and the bytes just before the cut that could begin a form are withheld.
func (b *broker) doHTTP(rec *record, req *http.Request) (*httpAnswer, error) {
	forms := secretForms(rec)
	marker := "[micecage:" + rec.Name + "]"
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fail("failed", "the request failed: "+scrub(err.Error(), forms, marker), "")
	}
	defer resp.Body.Close()
	if ce := encodedAs(resp.Header); ce != "" {
		return nil, fail("refused", fmt.Sprintf("the answer came encoded (Content-Encoding: %s), which micecage cannot scrub: not given back", capText(scrub(ce, forms, marker), 40)), "")
	}
	look := lookAhead(forms)
	raw, err := readUpTo(resp.Body, maxBody+look)
	defer wipe(raw)
	if err != nil {
		return nil, fail("failed", "the answer could not be read: "+scrub(err.Error(), forms, marker), "")
	}
	truncated := len(raw) > maxBody
	cut := -1
	if truncated {
		cut = maxBody
	}
	text, cut, joined := unwrapForms(raw, forms, cut)
	if joined {
		defer wipe(text)
	}
	body, plainTail := scrubText(text, forms, marker, cut)
	if truncated {
		body = body[:len(body)-min(max(look-1, 0), plainTail)]
	}
	headers := map[string][]string{}
	for k, vs := range resp.Header {
		k = scrub(k, forms, marker)
		for _, v := range vs {
			headers[k] = append(headers[k], scrub(v, forms, marker))
		}
	}
	return &httpAnswer{Status: resp.StatusCode, Header: headers, Truncated: truncated, body: body}, nil
}

// unwrapForms finds base64 text a site wrapped (MIME at 76 characters a
// line with CRLF, PEM at 64 with LF) or wrote with JSON's escapes (\n, \r,
// \/), which hides a form from a plain search (finding N4). Each such run
// whose joined text holds a form is given joined, so scrubText marks it;
// a run that holds none is left as it was. The cut moves back by what is
// taken out before it. joined says whether text is a new buffer.
func unwrapForms(text []byte, forms [][]byte, cut int) (out []byte, newCut int, joined bool) {
	newCut = cut
	last := 0
	for i := 0; i < len(text); {
		if n, _ := b64Unit(text, i); n == 0 {
			i++
			continue
		}
		// A run: base64 units and line ends, from a unit to a unit.
		start, end, wrapped := i, i, false
		lineEnd := false
		for j := i; j < len(text); {
			if n, escaped := b64Unit(text, j); n > 0 {
				if lineEnd || escaped {
					wrapped = true
				}
				lineEnd = false
				j += n
				end = j
				continue
			}
			if n := lineEndAt(text, j); n > 0 {
				lineEnd = true
				j += n
				continue
			}
			break
		}
		i = max(end, i+1)
		if !wrapped {
			continue
		}
		run, removed := joinRun(text[start:end], cut-start)
		hit := slices.ContainsFunc(forms, func(f []byte) bool { return bytes.Contains(run, f) })
		if !hit {
			wipe(run)
			continue
		}
		if out == nil {
			out = make([]byte, 0, len(text))
		}
		out = append(out, text[last:start]...)
		out = append(out, run...)
		wipe(run)
		last = end
		if cut >= 0 && start < cut {
			newCut -= removed
		}
	}
	if out == nil {
		return text, cut, false
	}
	return append(out, text[last:]...), newCut, true
}

// b64Unit is the length of the base64 character at i (an escaped \/ is
// one, two bytes long), and whether it was escaped; 0 when none is there.
func b64Unit(t []byte, i int) (int, bool) {
	c := t[i]
	if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_' || c == '=' {
		return 1, false
	}
	if c == '\\' && i+1 < len(t) && t[i+1] == '/' {
		return 2, true
	}
	return 0, false
}

// lineEndAt is the length of a line end at i: CR, LF, or JSON's \r and \n.
func lineEndAt(t []byte, i int) int {
	switch {
	case t[i] == '\r' || t[i] == '\n':
		return 1
	case t[i] == '\\' && i+1 < len(t) && (t[i+1] == 'r' || t[i+1] == 'n'):
		return 2
	}
	return 0
}

// joinRun is a run without its line ends and with \/ as /, and how many
// bytes it lost before position cutAt.
func joinRun(run []byte, cutAt int) ([]byte, int) {
	out := make([]byte, 0, len(run))
	removed := 0
	for k := 0; k < len(run); {
		if n, escaped := b64Unit(run, k); n > 0 {
			if escaped {
				out = append(out, '/')
			} else {
				out = append(out, run[k])
			}
			if k < cutAt {
				removed += n - 1
			}
			k += n
			continue
		}
		n := max(lineEndAt(run, k), 1)
		if k < cutAt {
			removed += n
		}
		k += n
	}
	return out, removed
}

// secretForms is every form of the value micecage looks for in an answer,
// longest first: plain; %-escaped (as a query and as a path, with upper and
// lower case hex); JSON-escaped (also with \/); hex in both cases; base64 in
// its four alphabets, of the value and of user:value; and, for base64 text
// the value is part of (a "Bearer " header echoed in base64, a JSON body),
// the groups that hold only the value's bytes at each of the three
// alignments. What a site does beyond these (encrypting, hashing, splitting
// the value) is not found: an endpoint that echoes its request is a reveal.
func secretForms(rec *record) [][]byte {
	v := rec.Value
	if v == "" {
		return nil
	}
	seen := map[string]bool{}
	var out [][]byte
	put := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, []byte(s))
		}
	}
	put(v)
	for _, esc := range []string{url.QueryEscape(v), url.PathEscape(v)} {
		put(esc)
		put(lowerEscapes(esc))
	}
	var j bytes.Buffer
	enc := json.NewEncoder(&j)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
	plainJSON := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(j.String()), `"`), `"`)
	htmlJSON, _ := json.Marshal(v)
	for _, s := range []string{plainJSON, string(htmlJSON[1 : len(htmlJSON)-1])} {
		put(s)
		put(strings.ReplaceAll(s, "/", `\/`))
	}
	hx := hex.EncodeToString([]byte(v))
	put(hx)
	put(strings.ToUpper(hx))
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		put(e.EncodeToString([]byte(v)))
		if rec.User != "" {
			put(e.EncodeToString([]byte(rec.User + ":" + v)))
		}
	}
	for s := 0; s < 3 && s < len(v); s++ {
		core := []byte(v[s:])
		core = core[:len(core)/3*3]
		if len(core) > 0 {
			put(base64.RawStdEncoding.EncodeToString(core))
			put(base64.RawURLEncoding.EncodeToString(core))
		}
	}
	slices.SortStableFunc(out, func(a, b []byte) int { return len(b) - len(a) })
	return out
}

// lowerEscapes writes a %-escaped text's hex digits in lower case.
func lowerEscapes(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			for _, k := range []int{i + 1, i + 2} {
				if b[k] >= 'A' && b[k] <= 'F' {
					b[k] += 'a' - 'A'
				}
			}
			i += 2
		}
	}
	return string(b)
}

// scrubText replaces every form in text with the marker, keeping what
// starts before cut (cut < 0: all of it); a form that starts before the cut
// and ends after it is replaced whole. It returns the result and how many
// bytes at its end follow the last marker.
func scrubText(text []byte, forms [][]byte, marker string, cut int) ([]byte, int) {
	if cut < 0 || cut > len(text) {
		cut = len(text)
	}
	out := make([]byte, 0, cut+len(marker))
	next := make([]int, len(forms))
	for k := range next {
		next[k] = -2
	}
	i, tail := 0, 0
	for i < cut {
		best, blen := -1, 0
		for k, f := range forms {
			if next[k] == -2 || next[k] >= 0 && next[k] < i {
				if j := bytes.Index(text[i:], f); j >= 0 {
					next[k] = i + j
				} else {
					next[k] = -1
				}
			}
			if n := next[k]; n >= 0 && (best < 0 || n < best || n == best && len(f) > blen) {
				best, blen = n, len(f)
			}
		}
		if best < 0 || best >= cut {
			out = append(out, text[i:cut]...)
			tail += cut - i
			break
		}
		out = append(out, text[i:best]...)
		out = append(out, marker...)
		i, tail = best+blen, 0
	}
	return out, tail
}

func scrub(s string, forms [][]byte, marker string) string {
	out, _ := scrubText([]byte(s), forms, marker, -1)
	return string(out)
}

// readLine reads one line from a reader without its newline (the approval
// prompt; secrets are read by readSecret, which keeps no copy).
func readLine(r io.Reader) ([]byte, error) {
	line, err := bufio.NewReader(r).ReadBytes('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		return nil, err
	}
	return bytes.TrimRight(line, "\r\n"), nil
}
