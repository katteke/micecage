// Command micecage lets agents use secrets without ever reading them.
//
// It runs as its own account and keeps every secret sealed under a key that
// only the owner's passphrase opens. A caller asks over a Unix socket; the
// kernel says who it is. micecage then makes the web request with the
// secret, gives a one-time code, or writes a value into a pipe for a program
// the secret's policy allows, and logs each use. There is no command that
// prints a secret.
//
// Exit codes: 0 done, 1 failed or refused, 2 usage error, 3 needs approval
// (a change without -y), 4 found something (health).
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

var version = "0.1.0-dev"

const defaultSocket = "/run/micecage/micecage.sock"

// callWait is how long the CLI waits for an answer: the broker's own limit
// for a request (its http timeout and a margin) and a little more.
const callWait = httpTimeout + 60*time.Second

const usage = `micecage: agents use secrets without reading them (AGPL-3.0-only)

  micecage serve --store DIR --owner USER [--socket PATH] [--max-unlock 24h]
  micecage init --store DIR [--generate] [-n|-y]
  micecage unlock [--for 8h] [--accept-rollback]   (the owner, with the passphrase)
  micecage lock | status | health | list
  micecage add NAME [policy] [--kind K] [--user U] [--note T] [--with-totp|--totp-fd N] [--value-fd N] [-n|-y]
  micecage policy NAME [policy] [-n|-y]
  micecage remove NAME [-n|-y]
  micecage http NAME METHOD URL [-H 'Name: value']... [--data TEXT|@FILE|@-]
  micecage code NAME
  micecage fill NAME [--field password|user|code] -- PROGRAM [ARGS...]
  micecage sudo NAME -- COMMAND [ARGS...]
  micecage log [--tail N] [--rotate]
  micecage import lmice --vault NAME [--data DIR] [--key FILE] [--trust-unbound] [-n|-y]
                                       (imports values with no uses: set each policy after)

  policy: --callers USER,... --uses http,code,fill,sudo --hosts HOST,... [--paths /p,...]
          [--methods GET,...] [--headers NAME,...] [--content-type TYPE]
          [--auth bearer|basic|header:NAME|query:NAME] [--fill user,password,code] [--sudo CMD,...]
          --hosts api.example.com matches that host only; *.example.com every name under it
          --paths /repos/mine matches /repos/mine and /repos/mine/..., not /repos/mine-x
          --headers names what a caller may set beyond Accept, Content-Type, User-Agent, If-*
          --content-type pins the Content-Type every body goes with (a form can carry _method)
          fill and sudo hand the value to the caller's program: sudo means root for its callers
  lock without the socket (root or systemd): systemctl kill --kill-whom=main -s USR1 micecage
  --accept-rollback takes a store or log older than its last anchor in the journal as it is
  everywhere: --socket PATH (or MICECAGE_SOCKET), --broker-user NAME (the account micecage
          runs as, micecage; nothing is sent to a socket another account answers), -o json,
          --passphrase-fd N
  exit codes: 0 done, 1 failed or refused, 2 usage, 3 needs approval, 4 found something
`

type cli struct {
	socket     string
	brokerUser string
	json       bool
	dryRun     bool
	yes        bool
	store      string
	passFD     int
	stdout     io.Writer
	stderr     io.Writer
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	c := &cli{socket: os.Getenv("MICECAGE_SOCKET"), brokerUser: "micecage", passFD: -1, stdout: stdout, stderr: stderr}
	if c.socket == "" {
		c.socket = defaultSocket
	}
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		value := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		var ok = true
		switch a {
		case "--socket":
			c.socket, ok = value()
		case "--broker-user":
			c.brokerUser, ok = value()
		case "--store":
			c.store, ok = value()
		case "-o", "--format":
			var f string
			f, ok = value()
			c.json = f == "json"
			ok = ok && (f == "json" || f == "text")
		case "--json":
			c.json = true
		case "-n", "--dry-run":
			c.dryRun = true
		case "-y", "--yes":
			c.yes = true
		case "--passphrase-fd":
			var v string
			v, ok = value()
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				c.passFD = n
			} else {
				ok = false
			}
		default:
			rest = append(rest, a)
		}
		if !ok {
			return c.exit(fail("usage", a+" needs a value", "micecage help"))
		}
	}
	if len(rest) == 0 {
		fmt.Fprint(stdout, usage)
		return 0
	}
	cmd, words := rest[0], rest[1:]
	var err error
	switch cmd {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version", "--version":
		fmt.Fprintln(stdout, "micecage "+version)
		return 0
	case "serve":
		err = c.serve(words)
	case "init":
		err = c.init(words)
	case "unlock":
		err = c.unlock(words)
	case "lock":
		err = c.simple("lock", words)
	case "status":
		err = c.simple("status", words)
	case "health":
		return c.health(words)
	case "list":
		err = c.list(words)
	case "add":
		err = c.add(words)
	case "policy":
		err = c.policyCmd(words)
	case "remove":
		err = c.remove(words)
	case "http":
		err = c.httpCmd(words)
	case "code":
		err = c.code(words)
	case "fill":
		return c.pipeUse("fill", words)
	case "sudo":
		return c.pipeUse("sudo", words)
	case "log":
		err = c.logCmd(words)
	case "import":
		err = c.importCmd(words)
	default:
		err = fail("usage", fmt.Sprintf("no command %q (there is none that shows a secret)", cmd), "micecage help")
	}
	return c.exit(err)
}

// exit prints an error in lmice's shape and gives its exit code.
func (c *cli) exit(err error) int {
	if err == nil {
		return 0
	}
	var oe *opError
	if !errors.As(err, &oe) {
		oe = fail("failed", err.Error(), "")
	}
	if c.json {
		json.NewEncoder(c.stdout).Encode(map[string]any{"error": oe.errBody})
	} else {
		msg := "micecage: " + oe.Message
		if oe.Hint != "" {
			msg += " (" + oe.Hint + ")"
		}
		fmt.Fprintln(c.stderr, msg)
	}
	switch oe.Code {
	case "usage":
		return 2
	case "needs_approval":
		return 3
	case "found":
		return 4
	}
	return 1
}

func (c *cli) print(data any, text string) error {
	if c.json {
		return json.NewEncoder(c.stdout).Encode(data)
	}
	fmt.Fprintln(c.stdout, text)
	return nil
}

// approve: -y, or a person answering y at a terminal; else exit 3.
func (c *cli) approve(question string) error {
	if c.yes {
		return nil
	}
	if isTerminal(os.Stdin) && isTerminal(os.Stdout) {
		fmt.Fprint(c.stderr, question+" [y/N] ")
		line, _ := readLine(os.Stdin)
		if strings.EqualFold(strings.TrimSpace(string(line)), "y") {
			return nil
		}
		return fail("refused", "not approved", "")
	}
	return fail("needs_approval", question, "add -y to approve, -n to see the plan")
}

// passphrase reads the passphrase, the process made non-dumpable first.
func (c *cli) passphrase(prompt string) ([]byte, error) {
	if err := makeNonDumpable(); err != nil {
		return nil, fmt.Errorf("could not make this process non-dumpable: %v", err)
	}
	if c.passFD >= 0 {
		f := os.NewFile(uintptr(c.passFD), "passphrase")
		defer f.Close()
		line, err := readSecret(f, 1024)
		if err != nil || len(line) == 0 {
			return nil, fail("usage", "nothing to read on --passphrase-fd", "")
		}
		return line, nil
	}
	p, err := readHidden(prompt)
	if err != nil {
		return nil, fail("usage", "the passphrase is asked on a terminal (or give --passphrase-fd N)", "")
	}
	return p, nil
}

type clientResponse struct {
	OK    bool            `json:"ok"`
	Error *errBody        `json:"error"`
	Data  json.RawMessage `json:"data"`
}

// brokerUID is the account micecage runs as (--broker-user, a name or a
// number; never from the environment, which an agent could set).
func (c *cli) brokerUID() (uint32, error) {
	if u, err := user.Lookup(c.brokerUser); err == nil {
		n, _ := strconv.ParseUint(u.Uid, 10, 32)
		return uint32(n), nil
	}
	if n, err := strconv.ParseUint(c.brokerUser, 10, 32); err == nil {
		return uint32(n), nil
	}
	return 0, fail("failed", "no account "+c.brokerUser+" on this machine: micecage runs as its own account (docs/phase-2.md)", "--broker-user NAME names the account micecage runs as")
}

// connectRetry is how long lock and status, which hold nothing and do
// nothing twice, keep trying under a flood of connections: a connect the
// socket cannot queue (EAGAIN: its listen queue full) or refuses
// (ECONNREFUSED: the broker restarting), and a request the broker dropped
// unread ("busy": more than its 128 open connections). The tries are 10 ms
// apart at first, doubling to 200 ms.
const connectRetry = 5 * time.Second

// retrySleep waits between tries; a test replaces it.
var retrySleep = time.Sleep

// patience is the waiting lock and status have left; nil has none.
type patience struct{ waited, delay time.Duration }

// wait sleeps before the next try, or says the time is up.
func (p *patience) wait() bool {
	if p == nil || p.waited >= connectRetry {
		return false
	}
	p.delay = min(max(2*p.delay, 10*time.Millisecond), 200*time.Millisecond)
	retrySleep(p.delay)
	p.waited += p.delay
	return true
}

// retriable is a connect that may get through a moment later.
func retriable(err error) bool {
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.ECONNREFUSED)
}

// connect dials socket, trying a retriable failure again while p waits.
func connect(socket string, p *patience) (*net.UnixConn, error) {
	for {
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
		if err == nil || !retriable(err) || !p.wait() {
			return conn, err
		}
	}
}

// dialBroker connects and checks, with SO_PEERCRED, that the account at the
// other end is micecage's: a passphrase, a value or a request never goes
// to a socket another account answers (an agent's look-alike at
// --socket or MICECAGE_SOCKET). With patience (lock and status), a full
// or refusing socket is tried again.
func dialBroker(socket string, want uint32, p *patience) (*net.UnixConn, error) {
	conn, err := connect(socket, p)
	if err != nil {
		msg, hint := "micecage does not answer at "+socket+": "+err.Error(), "is micecage serve running? --socket PATH or MICECAGE_SOCKET names another socket"
		if p != nil && retriable(err) {
			msg += fmt.Sprintf(" (tried for %v)", connectRetry)
		}
		if p != nil && errors.Is(err, syscall.EAGAIN) {
			hint = "its socket's queue stayed full (another process flooding it?): root, or the owner through systemd, locks it without the socket: systemctl kill --kill-whom=main -s USR1 micecage"
		}
		return nil, fail("failed", msg, hint)
	}
	who, err := peerCred(conn)
	if err != nil {
		conn.Close()
		return nil, fail("failed", "the account answering at "+socket+" could not be named: "+err.Error(), "")
	}
	if who.UID != want {
		conn.Close()
		return nil, fail("refused", fmt.Sprintf("%s is answered by %s (uid %d), not by micecage's account (uid %d): nothing was sent", socket, who.User, who.UID, want), "--broker-user NAME names the account micecage runs as")
	}
	return conn, nil
}

// checkBroker makes sure micecage's own account answers before a person
// types a secret.
func (c *cli) checkBroker() error {
	want, err := c.brokerUID()
	if err != nil {
		return err
	}
	conn, err := dialBroker(c.socket, want, nil)
	if err != nil {
		return err
	}
	return conn.Close()
}

// call sends one request (with fd, when >= 0) to micecage's account and
// returns its data.
func (c *cli) call(req request, fd int) (json.RawMessage, error) {
	want, err := c.brokerUID()
	if err != nil {
		req.wipe()
		return nil, err
	}
	return call(c.socket, want, req, fd)
}

// call sends one request to the broker at socket, which must answer as
// want, and wipes the request. Lock and status try a full or refusing
// socket, and a "busy" (dropped unread), again for a few seconds
// (connectRetry).
func call(socket string, want uint32, req request, fd int) (json.RawMessage, error) {
	defer req.wipe()
	var p *patience
	if req.Op == "lock" || req.Op == "status" {
		p = &patience{}
	}
	for {
		data, err := callOnce(socket, want, req, fd, p)
		var oe *opError
		if err == nil || !errors.As(err, &oe) || oe.Code != "busy" || !p.wait() {
			return data, err
		}
	}
}

// callOnce sends req once.
func callOnce(socket string, want uint32, req request, fd int, p *patience) (json.RawMessage, error) {
	conn, err := dialBroker(socket, want, p)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// The broker ends a request within its http timeout and a margin; a
	// broker that does not answer by then is said to, not waited on.
	conn.SetDeadline(time.Now().Add(callWait))
	raw, err := encodeRequest(req)
	if err != nil {
		return nil, err
	}
	if fd >= 0 {
		_, _, err = conn.WriteMsgUnix(raw, syscall.UnixRights(fd), nil)
	} else {
		_, err = conn.Write(raw)
	}
	wipe(raw)
	if err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(io.LimitReader(conn, 16<<20)).ReadBytes('\n')
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return nil, fail("failed", fmt.Sprintf("micecage did not answer within %v", callWait), "micecage health; journalctl -u micecage")
	}
	if err != nil && len(line) == 0 {
		return nil, fail("failed", "micecage closed the connection without an answer", "")
	}
	var resp clientResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("an answer micecage did not write: %v", err)
	}
	if !resp.OK {
		if resp.Error == nil {
			return nil, fail("failed", "micecage refused without saying why", "")
		}
		return nil, &opError{*resp.Error}
	}
	return resp.Data, nil
}

func noWords(words []string, usageLine string) error {
	if len(words) > 0 {
		return fail("usage", fmt.Sprintf("unexpected %q: %s", strings.Join(words, " "), usageLine), "")
	}
	return nil
}

func (c *cli) simple(op string, words []string) error {
	if err := noWords(words, "micecage "+op); err != nil {
		return err
	}
	data, err := c.call(request{Op: op}, -1)
	if err != nil {
		return err
	}
	var st map[string]any
	json.Unmarshal(data, &st)
	if c.json {
		return c.print(st, "")
	}
	return c.print(nil, statusText(st))
}

func statusText(st map[string]any) string {
	if r, ok := st["rollback"]; ok {
		return fmt.Sprint(r) + ": nothing is served until the owner runs micecage unlock --accept-rollback"
	}
	if st["locked"] == true {
		s := "micecage is locked: nothing is used until the owner runs micecage unlock"
		if st["log_ok"] == false {
			s += "; the use log was changed outside micecage: " + fmt.Sprint(st["log_problem"])
		}
		if p, ok := st["anchor_problem"]; ok {
			s += "; " + fmt.Sprint(p)
		}
		return s
	}
	s := "micecage is unlocked"
	if st["until"] != nil {
		s += fmt.Sprintf(" until %v; %v secret(s)", st["until"], st["secrets"])
	}
	if st["log_ok"] == false {
		s += "; the use log was changed outside micecage: " + fmt.Sprint(st["log_problem"])
	}
	if p, ok := st["store_problem"]; ok {
		s += "; the store: " + fmt.Sprint(p)
	}
	if p, ok := st["anchor_problem"]; ok {
		s += "; " + fmt.Sprint(p)
	}
	return s
}

// health: 0 when micecage answers and its log and store are whole, 4 when
// it answers with a problem, 1 when it does not answer.
func (c *cli) health(words []string) int {
	if err := noWords(words, "micecage health"); err != nil {
		return c.exit(err)
	}
	data, err := c.call(request{Op: "status"}, -1)
	if err != nil {
		return c.exit(err)
	}
	var st map[string]any
	json.Unmarshal(data, &st)
	healthy := st["log_ok"] != false && st["store_problem"] == nil && st["rollback"] == nil && st["anchor_problem"] == nil
	out := map[string]any{"schema": "micecage.health.v1", "healthy": healthy, "status": st, "version": version}
	c.print(out, statusText(st))
	if !healthy {
		return 4
	}
	return 0
}

func (c *cli) serve(words []string) error {
	var owner string
	maxUnlock := 24 * time.Hour
	for i := 0; i < len(words); i++ {
		switch words[i] {
		case "--owner":
			if i+1 >= len(words) {
				return fail("usage", "--owner USER", "")
			}
			i++
			owner = words[i]
		case "--max-unlock":
			if i+1 >= len(words) {
				return fail("usage", "--max-unlock 8h", "")
			}
			i++
			d, err := time.ParseDuration(words[i])
			if err != nil || d <= 0 || d > 24*time.Hour {
				return fail("usage", "--max-unlock is a time up to 24h", "")
			}
			maxUnlock = d
		default:
			return fail("usage", "unexpected "+words[i]+": micecage serve --store DIR --owner USER", "")
		}
	}
	if c.store == "" || owner == "" {
		return fail("usage", "micecage serve --store DIR --owner USER", "")
	}
	if os.Getuid() == 0 {
		return fail("refused", "micecage serve runs as its own unprivileged account, never as root", "see docs/setup.md")
	}
	u, err := user.Lookup(owner)
	if err != nil {
		return fail("usage", "no account "+owner, "")
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	if err := noDumps(); err != nil {
		return fmt.Errorf("could not make this process non-dumpable: %v", err)
	}
	// Under mlockall memory once used is never given back, so the
	// collector works hardest below the unit's MemoryMax (finding N2). The
	// lock also covers Go's reservation of address space (about 1.3 GB at
	// start, nothing in it used): LimitMEMLOCK=infinity takes it.
	debug.SetMemoryLimit(memoryLimit)
	// Taken from here on: a SIGUSR1 before the broker serves is kept, not
	// the default end of the process.
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1)
	defer signal.Stop(sig)
	if err := lockAllMemory(); err != nil {
		return fail("refused", "could not lock micecage's memory against swap (mlockall: "+err.Error()+"): raise its memory-lock limit (the unit sets LimitMEMLOCK=infinity; by hand, ulimit -l unlimited)", "")
	}
	b, err := newBroker(c.store, uint32(uid), maxUnlock)
	if err != nil {
		return fail("refused", err.Error(), "")
	}
	defer b.close()
	l, err := listenSocket(c.socket)
	if err != nil {
		return err
	}
	go b.signals(sig, func() { l.Close() })
	fmt.Fprintf(c.stderr, "micecage %s: serving %s for owner %s, store %s\n", version, c.socket, owner, c.store)
	err = b.serve(l)
	b.mu.Lock()
	b.lockLocked()
	b.mu.Unlock()
	// b.close (deferred) anchors the store as it is left.
	b.journal(6, "stopped", "micecage stopped")
	return err
}

// listenSocket makes the socket 0660: its group says which accounts may
// connect, and the broker then checks each caller by uid.
func listenSocket(path string) (*net.UnixListener, error) {
	// Linux keeps a socket's path in 108 bytes (sun_path), its end included.
	if len(path) > 107 {
		return nil, fmt.Errorf("the socket path is %d bytes, longer than Linux allows (107): give a shorter --socket", len(path))
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if conn, err := net.Dial("unix", path); err == nil {
			conn.Close()
			return nil, fmt.Errorf("another micecage answers at %s", path)
		}
		os.Remove(path)
	}
	old := syscall.Umask(0o117)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(true)
	return l, os.Chmod(path, 0o660)
}

func (c *cli) init(words []string) error {
	generate := false
	for _, w := range words {
		if w != "--generate" {
			return fail("usage", "unexpected "+w+": micecage init --store DIR [--generate]", "")
		}
		generate = true
	}
	if c.store == "" {
		return fail("usage", "micecage init --store DIR", "")
	}
	question := fmt.Sprintf("Make micecage's keyring in %s (mode 0700, only this account), opened by a passphrase that is never written down here?", c.store)
	if c.dryRun {
		return c.print(map[string]any{"dry_run": true, "would": question}, "dry run, would: "+question)
	}
	if err := c.approve(question); err != nil {
		return err
	}
	if err := makeNonDumpable(); err != nil {
		return err
	}
	var pass []byte
	var err error
	if generate {
		if c.json {
			return fail("usage", "--generate prints the passphrase once on a terminal, never as JSON", "")
		}
		pass, err = generatePassphrase()
		if err != nil {
			return err
		}
	} else {
		if pass, err = c.passphrase("New passphrase (12 characters or more): "); err != nil {
			return err
		}
		if c.passFD < 0 {
			again, err := c.passphrase("Again: ")
			if err != nil {
				return err
			}
			same := string(again) == string(pass)
			wipe(again)
			if !same {
				wipe(pass)
				return fail("usage", "the two passphrases differ", "")
			}
		}
	}
	defer wipe(pass)
	if err := initStore(c.store, pass); err != nil {
		return fail("refused", err.Error(), "")
	}
	if generate {
		fmt.Fprintf(c.stdout, "Your passphrase, shown once (put it in your password manager now; nobody can recover it):\n\n    %s\n\n", pass)
	}
	return c.print(map[string]any{"store": c.store, "made": true}, "keyring made in "+c.store)
}

func generatePassphrase() ([]byte, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	s := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
	wipe(raw)
	var groups []string
	for i := 0; i < len(s); i += 4 {
		groups = append(groups, s[i:min(i+4, len(s))])
	}
	return []byte(strings.Join(groups, "-")), nil
}

func (c *cli) unlock(words []string) error {
	ttl := ""
	accept := false
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--for" && i+1 < len(words):
			i++
			ttl = words[i]
		case words[i] == "--accept-rollback":
			accept = true
		default:
			return fail("usage", "unexpected "+words[i]+": micecage unlock [--for 8h] [--accept-rollback]", "")
		}
	}
	if err := c.checkBroker(); err != nil {
		return err
	}
	pass, err := c.passphrase("Passphrase for micecage: ")
	if err != nil {
		return err
	}
	data, err := c.call(request{Op: "unlock", Passphrase: pass, TTL: ttl, AcceptRollback: accept}, -1)
	if err != nil {
		return err
	}
	var st map[string]any
	json.Unmarshal(data, &st)
	text := fmt.Sprintf("micecage is unlocked until %v", st["until"])
	if a, ok := st["accepted"]; ok {
		text += "; " + fmt.Sprint(a)
	}
	return c.print(st, text)
}

func (c *cli) list(words []string) error {
	if err := noWords(words, "micecage list"); err != nil {
		return err
	}
	data, err := c.call(request{Op: "list"}, -1)
	if err != nil {
		return err
	}
	var items []listed
	json.Unmarshal(data, &items)
	if c.json {
		return c.print(items, "")
	}
	if len(items) == 0 {
		return c.print(nil, "no secrets you may use")
	}
	var b strings.Builder
	for _, it := range items {
		fmt.Fprintf(&b, "%-32s %-6s uses %-16s callers %s", printable(it.Name), printable(it.Kind), printable(strings.Join(it.Uses, ",")), printable(strings.Join(it.Callers, ",")))
		if it.HTTP != nil {
			fmt.Fprintf(&b, "  hosts %s", printable(strings.Join(it.HTTP.Hosts, ",")))
		}
		b.WriteString("\n")
	}
	return c.print(nil, strings.TrimRight(b.String(), "\n"))
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// policyFlags reads the policy flags; the rest are returned.
func policyFlags(words []string) (policy, []string, error) {
	var p policy
	var h httpPolicy
	var rest []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		take := func() (string, error) {
			if i+1 >= len(words) {
				return "", fail("usage", w+" needs a value", "")
			}
			i++
			return words[i], nil
		}
		var v string
		var err error
		switch w {
		case "--callers", "--uses", "--hosts", "--paths", "--methods", "--headers", "--content-type", "--auth", "--fill", "--sudo":
			if v, err = take(); err != nil {
				return p, nil, err
			}
		default:
			rest = append(rest, w)
			continue
		}
		switch w {
		case "--callers":
			p.Callers = splitList(v)
		case "--uses":
			p.Uses = splitList(v)
		case "--hosts":
			h.Hosts = splitList(v)
		case "--paths":
			h.Paths = splitList(v)
		case "--methods":
			h.Methods = splitList(strings.ToUpper(v))
		case "--headers":
			h.Headers = splitList(v)
		case "--content-type":
			h.ContentType = strings.TrimSpace(v)
		case "--auth":
			h.Auth = v
		case "--fill":
			p.Fill = splitList(v)
		case "--sudo":
			p.Sudo = splitList(v)
		}
	}
	if len(h.Hosts) > 0 || h.Auth != "" || len(h.Paths) > 0 || len(h.Methods) > 0 || len(h.Headers) > 0 || h.ContentType != "" {
		p.HTTP = &h
	}
	return p, rest, nil
}

func (c *cli) add(words []string) error {
	pol, rest, err := policyFlags(words)
	if err != nil {
		return err
	}
	in := recordInput{Policy: pol}
	withTOTP := false
	valueFD, totpFD := -1, -1
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		take := func() (string, error) {
			if i+1 >= len(rest) {
				return "", fail("usage", w+" needs a value", "")
			}
			i++
			return rest[i], nil
		}
		var v string
		switch w {
		case "--kind", "--user", "--note", "--value-fd", "--totp-fd":
			if v, err = take(); err != nil {
				return err
			}
		}
		switch {
		case w == "--kind":
			in.Kind = v
		case w == "--user":
			in.User = v
		case w == "--note":
			in.Note = v
		case w == "--value-fd":
			if valueFD, err = strconv.Atoi(v); err != nil || valueFD < 0 {
				return fail("usage", "--value-fd takes a file descriptor number", "")
			}
		case w == "--totp-fd":
			if totpFD, err = strconv.Atoi(v); err != nil || totpFD < 0 {
				return fail("usage", "--totp-fd takes a file descriptor number", "")
			}
			withTOTP = true
		case w == "--with-totp":
			withTOTP = true
		case in.Name == "" && !strings.HasPrefix(w, "-"):
			in.Name = w
		default:
			return fail("usage", "unexpected "+w, "micecage help")
		}
	}
	if !validName(in.Name) {
		return fail("usage", "micecage add NAME [policy] (NAME: VAULT/NAME or NAME)", "")
	}
	// The value is not read yet: the broker checks its length.
	if err := checkPolicy(in.Name, in.Policy, minHTTPValue, in.User != "", withTOTP); err != nil {
		return fail("usage", err.Error(), "")
	}
	question := fmt.Sprintf("Add %s (%s) for %s with uses %s?%s", in.Name, orDash(in.Kind), orDash(strings.Join(in.Policy.Callers, ",")), orDash(strings.Join(in.Policy.Uses, ",")), revealNote(in.Policy))
	if c.dryRun {
		return c.print(map[string]any{"dry_run": true, "would": question, "policy": in.Policy}, "dry run, would: "+question)
	}
	if err := c.approve(question); err != nil {
		return err
	}
	if err := makeNonDumpable(); err != nil {
		return err
	}
	if err := c.checkBroker(); err != nil {
		return err
	}
	switch {
	case valueFD >= 0:
		f := os.NewFile(uintptr(valueFD), "value")
		in.Value, err = readSecret(f, maxValue)
		f.Close()
	case isTerminal(os.Stdin):
		in.Value, err = readHidden("Value for " + in.Name + ": ")
	default:
		in.Value, err = readSecret(os.Stdin, maxValue)
	}
	if err != nil || len(in.Value) == 0 {
		return fail("usage", "no value given", "")
	}
	if totpFD >= 0 {
		f := os.NewFile(uintptr(totpFD), "seed")
		in.TOTP, err = readSecret(f, 1024)
		f.Close()
		if err != nil || len(in.TOTP) == 0 {
			in.wipe()
			return fail("usage", "nothing to read on --totp-fd", "")
		}
	} else if withTOTP {
		if in.TOTP, err = readHidden("One-time code seed for " + in.Name + ": "); err != nil {
			in.wipe()
			return fail("usage", "the seed is asked on a terminal", "")
		}
	}
	pass, err := c.passphrase("Passphrase for micecage: ")
	if err != nil {
		in.wipe()
		return err
	}
	data, err := c.call(request{Op: "put", Passphrase: pass, Records: []recordInput{in}}, -1)
	if err != nil {
		return err
	}
	var out map[string]any
	json.Unmarshal(data, &out)
	return c.print(out, "added "+in.Name)
}

// revealNote is what the approval question adds for fill and sudo, which
// give the value to whatever program the caller runs.
func revealNote(p policy) string {
	var note []string
	if slices.Contains(p.Uses, "fill") {
		note = append(note, "fill hands the value to the caller's program")
	}
	if slices.Contains(p.Uses, "sudo") {
		note = append(note, "sudo means root for "+orDash(strings.Join(p.Callers, ","))+": the caller holds the pipe, so it gets the password")
	}
	if len(note) == 0 {
		return ""
	}
	return " (" + strings.Join(note, "; ") + ")"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (c *cli) policyCmd(words []string) error {
	pol, rest, err := policyFlags(words)
	if err != nil {
		return err
	}
	if len(rest) != 1 || !validName(rest[0]) {
		return fail("usage", "micecage policy NAME [policy]: the whole policy is replaced", "")
	}
	name := rest[0]
	question := fmt.Sprintf("Set %s's policy to uses %s for %s?%s", name, orDash(strings.Join(pol.Uses, ",")), orDash(strings.Join(pol.Callers, ",")), revealNote(pol))
	if c.dryRun {
		return c.print(map[string]any{"dry_run": true, "would": question, "policy": pol}, "dry run, would: "+question)
	}
	if err := c.approve(question); err != nil {
		return err
	}
	if err := c.checkBroker(); err != nil {
		return err
	}
	pass, err := c.passphrase("Passphrase for micecage: ")
	if err != nil {
		return err
	}
	data, err := c.call(request{Op: "policy", Name: name, Policy: &pol, Passphrase: pass}, -1)
	if err != nil {
		return err
	}
	var out map[string]any
	json.Unmarshal(data, &out)
	return c.print(out, "policy of "+name+" set")
}

func (c *cli) remove(words []string) error {
	if len(words) != 1 || !validName(words[0]) {
		return fail("usage", "micecage remove NAME", "")
	}
	question := "Remove " + words[0] + "? Its file stays, still sealed, set aside."
	if c.dryRun {
		return c.print(map[string]any{"dry_run": true, "would": question}, "dry run, would: "+question)
	}
	if err := c.approve(question); err != nil {
		return err
	}
	if err := c.checkBroker(); err != nil {
		return err
	}
	pass, err := c.passphrase("Passphrase for micecage: ")
	if err != nil {
		return err
	}
	if _, err := c.call(request{Op: "remove", Name: words[0], Passphrase: pass}, -1); err != nil {
		return err
	}
	return c.print(map[string]any{"removed": words[0]}, words[0]+" removed (kept sealed)")
}

func (c *cli) httpCmd(words []string) error {
	req := request{Op: "use", Use: "http", Header: map[string]string{}}
	var pos []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		switch w {
		case "-H", "--header":
			if i+1 >= len(words) {
				return fail("usage", "-H 'Name: value'", "")
			}
			i++
			k, v, ok := strings.Cut(words[i], ":")
			if !ok {
				return fail("usage", "-H 'Name: value'", "")
			}
			req.Header[strings.TrimSpace(k)] = strings.TrimSpace(v)
		case "--data", "-d":
			if i+1 >= len(words) {
				return fail("usage", "--data TEXT, @FILE or @-", "")
			}
			i++
			d := words[i]
			var err error
			switch {
			case d == "@-":
				req.Body, err = io.ReadAll(os.Stdin)
			case strings.HasPrefix(d, "@"):
				req.Body, err = os.ReadFile(d[1:])
			default:
				req.Body = []byte(d)
			}
			if err != nil {
				return fail("usage", "--data: "+err.Error(), "")
			}
		default:
			pos = append(pos, w)
		}
	}
	if len(pos) != 3 {
		return fail("usage", "micecage http NAME METHOD URL", "")
	}
	req.Name, req.Method, req.URL = pos[0], pos[1], pos[2]
	data, err := c.call(req, -1)
	if err != nil {
		return err
	}
	// The socket carries the body base64-encoded (finding N2); the CLI gives
	// it as text when it is UTF-8, as body_base64 when not.
	var out struct {
		Status    int                 `json:"status"`
		Header    map[string][]string `json:"header"`
		Truncated bool                `json:"truncated"`
		Body64    string              `json:"body_base64"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return fmt.Errorf("an answer micecage did not write: %v", err)
	}
	body, err := base64.StdEncoding.DecodeString(out.Body64)
	if err != nil {
		return fmt.Errorf("an answer micecage did not write: %v", err)
	}
	if c.json {
		full := map[string]any{"status": out.Status, "header": out.Header, "truncated": out.Truncated}
		if utf8.Valid(body) {
			full["body"] = string(body)
		} else {
			full["body_base64"] = out.Body64
		}
		return c.print(full, "")
	}
	fmt.Fprintln(c.stderr, "HTTP", out.Status)
	_, werr := c.stdout.Write(body)
	return werr
}

func (c *cli) code(words []string) error {
	if len(words) != 1 {
		return fail("usage", "micecage code NAME", "")
	}
	data, err := c.call(request{Op: "use", Use: "code", Name: words[0]}, -1)
	if err != nil {
		return err
	}
	var out struct {
		Code string `json:"code"`
		Left int    `json:"valid_for_seconds"`
	}
	json.Unmarshal(data, &out)
	return c.print(map[string]any{"code": out.Code, "valid_for_seconds": out.Left}, out.Code)
}

// pipeUse runs a program with its stdin on a pipe whose write end goes to
// micecage, which writes the value there. The program can read it: these
// uses are reveals to that program, on only when a secret's policy says so.
func (c *cli) pipeUse(use string, words []string) int {
	field := "password"
	var name string
	var argv []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		switch {
		case w == "--":
			argv = words[i+1:]
			i = len(words)
		case w == "--field" && use == "fill" && i+1 < len(words):
			i++
			field = words[i]
		case name == "" && !strings.HasPrefix(w, "-"):
			name = w
		default:
			return c.exit(fail("usage", "unexpected "+w, "micecage help"))
		}
	}
	if name == "" || len(argv) == 0 {
		return c.exit(fail("usage", "micecage "+use+" NAME -- PROGRAM [ARGS...]", ""))
	}
	prog, args := argv[0], argv[1:]
	if use == "sudo" {
		prog, args = "sudo", append([]string{"-k", "-S", "-p", "", "--"}, argv...)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return c.exit(err)
	}
	cmd := exec.Command(prog, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = r, c.stdout, c.stderr
	if err := cmd.Start(); err != nil {
		r.Close()
		w.Close()
		return c.exit(fail("failed", "could not start "+prog+": "+err.Error(), ""))
	}
	r.Close()
	_, callErr := c.call(request{Op: "use", Use: use, Name: name, Field: field, Argv: argv}, int(w.Fd()))
	w.Close()
	if callErr != nil {
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		cmd.Wait()
		return c.exit(callErr)
	}
	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		return c.exit(err)
	}
	return 0
}

func (c *cli) logCmd(words []string) error {
	tail, rotate := 20, false
	for i := 0; i < len(words); i++ {
		switch {
		case words[i] == "--tail" && i+1 < len(words):
			i++
			n, err := strconv.Atoi(words[i])
			if err != nil {
				return fail("usage", "--tail N", "")
			}
			tail = n
		case words[i] == "--rotate":
			rotate = true
		case words[i] == "--verify":
		default:
			return fail("usage", "micecage log [--tail N] [--rotate]", "")
		}
	}
	if rotate {
		question := "Set the use log aside and start a new one (the old one is kept)?"
		if c.dryRun {
			return c.print(map[string]any{"dry_run": true, "would": question}, "dry run, would: "+question)
		}
		if err := c.approve(question); err != nil {
			return err
		}
		if err := c.checkBroker(); err != nil {
			return err
		}
		pass, err := c.passphrase("Passphrase for micecage: ")
		if err != nil {
			return err
		}
		data, err := c.call(request{Op: "log-rotate", Passphrase: pass}, -1)
		if err != nil {
			return err
		}
		var out map[string]any
		json.Unmarshal(data, &out)
		return c.print(out, fmt.Sprintf("the old log is set aside as %v", out["set_aside"]))
	}
	data, err := c.call(request{Op: "log", Tail: tail}, -1)
	if err != nil {
		return err
	}
	var out struct {
		Entries []logEntry `json:"entries"`
		Count   uint64     `json:"count"`
		ChainOK bool       `json:"chain_ok"`
		Problem string     `json:"problem"`
	}
	json.Unmarshal(data, &out)
	if c.json {
		var full map[string]any
		json.Unmarshal(data, &full)
		if err := c.print(full, ""); err != nil {
			return err
		}
	} else {
		var b strings.Builder
		for _, e := range out.Entries {
			mark := "ok"
			if !e.OK {
				mark = "refused: " + e.Why
			}
			// Every field as text, never as terminal codes: a caller's words
			// in a refusal line cannot move the cursor or fake a line.
			fmt.Fprintf(&b, "%s %-8s %-10s %-24s %-5s %s  %s\n", printable(e.Time), printable(e.User), printable(e.Op), printable(e.Name), printable(e.Use), printable(e.Target), printable(mark))
		}
		fmt.Fprintf(&b, "%d entries; chain ", out.Count)
		if out.ChainOK {
			b.WriteString("whole")
		} else {
			b.WriteString("broken: " + printable(out.Problem))
		}
		fmt.Fprintln(c.stdout, b.String())
	}
	if !out.ChainOK {
		return fail("found", "the use log was changed outside micecage: "+out.Problem, "micecage log --rotate keeps it aside and starts a new chain")
	}
	return nil
}

func (c *cli) importCmd(words []string) error {
	if len(words) == 0 || words[0] != "lmice" {
		return fail("usage", "micecage import lmice --vault NAME [--data DIR] [--key FILE] [--trust-unbound]", "")
	}
	home, _ := os.UserHomeDir()
	opt := lmiceImport{Data: filepath.Join(home, ".local/share/linuxmice/vault")}
	keyDir := filepath.Join(home, ".config/linuxmice/vault")
	for i := 1; i < len(words); i++ {
		w := words[i]
		take := func() (string, error) {
			if i+1 >= len(words) {
				return "", fail("usage", w+" needs a value", "")
			}
			i++
			return words[i], nil
		}
		var err error
		switch w {
		case "--vault":
			opt.Vault, err = take()
		case "--data":
			opt.Data, err = take()
		case "--key":
			opt.Key, err = take()
		case "--callers":
			return fail("usage", "the import sets no policy: lmice keeps a secret's uses in its plain .toml, which anyone with its account can edit; give each imported secret its policy after, with micecage policy NAME --callers ... --uses ...", "")
		case "--trust-unbound":
			opt.TrustUnbound = true
		default:
			return fail("usage", "unexpected "+w, "micecage help")
		}
		if err != nil {
			return err
		}
	}
	if !validName(opt.Vault) || strings.Contains(opt.Vault, "/") {
		return fail("usage", "--vault NAME (katteke, work, ...)", "")
	}
	if opt.Key == "" {
		opt.Key = filepath.Join(keyDir, opt.Vault+".key")
	}
	if err := makeNonDumpable(); err != nil {
		return err
	}
	records, items, err := readLmiceVault(opt)
	defer func() {
		for i := range records {
			records[i].wipe()
		}
	}()
	if err != nil {
		return fail("refused", err.Error(), "")
	}
	report := map[string]any{"vault": opt.Vault, "secrets": items, "importable": len(records)}
	var b strings.Builder
	for _, it := range items {
		if it.Refused != "" {
			fmt.Fprintf(&b, "  not imported %-28s %s\n", printable(it.Name), printable(it.Refused))
			continue
		}
		fmt.Fprintf(&b, "  import %-34s %-6s user %-12s sites %s", printable(it.Name), printable(it.Kind), printable(orDash(it.User)), printable(orDash(strings.Join(it.Sites, ","))))
		if len(it.LmiceUses) > 0 {
			fmt.Fprintf(&b, "  (lmice's .toml says uses %s: not taken)", printable(strings.Join(it.LmiceUses, ",")))
		}
		if len(it.Dropped) > 0 {
			fmt.Fprintf(&b, "  (dropped: %s)", printable(strings.Join(it.Dropped, "; ")))
		}
		b.WriteString("\n")
	}
	b.WriteString("  kind and user come from lmice's plain .toml: check them above. Nothing is usable until you set its policy:\n    micecage policy NAME --callers ACCOUNT --uses http --hosts HOST\n")
	question := fmt.Sprintf("Import %d secret(s) of lmice's %s vault into micecage, with no uses yet? lmice's vault is left as it is.", len(records), opt.Vault)
	if c.dryRun {
		report["dry_run"] = true
		return c.print(report, b.String()+"dry run, would: "+question)
	}
	if len(records) == 0 {
		return c.print(report, b.String()+"nothing to import")
	}
	if !c.json {
		fmt.Fprint(c.stderr, b.String())
	}
	if err := c.approve(question); err != nil {
		return err
	}
	if err := c.checkBroker(); err != nil {
		return err
	}
	pass, err := c.passphrase("Passphrase for micecage: ")
	if err != nil {
		return err
	}
	if _, err := c.call(request{Op: "put", Passphrase: pass, Records: records}, -1); err != nil {
		return err
	}
	report["imported"] = len(records)
	return c.print(report, fmt.Sprintf("imported %d secret(s) from lmice's %s vault", len(records), opt.Vault))
}

// printable is s as plain text: a string with a control or format character
// (an escape sequence, a bidi override) is shown quoted, its codes spelled
// out, so printing it never drives the terminal.
func printable(s string) string {
	for _, r := range s {
		if !unicode.IsGraphic(r) || r == unicode.ReplacementChar {
			q := strconv.QuoteToGraphic(s)
			return q[1 : len(q)-1]
		}
	}
	return s
}
