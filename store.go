package main

// The store: one folder only the broker's account can enter, holding
//
//	keyring.json   the master key, wrapped by a key derived from the
//	               owner's passphrase with Argon2id (never written in plain)
//	records/ID-SUM.json  one sealed record per secret: its value, one-time
//	               code seed, sites and policy, all inside the encryption;
//	               each version a new file (SUM: the start of its SHA-256)
//	manifest.json  sealed: a counter and every record file's SHA-256
//	counter        the highest manifest counter this store has shown (its
//	               last value is also anchored in the journal: journal.go)
//	lock           held by the one broker serving this store
//	failures       wrong passphrases in a row, for the delay (finding M4)
//
// Everything sealed uses AES-256-GCM under a key derived from the master key
// with HKDF-SHA256. A record's file name is a hash of its name, and the name
// is also inside the encryption and in the additional data, so a file
// swapped, copied or edited is refused; the manifest refuses a record file
// that was replaced by an older copy, and the counter a manifest that was.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/argon2"
)

// kdfParams is the work Argon2id asks for each guess of the passphrase.
type kdfParams struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

// RFC 9106's second recommended setting: 64 MiB, three passes. A keyring
// asking less is refused, so a file written with weaker settings never
// lowers the cost of guessing; one asking more than the maximum is refused
// too, so a file cannot make every unlock hang or exhaust memory.
// Variables only so the tests run fast.
var (
	kdfDefault = kdfParams{Time: 3, MemoryKiB: 64 * 1024, Threads: 4}
	kdfMinimum = kdfParams{Time: 3, MemoryKiB: 64 * 1024, Threads: 1}
	kdfMaximum = kdfParams{Time: 16, MemoryKiB: 512 * 1024, Threads: 16}
)

const (
	keyringFormat  = "micecage.keyring.v1"
	recordFormat   = "micecage.record.v1"
	manifestFormat = "micecage.manifest.v1"
	keyringAAD     = "micecage keyring v1"
	manifestAAD    = "micecage manifest v1"
	recordAAD      = "micecage record v1\x00"
)

type keyringFile struct {
	Format  string    `json:"format"`
	KDF     string    `json:"kdf"`
	Params  kdfParams `json:"params"`
	Salt    []byte    `json:"salt"`
	Nonce   []byte    `json:"nonce"`
	Wrapped []byte    `json:"wrapped"`
}

type sealedFile struct {
	Format string `json:"format"`
	Nonce  []byte `json:"nonce"`
	Sealed []byte `json:"sealed"`
}

// httpPolicy is where a secret may be sent: the hosts (a host matches
// itself only; *.example.com matches every name under example.com;
// host:port matches that port only, else 443), the path prefixes (a prefix
// matches at a segment boundary), the methods, the headers a caller may set
// beyond the plain ones, the Content-Type every body goes with when the
// owner pins one, and how the secret goes into the request.
type httpPolicy struct {
	Hosts   []string `json:"hosts"`
	Paths   []string `json:"paths,omitempty"`
	Methods []string `json:"methods,omitempty"`
	Headers []string `json:"headers,omitempty"`
	// ContentType, when set, is sent with every body, and a caller's
	// Content-Type of another media type is refused: a server that takes a
	// method from a form body (_method) then never gets a form.
	ContentType string `json:"content_type,omitempty"`
	// bearer (default), basic (the record's user and the value),
	// header:NAME or query:NAME.
	Auth string `json:"auth,omitempty"`
}

// policy is what callers may do with a secret. It lives inside the record's
// encryption: writing a file never changes it.
type policy struct {
	// Callers are the accounts (user names, or uid:N) that may use it.
	Callers []string    `json:"callers"`
	Uses    []string    `json:"uses"`
	HTTP    *httpPolicy `json:"http,omitempty"`
	// Fill: the fields a program may be given on its stdin (user,
	// password, code). A reveal: the program can read it.
	Fill []string `json:"fill,omitempty"`
	// Sudo: the commands the caller says it runs with `sudo -S`. A claim:
	// the caller holds the pipe, so sudo gives every listed caller the
	// account's password, which is root for them.
	Sudo []string `json:"sudo,omitempty"`
}

// record is one secret, as it is inside its encryption.
type record struct {
	Name    string `json:"name"`
	Kind    string `json:"kind,omitempty"`
	User    string `json:"user,omitempty"`
	Value   string `json:"value,omitempty"`
	TOTP    string `json:"totp,omitempty"`
	Note    string `json:"note,omitempty"`
	Policy  policy `json:"policy"`
	Added   string `json:"added,omitempty"`
	Changed string `json:"changed,omitempty"`
	// Origin says where it came from (for example lmice:katteke/NAME).
	Origin string `json:"origin,omitempty"`
}

type manifest struct {
	Counter uint64            `json:"counter"`
	Records map[string]string `json:"records"`
}

// store is one store folder. mu orders readers (uses) and writers
// (changes); highest is the highest manifest counter this process has seen,
// so a store put back while the broker runs is refused (finding M3).
type store struct {
	dir     string
	mu      sync.RWMutex
	highest atomic.Uint64
	lock    *os.File
	// anchored is the counter of the journal's last anchor (0: none read);
	// onCounter hears each counter written, to anchor it.
	anchored  uint64
	onCounter func(uint64)
}

func newStore(dir string) *store { return &store{dir: dir} }

func (s *store) path(name ...string) string {
	return filepath.Join(append([]string{s.dir}, name...)...)
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}(/[A-Za-z0-9][A-Za-z0-9._-]{0,62})?$`)

func validName(name string) bool { return namePattern.MatchString(name) }

// recordID is the file name of a record: a hash of its name, so the
// folder listing names no secret.
func recordID(name string) string {
	sum := sha256.Sum256([]byte("micecage record name\x00" + name))
	return hex.EncodeToString(sum[:16])
}

func wipe(b []byte) { clear(b) }

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(key, plain []byte, aad string) (nonce, sealed []byte, err error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, aead.Seal(nil, nonce, plain, []byte(aad)), nil
}

func unseal(key, nonce, sealed []byte, aad string) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != aead.NonceSize() {
		return nil, errors.New("a nonce of the wrong size")
	}
	return aead.Open(nil, nonce, sealed, []byte(aad))
}

// dataKey is the key records and the manifest are sealed with.
func dataKey(master []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, master, nil, "micecage records v1", 32)
}

func passphraseKey(passphrase, salt []byte, p kdfParams) []byte {
	return argon2.IDKey(passphrase, salt, p.Time, p.MemoryKiB, p.Threads, 32)
}

// checkStoreDir refuses a store another account can enter or that this
// process does not own.
func checkStoreDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is %v: only its own account may enter it (chmod 700)", dir, info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s belongs to uid %d, not to this account (uid %d)", dir, st.Uid, os.Getuid())
	}
	return nil
}

// writeWhole writes a file 0600 so a reader sees the old one or the new
// one, never half.
func writeWhole(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// initStore makes the keyring and an empty manifest in an empty folder of
// mode 0700. The master key exists in memory only while this runs.
func initStore(dir string, passphrase []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if err := checkStoreDir(dir); err != nil {
		return err
	}
	s := newStore(dir)
	if _, err := os.Stat(s.path("keyring.json")); err == nil {
		return fmt.Errorf("%s already has a keyring", dir)
	}
	if len(passphrase) < 12 {
		return errors.New("the passphrase is shorter than 12 characters")
	}
	master := make([]byte, 32)
	defer wipe(master)
	salt := make([]byte, 16)
	if _, err := rand.Read(master); err != nil {
		return err
	}
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	kek := passphraseKey(passphrase, salt, kdfDefault)
	defer wipe(kek)
	nonce, wrapped, err := seal(kek, master, keyringAAD)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.path("records"), 0o700); err != nil {
		return err
	}
	key, err := dataKey(master)
	if err != nil {
		return err
	}
	defer wipe(key)
	if err := s.writeManifest(key, manifest{Counter: 1, Records: map[string]string{}}); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(keyringFile{Format: keyringFormat, KDF: "argon2id", Params: kdfDefault, Salt: salt, Nonce: nonce, Wrapped: wrapped}, "", "  ")
	if err != nil {
		return err
	}
	return writeWhole(s.path("keyring.json"), append(raw, '\n'))
}

var errPassphrase = errors.New("the passphrase does not open this keyring")

// open derives the data key from the passphrase; the master key and the
// key derived from the passphrase are wiped before it returns.
func (s *store) open(passphrase []byte) ([]byte, error) {
	raw, err := os.ReadFile(s.path("keyring.json"))
	if err != nil {
		return nil, fmt.Errorf("no keyring: %v (micecage init makes one)", err)
	}
	var k keyringFile
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("keyring.json: %v", err)
	}
	if k.Format != keyringFormat || k.KDF != "argon2id" {
		return nil, fmt.Errorf("keyring.json is %q/%q, not %s with argon2id", k.Format, k.KDF, keyringFormat)
	}
	if k.Params.Time < kdfMinimum.Time || k.Params.MemoryKiB < kdfMinimum.MemoryKiB || k.Params.Threads < kdfMinimum.Threads || k.Params.Threads == 0 {
		return nil, fmt.Errorf("keyring.json asks Argon2id for less work (%d passes, %d KiB) than micecage accepts (%d, %d KiB): refused", k.Params.Time, k.Params.MemoryKiB, kdfMinimum.Time, kdfMinimum.MemoryKiB)
	}
	if k.Params.Time > kdfMaximum.Time || k.Params.MemoryKiB > kdfMaximum.MemoryKiB || k.Params.Threads > kdfMaximum.Threads {
		return nil, fmt.Errorf("keyring.json asks Argon2id for more work (%d passes, %d KiB, %d threads) than micecage allows (%d, %d KiB, %d): refused", k.Params.Time, k.Params.MemoryKiB, k.Params.Threads, kdfMaximum.Time, kdfMaximum.MemoryKiB, kdfMaximum.Threads)
	}
	if len(k.Salt) < 16 {
		return nil, errors.New("keyring.json has a salt shorter than 16 bytes")
	}
	kek := passphraseKey(passphrase, k.Salt, k.Params)
	defer wipe(kek)
	// Argon2id's 64 MiB goes back to the system now, not at the next
	// collection (a broker that stays up would keep it).
	defer debug.FreeOSMemory()
	master, err := unseal(kek, k.Nonce, k.Wrapped, keyringAAD)
	if err != nil {
		return nil, errPassphrase
	}
	defer wipe(master)
	return dataKey(master)
}

// errStoreBehind: the manifest is older than this store has shown (its
// counter file, this process, or the journal's last anchor), or the counter
// file that says so is gone. The owner takes the store as it is with
// `micecage unlock --accept-rollback`.
var errStoreBehind = errors.New("the store is older than it has shown")

// behindError says how the store is behind, and is errStoreBehind.
type behindError struct{ msg string }

func (e *behindError) Error() string        { return e.msg }
func (e *behindError) Is(target error) bool { return target == errStoreBehind }

func behind(format string, args ...any) error {
	return &behindError{fmt.Sprintf(format, args...)}
}

const acceptHint = "if this is the store as you mean it, micecage unlock --accept-rollback takes it as it is"

// seen is the highest counter this store has shown: its counter file, or
// what this process saw (and the journal's anchor) if that is higher. A
// missing or unreadable counter file is refused: without it any older
// manifest would pass.
func (s *store) seen() (uint64, error) {
	n, err := s.counterFile()
	if err != nil {
		return 0, err
	}
	return max(n, s.highest.Load()), nil
}

func (s *store) counterFile() (uint64, error) {
	raw, err := os.ReadFile(s.path("counter"))
	if err != nil {
		return 0, behind("the store's counter file is missing (%v), so an older manifest could not be told apart: refused; %s", err, acceptHint)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, behind("the store's counter file is not a number: refused; %s", acceptHint)
	}
	return n, nil
}

// saw raises the in-memory highest counter.
func (s *store) saw(n uint64) {
	for {
		old := s.highest.Load()
		if n <= old || s.highest.CompareAndSwap(old, n) {
			return
		}
	}
}

// claim takes the store's lock file, so two brokers never serve one store.
func (s *store) claim() error {
	f, err := os.OpenFile(s.path("lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return fmt.Errorf("another micecage serves %s (its lock file is held): one broker per store", s.dir)
	}
	s.lock = f
	return nil
}

func (s *store) release() {
	if s.lock != nil {
		s.lock.Close()
		s.lock = nil
	}
}

func (s *store) loadManifest(key []byte) (manifest, error) {
	return s.loadManifestAs(key, false)
}

// loadManifestAs opens the manifest; accept takes it whatever its counter
// (the owner's --accept-rollback, which then seals it again past every
// counter shown).
func (s *store) loadManifestAs(key []byte, accept bool) (manifest, error) {
	raw, err := os.ReadFile(s.path("manifest.json"))
	if err != nil {
		return manifest{}, fmt.Errorf("no manifest: %v", err)
	}
	var f sealedFile
	if err := json.Unmarshal(raw, &f); err != nil || f.Format != manifestFormat {
		return manifest{}, errors.New("manifest.json is not a micecage manifest")
	}
	plain, err := unseal(key, f.Nonce, f.Sealed, manifestAAD)
	if err != nil {
		return manifest{}, errors.New("manifest.json does not open with this keyring: it was changed or replaced")
	}
	defer wipe(plain)
	var m manifest
	if err := json.Unmarshal(plain, &m); err != nil {
		return manifest{}, err
	}
	if !accept {
		seen, err := s.seen()
		if err != nil {
			return manifest{}, err
		}
		if m.Counter < seen {
			if s.anchored > 0 && m.Counter < s.anchored && seen == s.anchored {
				return manifest{}, behind("manifest.json is older than its last anchor in the journal (counter %d, the journal says %d): put back while micecage was stopped? Refused; %s", m.Counter, s.anchored, acceptHint)
			}
			return manifest{}, behind("manifest.json is an older copy (counter %d, this store has shown %d): refused; %s", m.Counter, seen, acceptHint)
		}
	}
	s.saw(m.Counter)
	if m.Records == nil {
		m.Records = map[string]string{}
	}
	return m, nil
}

func (s *store) writeManifest(key []byte, m manifest) error {
	plain, err := json.Marshal(m)
	if err != nil {
		return err
	}
	defer wipe(plain)
	nonce, sealed, err := seal(key, plain, manifestAAD)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(sealedFile{Format: manifestFormat, Nonce: nonce, Sealed: sealed})
	if err != nil {
		return err
	}
	if err := writeWhole(s.path("manifest.json"), append(raw, '\n')); err != nil {
		return err
	}
	s.saw(m.Counter)
	if err := writeWhole(s.path("counter"), []byte(strconv.FormatUint(m.Counter, 10)+"\n")); err != nil {
		return err
	}
	// The counter is anchored in the journal too, where the broker's account
	// cannot rewrite it: a whole store put back while the broker is stopped
	// is refused at the next start (finding M3, journal.go).
	if s.onCounter != nil {
		s.onCounter(m.Counter)
	}
	return nil
}

// acceptAsIs seals the manifest as it is again, with a counter past every
// one this store has shown and its journal anchored: the owner's
// --accept-rollback. It returns the counter the manifest had and has now
// (s.mu held for writing).
func (s *store) acceptAsIs(key []byte) (was, now uint64, err error) {
	m, err := s.loadManifestAs(key, true)
	if err != nil {
		return 0, 0, err
	}
	was = m.Counter
	file, _ := s.counterFile()
	m.Counter = max(m.Counter, file, s.highest.Load(), s.anchored) + 1
	if err := s.writeManifest(key, m); err != nil {
		return 0, 0, err
	}
	return was, m.Counter, nil
}

// recordFile is the file of one version of a record: its id and the start
// of the sealed file's SHA-256, so a new version never overwrites the one
// the manifest names until the manifest names the new one.
func (s *store) recordFile(id, sum string) string {
	return s.path("records", id+"-"+sum[:16]+".json")
}

var errNotFound = errors.New("no such secret")

// readRecord opens one record, refusing a file the manifest does not name,
// one whose bytes differ from the manifest's, and one holding another
// secret's name.
func (s *store) readRecord(key []byte, m manifest, name string) (*record, error) {
	id := recordID(name)
	want, ok := m.Records[id]
	if !ok {
		return nil, errNotFound
	}
	raw, err := os.ReadFile(s.recordFile(id, want))
	if errors.Is(err, os.ErrNotExist) {
		// A store written before versioned record files.
		raw, err = os.ReadFile(s.path("records", id+".json"))
	}
	if err != nil {
		return nil, fmt.Errorf("%s: its file is missing: %v", name, err)
	}
	sum := sha256.Sum256(raw)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(want)) != 1 {
		return nil, fmt.Errorf("%s: its file is not the one the manifest names (changed, or an older copy put back): refused", name)
	}
	var f sealedFile
	if err := json.Unmarshal(raw, &f); err != nil || f.Format != recordFormat {
		return nil, fmt.Errorf("%s: not a micecage record", name)
	}
	plain, err := unseal(key, f.Nonce, f.Sealed, recordAAD+id)
	if err != nil {
		return nil, fmt.Errorf("%s: its file does not open as its own record: refused", name)
	}
	defer wipe(plain)
	var r record
	if err := json.Unmarshal(plain, &r); err != nil {
		return nil, err
	}
	if r.Name != name {
		return nil, fmt.Errorf("%s: its file holds %s: refused", name, r.Name)
	}
	return &r, nil
}

// putRecords seals each record into a new file, names them all in a new
// manifest with the next counter, and only then sets the versions the old
// manifest named aside: a change that stops halfway leaves the old manifest
// and the files it names as they were.
func (s *store) putRecords(key []byte, records []record, now time.Time) error {
	m, err := s.loadManifest(key)
	if err != nil {
		return err
	}
	var replaced []string
	for _, r := range records {
		plain, err := json.Marshal(r)
		if err != nil {
			return err
		}
		id := recordID(r.Name)
		nonce, sealed, err := seal(key, plain, recordAAD+id)
		wipe(plain)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(sealedFile{Format: recordFormat, Nonce: nonce, Sealed: sealed})
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		sum := sha256.Sum256(raw)
		hexSum := hex.EncodeToString(sum[:])
		if err := writeWhole(s.recordFile(id, hexSum), raw); err != nil {
			return err
		}
		if old, ok := m.Records[id]; ok && old != hexSum {
			replaced = append(replaced, s.recordFile(id, old), s.path("records", id+".json"))
		}
		m.Records[id] = hexSum
	}
	m.Counter++
	if err := s.writeManifest(key, m); err != nil {
		return err
	}
	for _, f := range replaced {
		if _, err := os.Stat(f); err == nil {
			setAside(f, ".replaced", now)
		}
	}
	return nil
}

// setAside renames a file to path+suffix+"-STAMP" and never over another
// file: a second set-aside in the same instant gets "-2", "-3", ...
// (os.Link refuses a name that exists; os.Rename would replace it).
func setAside(path, suffix string, now time.Time) (string, error) {
	base := path + suffix + "-" + now.UTC().Format("20060102T150405.000000000Z")
	for i := 1; i < 1000; i++ {
		name := base
		if i > 1 {
			name += "-" + strconv.Itoa(i)
		}
		err := os.Link(path, name)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		return name, os.Remove(path)
	}
	return "", fmt.Errorf("%s: no free name to set it aside", path)
}

// removeRecord takes a secret out of the manifest; its file stays, still
// sealed, as records/ID.json.removed-STAMP.
func (s *store) removeRecord(key []byte, name string, now time.Time) error {
	m, err := s.loadManifest(key)
	if err != nil {
		return err
	}
	if _, err := s.readRecord(key, m, name); err != nil {
		return err
	}
	id := recordID(name)
	file := s.recordFile(id, m.Records[id])
	if _, err := os.Stat(file); err != nil {
		file = s.path("records", id+".json")
	}
	delete(m.Records, id)
	m.Counter++
	if err := s.writeManifest(key, m); err != nil {
		return err
	}
	_, err = setAside(file, ".removed", now)
	return err
}

// allRecords opens every record the manifest names, sorted by name.
func (s *store) allRecords(key []byte) ([]*record, error) {
	m, err := s.loadManifest(key)
	if err != nil {
		return nil, err
	}
	var out []*record
	for id, sum := range m.Records {
		raw, err := os.ReadFile(s.recordFile(id, sum))
		if errors.Is(err, os.ErrNotExist) {
			raw, err = os.ReadFile(s.path("records", id+".json"))
		}
		if err != nil {
			return nil, err
		}
		var f sealedFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, err
		}
		plain, err := unseal(key, f.Nonce, f.Sealed, recordAAD+id)
		if err != nil {
			return nil, fmt.Errorf("record %s does not open: refused", id)
		}
		var r record
		err = json.Unmarshal(plain, &r)
		wipe(plain)
		if err != nil {
			return nil, err
		}
		// readRecord checks the bytes against the manifest and the name.
		checked, err := s.readRecord(key, m, r.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, checked)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
