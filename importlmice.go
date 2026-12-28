package main

// Import from lmice's vault (lmice ADR 0064, 0080, 0107): each secret is an
// age file (VAULT/NAME.age, a TOML payload: password, totp, note, and since
// 2026-11-12 vault, name and sites inside the encryption) with a plain
// VAULT/NAME.toml beside it (kind, user, domains, uses, ...). The owner runs
// the import on the device that holds the vault's key; each payload is
// decrypted by the system's `age` into memory, checked, and sent to the
// broker, which seals it. Nothing is written in plain, and lmice's vault is
// left as it is.
//
// The import gives no secret a use: lmice keeps uses in the plain .toml,
// which anything running as lmice's account can edit, so taking them would
// let an edited file turn an http token into a fill (a reveal) or a sudo
// (finding H4). The sealed sites come in as the http hosts' starting point,
// and the owner sets each policy with `micecage policy`. Kind and user are
// labels from the .toml, shown in the plan for the owner to check.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
)

// ageDirs are where micecage looks for `age`: system folders only, never
// PATH, which an agent sharing the account can put a program in front of.
var ageDirs = []string{"/usr/bin", "/usr/local/bin", "/bin"}

// agePath is the first `age` in ageDirs that root owns and only root can
// change, with its folder.
func agePath() (string, error) {
	p, err := rootProgram(ageDirs, "age")
	if err != nil {
		return "", fmt.Errorf("%v: install it from the system's packages (apt install age)", err)
	}
	return p, nil
}

func rootOnly(p string) bool {
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0o022 == 0
}

type lmiceImport struct {
	Vault        string
	Data         string
	Key          string
	TrustUnbound bool
}

type importItem struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind,omitempty"`
	User      string   `json:"user,omitempty"`
	Sites     []string `json:"sites,omitempty"`
	LmiceUses []string `json:"lmice_uses,omitempty"`
	Dropped   []string `json:"dropped,omitempty"`
	Refused   string   `json:"refused,omitempty"`
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func strs(m map[string]any, k string) []string {
	s, _ := m[k].([]string)
	return s
}

// lmiceUses is lmice's `effective`: a secret's own uses, else by kind.
func lmiceUses(meta map[string]any) []string {
	if uses := strs(meta, "uses"); len(uses) > 0 {
		if slices.Contains(uses, "none") {
			return nil
		}
		return uses
	}
	switch str(meta, "kind") {
	case "login":
		return []string{"fill", "code", "http"}
	case "token":
		return []string{"http"}
	}
	return nil
}

func readLmiceVault(opt lmiceImport) ([]recordInput, []importItem, error) {
	age, err := agePath()
	if err != nil {
		return nil, nil, err
	}
	if _, err := os.Stat(opt.Key); err != nil {
		if _, perr := os.Stat(strings.TrimSuffix(opt.Key, ".key") + ".key.age"); perr == nil {
			return nil, nil, fmt.Errorf("lmice's %s vault is protected (its key opens only with its passphrase): agents never use it, so it is not imported", opt.Vault)
		}
		return nil, nil, fmt.Errorf("no key for lmice's %s vault at %s", opt.Vault, opt.Key)
	}
	dir := filepath.Join(opt.Data, opt.Vault)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("lmice's %s vault: %v", opt.Vault, err)
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".age") {
			names = append(names, strings.TrimSuffix(e.Name(), ".age"))
		}
	}
	sort.Strings(names)
	var records []recordInput
	var items []importItem
	for _, name := range names {
		full := opt.Vault + "/" + name
		item := importItem{Name: full}
		rec, why := readLmiceSecret(opt, age, dir, name)
		if why != "" {
			item.Refused = why
			items = append(items, item)
			continue
		}
		item.Kind, item.User, item.LmiceUses, item.Dropped = rec.Kind, rec.User, rec.lmiceUses, rec.dropped
		if rec.Policy.HTTP != nil {
			item.Sites = rec.Policy.HTTP.Hosts
		}
		records = append(records, rec.recordInput)
		items = append(items, item)
	}
	return records, items, nil
}

type lmiceSecret struct {
	recordInput
	lmiceUses []string
	dropped   []string
}

// readLmiceSecret decrypts one secret and maps it; a non-empty reason means
// it is not imported.
func readLmiceSecret(opt lmiceImport, age, dir, name string) (lmiceSecret, string) {
	full := opt.Vault + "/" + name
	if !validName(full) {
		return lmiceSecret{}, "its name is not one micecage takes"
	}
	meta := map[string]any{}
	if raw, err := os.ReadFile(filepath.Join(dir, name+".toml")); err == nil {
		m, err := parseTOMLTop(string(raw))
		if err != nil {
			return lmiceSecret{}, "its .toml: " + err.Error()
		}
		meta = m
	}
	cmd := exec.Command(age, "-d", "-i", opt.Key, filepath.Join(dir, name+".age"))
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return lmiceSecret{}, "age could not open it: " + strings.TrimSpace(strings.TrimPrefix(string(ee.Stderr), "age: error: "))
		}
		return lmiceSecret{}, "age: " + err.Error()
	}
	payload, perr := parseTOMLTop(string(out))
	wipe(out)
	if perr != nil {
		return lmiceSecret{}, "its contents: " + perr.Error()
	}
	pv, pn := str(payload, "vault"), str(payload, "name")
	var sites []string
	switch {
	case pv != "" && (pv != opt.Vault || pn != name):
		return lmiceSecret{}, fmt.Sprintf("its file holds %s/%s: moved or copied outside lmice", pv, pn)
	case pv != "":
		sites = strs(payload, "sites")
	case opt.TrustUnbound:
		sites = strs(meta, "domains")
	default:
		return lmiceSecret{}, "written before 2026-11-12 and not bound: its sites are only in the plain .toml (lmice vault init -y binds it, or --trust-unbound)"
	}
	s := lmiceSecret{recordInput: recordInput{
		Name:   full,
		Kind:   str(meta, "kind"),
		User:   str(meta, "user"),
		Value:  []byte(str(payload, "password")),
		TOTP:   []byte(str(payload, "totp")),
		Note:   str(payload, "note"),
		Origin: "lmice:" + full,
	}}
	// No uses and no callers: the owner gives the policy (finding H4). The
	// sealed sites are kept as the http hosts to start from.
	var pol policy
	var hosts []string
	for _, site := range sites {
		if _, _, _, err := parseHostEntry(site); err != nil {
			s.dropped = append(s.dropped, "site "+site+" (not a host micecage takes)")
			continue
		}
		hosts = append(hosts, site)
	}
	if len(hosts) > 0 {
		pol.HTTP = &httpPolicy{Hosts: hosts}
	}
	s.lmiceUses = slices.Clone(lmiceUses(meta))
	s.Policy = pol
	if err := checkPolicy(full, pol, len(s.Value), s.User != "", len(s.TOTP) > 0); err != nil {
		s.wipe()
		return lmiceSecret{}, err.Error()
	}
	return s, ""
}
