package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// lmiceVault makes a throwaway lmice vault in the shapes lmice writes: an
// age key, VAULT/NAME.age holding the TOML payload, VAULT/NAME.toml beside it.
func lmiceVault(t *testing.T, vault string, secrets map[string][2]string) (data, key string) {
	t.Helper()
	if _, err := exec.LookPath("age"); err != nil {
		t.Skip("age is not installed")
	}
	if _, err := exec.LookPath("age-keygen"); err != nil {
		t.Skip("age-keygen is not installed")
	}
	base := t.TempDir()
	key = filepath.Join(base, vault+".key")
	if out, err := exec.Command("age-keygen", "-o", key).CombinedOutput(); err != nil {
		t.Fatalf("age-keygen: %v %s", err, out)
	}
	recipient, err := exec.Command("age-keygen", "-y", key).Output()
	if err != nil {
		t.Fatal(err)
	}
	data = filepath.Join(base, "data")
	dir := filepath.Join(data, vault)
	os.MkdirAll(filepath.Join(dir, ".removed"), 0o700)
	for name, files := range secrets {
		cmd := exec.Command("age", "-r", strings.TrimSpace(string(recipient)), "-o", filepath.Join(dir, name+".age"))
		cmd.Stdin = strings.NewReader(files[0])
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("age: %v %s", err, out)
		}
		if files[1] != "" {
			os.WriteFile(filepath.Join(dir, name+".toml"), []byte(files[1]), 0o600)
		}
	}
	// A removed secret, as lmice keeps it: never imported.
	os.WriteFile(filepath.Join(dir, ".removed", "old-20261101.age"), []byte("x"), 0o600)
	return data, key
}

func TestImportFromLmice(t *testing.T) {
	data, key := lmiceVault(t, "katteke", map[string][2]string{
		"github": {
			"password = \"ghp-real-token\"\ntotp = \"\"\nnote = \"for the bot\\nsecond line\"\nvault = \"katteke\"\nname = \"github\"\nsites = [\"api.github.com\"]\n",
			"kind = \"token\"\nuser = \"bot\"\ndomains = [\"api.github.com\", \"evil.example\"]\nadded = \"2026-11-01\"\nuses = [\"http\", \"run\"]\n\n[[targets]]\ndevice = \"homeserver\"\nfile = \"~/x/.env\"\nkey = \"TOKEN\"\n",
		},
		"forgejo": {
			"password = \"login-pw\"\ntotp = \"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\"\nnote = \"\"\nvault = \"katteke\"\nname = \"forgejo\"\nsites = [\"git.example\"]\n",
			"kind = \"login\"\nuser = \"alex\"\ndomains = [\"git.example\"]\n",
		},
		"oldtoken": {
			"password = \"old-tok\"\ntotp = \"\"\nnote = \"\"\n",
			"kind = \"token\"\ndomains = [\"old.example\"]\n",
		},
		"moved": {
			"password = \"x\"\ntotp = \"\"\nnote = \"\"\nvault = \"katteke\"\nname = \"other\"\nsites = [\"a.example\"]\n",
			"kind = \"token\"\n",
		},
	})
	before := snapshotDir(t, data)
	opt := lmiceImport{Vault: "katteke", Data: data, Key: key}
	records, items, err := readLmiceVault(opt)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]importItem{}
	for _, it := range items {
		byName[it.Name] = it
	}
	if len(items) != 4 || len(records) != 2 {
		t.Fatalf("items %+v records %d", items, len(records))
	}
	if !strings.Contains(byName["katteke/oldtoken"].Refused, "not bound") || !strings.Contains(byName["katteke/moved"].Refused, "katteke/other") {
		t.Fatalf("refusals: %+v", items)
	}
	gh := byName["katteke/github"]
	// lmice's uses are shown, never taken (finding H4).
	if !slices.Equal(gh.LmiceUses, []string{"http", "run"}) || !slices.Equal(gh.Sites, []string{"api.github.com"}) || gh.User != "bot" {
		t.Fatalf("github: %+v", gh)
	}
	for _, r := range records {
		if len(r.Policy.Uses) != 0 || len(r.Policy.Callers) != 0 || r.Policy.Fill != nil || r.Policy.Sudo != nil {
			t.Fatalf("%s came in with a policy: %+v", r.Name, r.Policy)
		}
		if r.Name == "katteke/github" {
			// The sites inside the encryption, never the plain .toml's.
			if !slices.Equal(r.Policy.HTTP.Hosts, []string{"api.github.com"}) || string(r.Value) != "ghp-real-token" || r.Note != "for the bot\nsecond line" || r.Origin != "lmice:katteke/github" {
				t.Fatalf("github record: %+v %+v", r, r.Policy.HTTP)
			}
		}
	}
	// lmice's vault is left as it is, and nothing plain was written there.
	if after := snapshotDir(t, data); after != before {
		t.Fatalf("lmice's vault changed:\n%s\n%s", before, after)
	}
	// An unbound secret comes in only on the owner's word, with the .toml's sites.
	opt.TrustUnbound = true
	records, _, err = readLmiceVault(opt)
	if err != nil || len(records) != 3 {
		t.Fatalf("trust unbound: %d %v", len(records), err)
	}
	// Into a broker, unusable until the owner sets a policy, then used.
	h := newHarness(t)
	h.unlock()
	if _, err := h.call(request{Op: "put", Passphrase: []byte(testPass), Records: records}); err != nil {
		t.Fatal(err)
	}
	_, err = h.call(request{Op: "use", Name: "katteke/github", Use: "http", Method: "GET", URL: h.srv.URL + "/api/x"})
	mustRefuse(t, err, "refused", "may not use")
	pol := policy{Callers: []string{h.me}, Uses: []string{"http"}, HTTP: &httpPolicy{Hosts: []string{h.host()}}}
	if _, err := h.call(request{Op: "policy", Name: "katteke/github", Policy: &pol, Passphrase: []byte(testPass)}); err != nil {
		t.Fatal(err)
	}
	raw, err := h.call(request{Op: "use", Name: "katteke/github", Use: "http", Method: "GET", URL: h.srv.URL + "/api/x"})
	if err != nil || bytes.Contains(raw, []byte("ghp-real-token")) || !bytes.Contains(raw, []byte("[micecage:katteke/github]")) {
		t.Fatalf("%s %v", raw, err)
	}
}

func TestAProtectedLmiceVaultIsNotImported(t *testing.T) {
	base := t.TempDir()
	os.WriteFile(filepath.Join(base, "personal.key.age"), []byte("age-encrypted"), 0o600)
	_, _, err := readLmiceVault(lmiceImport{Vault: "personal", Data: base, Key: filepath.Join(base, "personal.key")})
	if err == nil || !strings.Contains(err.Error(), "protected") {
		t.Fatalf("%v", err)
	}
}

func snapshotDir(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			b.WriteString(p + " " + info.Mode().String() + " " + info.ModTime().String() + "\n")
		}
		return nil
	})
	return b.String()
}

func TestTOMLReader(t *testing.T) {
	got, err := parseTOMLTop("# lmice\npassword = \"a\\\"b\\\\c\\u00e9\"\nlit = 'C:\\x'\nmulti = \"\"\"\nline1\nline2\"\"\"\nml = '''\nraw\\n'''\nsites = [\n  \"a.example\", # one\n  'b.example',\n]\nask = true\nn = 1_000\n\n[[targets]]\nkey = \"ignored\"\n")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"password": "a\"b\\cé", "lit": `C:\x`, "multi": "line1\nline2", "ml": `raw\n`, "ask": true, "n": int64(1000)}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %#v want %#v", k, got[k], v)
		}
	}
	if s, _ := got["sites"].([]string); !slices.Equal(s, []string{"a.example", "b.example"}) {
		t.Errorf("sites: %#v", got["sites"])
	}
	if _, ok := got["key"]; ok {
		t.Error("a table's key was read as a top-level one")
	}
	for _, bad := range []string{"a = \"open", "a = 1.5", "a = {x = 1}", "a = [1, 2]", "a = \"x\" b", "a = 1\na = 2", "= \"x\"", "a = \"\\q\""} {
		if _, err := parseTOMLTop(bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}
