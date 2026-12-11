package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// `ledger keygen` writes the secret to a 0600 file, prints only the public key, and refuses to replace a file.
func TestLedgerKeygenNeverPrintsTheSecret(t *testing.T) {
	out := filepath.Join(t.TempDir(), "log.key")
	code, stdout, stderr := runCLI("ledger", "keygen", "--name", "clr-log", "--out", out)
	if code != 0 {
		t.Fatalf("keygen: %d %q", code, stderr)
	}
	secret, err := os.ReadFile(out)
	if err != nil || len(strings.TrimSpace(string(secret))) == 0 {
		t.Fatalf("no key file: %v", err)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v, want 0600", fi.Mode().Perm())
	}
	if strings.Contains(stdout+stderr, strings.TrimSpace(string(secret))) || strings.Contains(stdout+stderr, "PRIVATE+KEY") {
		t.Error("the secret key was printed")
	}
	if !strings.HasPrefix(stdout, "clr-log+") || strings.Count(stdout, "\n") != 1 || !strings.Contains(stderr, out) {
		t.Errorf("stdout %q stderr %q", stdout, stderr)
	}
	plain := stdout
	// a second run onto the same file refuses, exits 1 and leaves the key as it was
	code, stdout, stderr = runCLI("ledger", "keygen", "--name", "clr-log", "--out", out)
	again, _ := os.ReadFile(out)
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "ledger keygen:") || string(again) != string(secret) {
		t.Errorf("replace: %d %q %q", code, stdout, stderr)
	}
	// --witness prints the cosignature form, a different line
	w := filepath.Join(t.TempDir(), "w.key")
	code, wout, _ := runCLI("ledger", "keygen", "--name", "w1", "--out", w, "--witness")
	// "<name>+<hash>+<base64 of algorithm byte and key>": 0x01 is an ordinary Ed25519 key, 0x04 a tlog cosignature key
	algo := func(line string) byte {
		parts := strings.SplitN(strings.TrimSpace(line), "+", 3)
		if len(parts) != 3 {
			return 0
		}
		raw, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil || len(raw) == 0 {
			return 0
		}
		return raw[0]
	}
	if code != 0 || !strings.HasPrefix(wout, "w1+") || algo(wout) != 0x04 || algo(plain) != 0x01 {
		t.Errorf("witness keygen: %d %q (plain %q)", code, wout, plain)
	}
}

func TestLedgerKeygenUsageErrorsExitTwo(t *testing.T) {
	d := t.TempDir()
	for _, args := range [][]string{
		{"ledger", "keygen"},
		{"ledger", "keygen", "--name", "n"},
		{"ledger", "keygen", "--out", filepath.Join(d, "k")},
		{"ledger", "keygen", "--name", "n", "--out", filepath.Join(d, "k"), "extra"},
		{"ledger", "keygen", "--bogus"},
	} {
		code, out, errs := runCLI(args...)
		if code != 2 || out != "" || errs == "" {
			t.Errorf("%v: %d %q %q", args, code, out, errs)
		}
	}
	if _, err := os.Stat(filepath.Join(d, "k")); err == nil {
		t.Error("a key file was written on a usage error")
	}
}

func TestProductDomainCommand(t *testing.T) {
	code, out, errs := runCLI("product-domain", "names", "--domain", "example.test")
	if code != 0 || errs != "" {
		t.Fatalf("names: %d %q", code, errs)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc["domain"] != "example.test" || doc["group"] == "" {
		t.Errorf("names: %v %q", err, out)
	}
	if code, out, _ = runCLI("product-domain", "crd", "--domain", "example.test"); code != 0 || !strings.Contains(out, "example.test") {
		t.Errorf("crd: %d %q", code, out)
	}
	if code, out, _ = runCLI("product-domain", "policy", "--domain", "example.test", "--step", "2"); code != 0 || out == "" {
		t.Errorf("policy: %d %q", code, out)
	}
	t.Setenv("CLEARANCE_PRODUCT_DOMAIN", "")
	for _, args := range [][]string{
		{"product-domain"},
		{"product-domain", "bogus", "--domain", "example.test"},
		{"product-domain", "names", "--bogus"},
		{"product-domain", "names", "--domain", "Not A Domain"},
		{"product-domain", "names", "--domain", "example.test", "--step", "9"},
	} {
		if code, out, errs := runCLI(args...); code != 2 || out != "" || errs == "" {
			t.Errorf("%v: %d %q %q, want a usage error", args, code, out, errs)
		}
	}
	// a policy file that cannot be read is an error (1), not a usage error
	if code, out, errs := runCLI("product-domain", "policy", "--domain", "example.test", "--policy", filepath.Join(t.TempDir(), "none.yaml")); code != 1 || out != "" || !strings.HasPrefix(errs, "product-domain:") {
		t.Errorf("missing policy file: %d %q %q", code, out, errs)
	}
}

func TestReadCredentialSources(t *testing.T) {
	t.Setenv(credentialEnv, "  from-env \n")
	if got, err := readCredential("", nil); err != nil || got != "from-env" {
		t.Errorf("env: %q %v", got, err)
	}
	f := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(f, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readCredential(f, nil); err != nil || got != "from-file" {
		t.Errorf("file: %q %v", got, err)
	}
	if got, err := readCredential("-", strings.NewReader("from-stdin\n")); err != nil || got != "from-stdin" {
		t.Errorf("stdin: %q %v", got, err)
	}
	if _, err := readCredential(filepath.Join(t.TempDir(), "none"), nil); err == nil {
		t.Error("a missing credential file is not an error")
	}
	long := strings.Repeat("x", 20000)
	if got, _ := readCredential("-", strings.NewReader(long)); len(got) != 8192 {
		t.Errorf("stdin is read up to 8192 bytes, got %d", len(got))
	}
}

// The recipient commands: usage errors are 2 and never reach the network, a core's refusal is 1, and the credential
// (given by file) is sent as a bearer but never printed.
func TestReceiptCommandsUsageAndCoreErrors(t *testing.T) {
	const cred = "cred-9f3a-secret"
	const pk = "pk-0123456789abcdef0123456789abcdef"
	var mu sync.Mutex
	var hits int
	var bearer string
	status, body := 200, `{}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		bearer = r.Header.Get("Authorization")
		st, b := status, body
		mu.Unlock()
		w.WriteHeader(st)
		_, _ = w.Write([]byte(b))
	}))
	defer srv.Close()
	credFile := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(credFile, []byte(cred+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLEARANCE_URL", "")
	t.Setenv(credentialEnv, "")
	out := t.TempDir()

	usage := [][]string{
		{"receipt", "pull"},
		{"receipt", "pull", "--core", srv.URL, "--packet", "bad", "--out", out, "--credential-file", credFile},
		{"receipt", "pull", "--core", srv.URL, "--packet", pk, "--credential-file", credFile},
		{"receipt", "pull", "--core", srv.URL, "--packet", pk, "--out", out}, // no credential anywhere
		{"receipt", "pull", "--packet", pk, "--out", out, "--credential-file", credFile},
		{"receipt", "pull", "--core", srv.URL, "--packet", pk, "--out", out, "--credential-file", filepath.Join(out, "none")},
		{"receipt", "sample", "--core", srv.URL, "--packet", pk, "--credential-file", credFile},
		{"receipt", "sample", "--core", srv.URL, "--packet", pk, "--seed", "bad seed!", "--credential-file", credFile},
		{"receipt", "sample", "--core", srv.URL, "--packet", pk, "--seed", "s1"},
		{"receipt", "sign"},
		{"receipt", "sign", "--packet-dir", out, "--delivery", "dl-1", "--recipient", "r", "--engagement", "e", "--verdict", "accepted"},
		{"receipt", "submit"},
		{"receipt", "submit", "--core", srv.URL},
		{"receipt", "pull", "--bogus"},
	}
	for _, args := range usage {
		if code, o, errs := runCLI(args...); code != 2 || o != "" || errs == "" || strings.Contains(o+errs, cred) {
			t.Errorf("%v: exit %d stdout %q stderr %q, want 2", args, code, o, errs)
		}
	}
	mu.Lock()
	n := hits
	mu.Unlock()
	if n != 0 {
		t.Errorf("usage errors reached the core %d times", n)
	}

	for _, c := range []struct {
		status int
		body   string
		msg    string
	}{
		{401, `{"error":"credential refused"}`, "credential refused"},
		{403, `{"error":"outside the credential's scope","rule":"X"}`, "outside the credential's scope"},
		{404, `{"error":"no such packet"}`, "no such packet"},
		{500, `kaboom`, "kaboom"},
		{200, `not a bundle`, ""},
	} {
		mu.Lock()
		status, body = c.status, c.body
		mu.Unlock()
		code, o, errs := runCLI("receipt", "pull", "--core", srv.URL, "--packet", pk, "--out", filepath.Join(out, "p"), "--credential-file", credFile)
		if code != 1 || o != "" || !strings.HasPrefix(errs, "receipt pull:") || !strings.Contains(errs, c.msg) {
			t.Errorf("pull HTTP %d: exit %d stdout %q stderr %q", c.status, code, o, errs)
		}
		if strings.Contains(o+errs, cred) {
			t.Errorf("pull HTTP %d: the credential was printed", c.status)
		}
		code, o, errs = runCLI("receipt", "sample", "--core", srv.URL, "--packet", pk, "--seed", "s1", "--credential-file", credFile)
		if code != 1 || o != "" || !strings.HasPrefix(errs, "receipt sample:") || strings.Contains(errs, cred) {
			t.Errorf("sample HTTP %d: exit %d stdout %q stderr %q", c.status, code, o, errs)
		}
	}
	mu.Lock()
	gotB := bearer
	mu.Unlock()
	if gotB != "Bearer "+cred {
		t.Errorf("the credential was not sent as a bearer: %q", gotB)
	}
	if _, err := os.Stat(filepath.Join(out, "p")); err == nil {
		t.Error("a failed pull left an unpacked directory")
	}

	// an unreachable core is a failure (1) that does not print the credential
	srv.Close()
	code, o, errs := runCLI("receipt", "pull", "--core", srv.URL, "--packet", pk, "--out", filepath.Join(out, "q"), "--credential-file", credFile)
	if code != 1 || o != "" || strings.Contains(errs, cred) || errs == "" {
		t.Errorf("unreachable: %d %q %q", code, o, errs)
	}
}

func TestReceiptSignAndSubmitFailuresExitOne(t *testing.T) {
	d := t.TempDir()
	key := filepath.Join(d, "k.pem")
	if err := os.WriteFile(key, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"receipt", "sign", "--delivery", "dl-1", "--recipient", "r", "--engagement", "e", "--verdict", "accepted", "--key", key}
	// no packet.json in the directory
	if code, o, errs := runCLI(append(base, "--packet-dir", d)...); code != 1 || o != "" || !strings.HasPrefix(errs, "receipt sign:") {
		t.Errorf("sign without a packet: %d %q %q", code, o, errs)
	}
	// a missing receipt file, and one that is not a receipt
	if code, _, errs := runCLI("receipt", "submit", "--core", "http://127.0.0.1:1", "--receipt", filepath.Join(d, "none")); code != 1 || !strings.HasPrefix(errs, "receipt submit:") {
		t.Errorf("submit missing file: %d %q", code, errs)
	}
	bad := filepath.Join(d, "r.json")
	if err := os.WriteFile(bad, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, o, errs := runCLI("receipt", "submit", "--core", "http://127.0.0.1:1", "--receipt", bad); code != 1 || o != "" || !strings.HasPrefix(errs, "receipt submit:") {
		t.Errorf("submit a non-receipt: %d %q %q", code, o, errs)
	}
}
