package main

// SDK-19: the Terraform gate pins the core's key and can require a verified token (`hold`, `release`), end to end
// against `clearance core --memory`, with and without a signing key.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/token"
)

// keyPair writes a new P-256 key as a private key file (for a core) and its public half (for a gate's pin), and
// returns the thumbprint.
func keyPair(t *testing.T) (priv, pub, thumbprint string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	priv = filepath.Join(dir, "signing.pem")
	os.WriteFile(priv, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	pder, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	pub = filepath.Join(dir, "core-key.pem")
	os.WriteFile(pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pder}), 0o644)
	thumbprint, err = token.KeyID(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return
}

// trustCore starts a core (with signing key keyFile, or none for "") and holds a tag-only plan it clears by policy.
// It returns the run function for `release` and `hold` of that plan, and the change id.
func trustCore(t *testing.T, keyFile string) (release, hold func(extra ...string) (int, string, string), id string) {
	t.Helper()
	t.Setenv("CLEARANCE_SIGNING_KEY_FILE", keyFile)
	base := startCore(t)
	tokFile := filepath.Join(t.TempDir(), "tok")
	os.WriteFile(tokFile, []byte(tfRunner), 0o600)
	auth := []string{"--url", base, "--token-file", tokFile}
	t.Setenv("GITHUB_REPOSITORY", "example/infra")
	t.Setenv("GITHUB_SHA", strings.Repeat("a", 40))
	t.Setenv("GITHUB_ACTOR", "dana")
	_, plan, pj := tfDir(t, "tag-only", "the saved plan "+t.Name())
	hold = func(extra ...string) (int, string, string) {
		argv := append([]string{"hold"}, holdArgv(plan, pj, "--check", "ci=pass", "--check", "provenance=not-agent")...)
		return cliRun(t, append(append(argv, auth...), extra...)...)
	}
	code, out, stderr := hold()
	if code != 0 || !strings.Contains(out, " cleared tier 1") {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	id = strings.Fields(out)[0]
	release = func(extra ...string) (int, string, string) {
		return cliRun(t, append(append([]string{"release", "--plan", plan, "--clearance", id}, auth...), extra...)...)
	}
	return release, hold, id
}

func TestTerraformGatePinnedKey(t *testing.T) {
	priv, pub, tp := keyPair(t)
	_, otherPub, otherTP := keyPair(t)
	release, hold, _ := trustCore(t, priv)

	// No option: as before, and one line says the token is not pinned or required.
	code, out, stderr := release()
	if code != 0 || !strings.Contains(out, "released") || !strings.Contains(stderr, "not pinned or required") ||
		!strings.Contains(stderr, "docs.clearancehq.dev/gate/trust-model/") || strings.Count(stderr, "\n") != 1 {
		t.Fatalf("no option: exit %d\n%s\n%s", code, out, stderr)
	}
	// The right pin, as a key file or a thumbprint, with or without --require-token; --require-token alone checks
	// against the core's keys. Each proceeds and prints nothing on stderr.
	for _, args := range [][]string{
		{"--trusted-key-file", pub, "--require-token"},
		{"--trusted-key-thumbprint", tp, "--require-token"},
		{"--trusted-key-thumbprint", otherTP, "--trusted-key-thumbprint", tp},
		{"--require-token"},
	} {
		if code, out, stderr := release(args...); code != 0 || !strings.Contains(out, "released") || stderr != "" {
			t.Fatalf("%v: exit %d\n%s\n%s", args, code, out, stderr)
		}
	}
	// A wrong pin: the core serves its own key, which the gate does not pin; refused, exit 1 (Done when 1 and 4),
	// with --require-token or without it (a pin always refuses a token that does not verify).
	for _, args := range [][]string{
		{"--trusted-key-file", otherPub, "--require-token"},
		{"--trusted-key-thumbprint", otherTP, "--require-token"},
		{"--trusted-key-thumbprint", otherTP},
	} {
		code, out, stderr := release(args...)
		if code != 1 || strings.Contains(out, "released") || !strings.Contains(stderr, "not signed by a pinned key") ||
			!strings.Contains(stderr, "do not apply") {
			t.Fatalf("%v: exit %d\n%s\n%s", args, code, out, stderr)
		}
	}
	if code, out, stderr := hold("--trusted-key-thumbprint", otherTP, "--require-token"); code != 1 ||
		!strings.Contains(stderr, "not signed by a pinned key") || strings.Contains(out, "plan sha256:") {
		t.Fatalf("hold, wrong pin: exit %d\n%s\n%s", code, out, stderr)
	}
	if code, out, stderr := hold("--trusted-key-file", pub, "--require-token"); code != 0 || !strings.Contains(out, "plan sha256:") {
		t.Fatalf("hold, right pin: exit %d\n%s\n%s", code, out, stderr)
	}

	// The environment: a flag replaces its variable.
	t.Setenv("CLEARANCE_TRUSTED_KEY_THUMBPRINTS", otherTP+", ")
	t.Setenv("CLEARANCE_REQUIRE_TOKEN", "true")
	if code, _, stderr := release(); code != 1 || !strings.Contains(stderr, "not signed by a pinned key") {
		t.Fatalf("env, wrong pin: exit %d\n%s", code, stderr)
	}
	if code, _, stderr := release("--trusted-key-thumbprint", tp); code != 0 {
		t.Fatalf("flag over env: exit %d\n%s", code, stderr)
	}
	t.Setenv("CLEARANCE_TRUSTED_KEY_THUMBPRINTS", "")
	t.Setenv("CLEARANCE_TRUSTED_KEY_FILE", pub)
	if code, _, stderr := release(); code != 0 || stderr != "" {
		t.Fatalf("env key file: exit %d\n%s", code, stderr)
	}
	t.Setenv("CLEARANCE_TRUSTED_KEY_FILE", "")
	// A setting that does not read is a usage error, never "not pinned".
	t.Setenv("CLEARANCE_REQUIRE_TOKEN", "maybe")
	if code, _, stderr := release(); code != exitUsage || !strings.Contains(stderr, "CLEARANCE_REQUIRE_TOKEN") {
		t.Fatalf("bad env: exit %d\n%s", code, stderr)
	}
	t.Setenv("CLEARANCE_REQUIRE_TOKEN", "")
	for _, args := range [][]string{
		{"--trusted-key-thumbprint", "not-a-thumbprint"},
		{"--trusted-key-file", filepath.Join(t.TempDir(), "missing.pem")},
		{"--trusted-key-file", priv}, // a private key is not a pin
	} {
		if code, _, stderr := release(args...); code != exitUsage {
			t.Fatalf("%v: exit %d\n%s", args, code, stderr)
		}
	}
}

// A core with no signing key issues no token: --require-token refuses (Done when 3), and so does a pin alone, given as
// a flag or in the environment, whatever --require-token says. With neither the gate proceeds as before.
func TestTerraformGateRequireTokenWithNoSigningKey(t *testing.T) {
	_, pub, tp := keyPair(t)
	release, hold, id := trustCore(t, "")
	if code, out, stderr := release("--require-token"); code != 1 || strings.Contains(out, "released") ||
		!strings.Contains(stderr, id+" has no clearance token") {
		t.Fatalf("require: exit %d\n%s\n%s", code, out, stderr)
	}
	if code, _, stderr := hold("--require-token"); code != 1 || !strings.Contains(stderr, "has no clearance token") {
		t.Fatalf("hold, require: exit %d\n%s", code, stderr)
	}
	refused := func(what string, code int, out, stderr string) {
		t.Helper()
		if code != 1 || strings.Contains(out, "released") || strings.Contains(out, "plan sha256:") || !strings.Contains(stderr, id+" has no clearance token") {
			t.Fatalf("%s: exit %d\n%s\n%s", what, code, out, stderr)
		}
	}
	for _, args := range [][]string{
		{"--trusted-key-file", pub},
		{"--trusted-key-thumbprint", tp},
		{"--trusted-key-file", pub, "--require-token=false"},
	} {
		code, out, stderr := release(args...)
		refused("release "+strings.Join(args, " "), code, out, stderr)
		code, out, stderr = hold(args...)
		refused("hold "+strings.Join(args, " "), code, out, stderr)
	}
	if code, out, stderr := release(); code != 0 || !strings.Contains(out, "released") || !strings.Contains(stderr, "not pinned or required") {
		t.Fatalf("no option: exit %d\n%s\n%s", code, out, stderr)
	}
	t.Setenv("CLEARANCE_TRUSTED_KEY_THUMBPRINTS", tp)
	t.Setenv("CLEARANCE_REQUIRE_TOKEN", "false")
	code, out, stderr := release()
	refused("release, pinned in the environment", code, out, stderr)
}

// --require-token=false beside a pin has no effect, and the step says so in one line: only for the flag, given beside a
// pin. The variable, the flag without a pin and --require-token itself say nothing.
func TestRequireTokenFalseBesideAPin(t *testing.T) {
	const line = "--require-token=false has no effect: a pinned key requires a token"
	priv, pub, tp := keyPair(t)
	release, hold, _ := trustCore(t, priv)
	for _, pin := range [][]string{{"--trusted-key-file", pub}, {"--trusted-key-thumbprint", tp}} {
		args := append([]string{"--require-token=false"}, pin...)
		if code, out, stderr := release(args...); code != 0 || !strings.Contains(out, "released") || stderr != "clearance release: "+line+"\n" {
			t.Fatalf("release %v: exit %d\n%s\n%s", args, code, out, stderr)
		}
		if code, _, stderr := hold(args...); code != 0 || strings.Count(stderr, "clearance hold: "+line) != 1 {
			t.Fatalf("hold %v: exit %d\n%s", args, code, stderr)
		}
	}
	for _, args := range [][]string{{"--require-token=false"}, {"--trusted-key-file", pub}, {"--trusted-key-file", pub, "--require-token"}} {
		if code, _, stderr := release(args...); code != 0 || strings.Contains(stderr, "no effect") {
			t.Fatalf("release %v: exit %d\n%s", args, code, stderr)
		}
	}
	t.Setenv("CLEARANCE_REQUIRE_TOKEN", "false")
	if code, _, stderr := release("--trusted-key-file", pub); code != 0 || stderr != "" {
		t.Fatalf("release, the variable: exit %d\n%s", code, stderr)
	}
}

// The flags are the same on every step that takes them.
func TestTrustFlagsBind(t *testing.T) {
	var tf trustFlags
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	tf.bind(fs, "")
	for _, n := range []string{"trusted-key-file", "trusted-key-thumbprint", "require-token"} {
		if fs.Lookup(n) == nil {
			t.Fatalf("--%s", n)
		}
	}
	if err := fs.Parse([]string{"--require-token", "--trusted-key-thumbprint", "a", "--trusted-key-thumbprint", "b"}); err != nil {
		t.Fatal(err)
	}
	if !tf.require.set || !tf.require.v || len(tf.prints) != 2 {
		t.Fatalf("%+v", tf)
	}
}

// `clearance register` says in its help that it checks the token only for a change cleared at registration.
func TestRegisterHelpSaysWhenTheTokenIsChecked(t *testing.T) {
	_, _, stderr := cliRun(t, "register", "-h")
	for _, f := range []string{"-trusted-key-file", "-trusted-key-thumbprint", "-require-token"} {
		if !strings.Contains(stderr, f) {
			t.Fatalf("register -h has no %s:\n%s", f, stderr)
		}
	}
	if strings.Count(stderr, "checked only when the change is cleared at registration") != 3 {
		t.Fatalf("register -h does not say when the token is checked:\n%s", stderr)
	}
	_, _, stderr = cliRun(t, "release", "-h")
	if !strings.Contains(stderr, "-require-token") || strings.Contains(stderr, "at registration") {
		t.Fatalf("release -h:\n%s", stderr)
	}
}
