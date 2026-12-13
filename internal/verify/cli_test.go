package verify_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/verify"
)

// The command line of the offline verifier: which flags are refused, which trust inputs are read, and the exit code
// of each. A refusal must be exit 2 and must say why on stderr; a missing or unreadable input must never read as a pass.

func runMain(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := verify.Main(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestMainRefusesBadInvocationsWithExit2(t *testing.T) {
	d := t.TempDir()
	pkt := filepath.Join(d, "pkt")
	if err := os.Mkdir(pkt, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(d, "f.json")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(d, "nope")
	for _, tc := range []struct {
		name string
		args []string
		want string // a substring of stderr
	}{
		{"no arguments", nil, "usage: clearance verify"},
		{"unknown flag", []string{"--bogus"}, "flag provided but not defined"},
		{"two directories", []string{pkt, pkt}, "usage: clearance verify"},
		{"directory is a file", []string{file}, "is not a packet directory"},
		{"directory is missing", []string{missing}, "is not a packet directory"},
		{"identity without issuer", []string{pkt, "--identity", "a"}, "--identity and --issuer go together"},
		{"issuer without identity", []string{pkt, "--issuer", "https://i"}, "--identity and --issuer go together"},
		{"bad product domain", []string{pkt, "--product-domain", "///"}, "--product-domain"},
		{"log keys unreadable", []string{pkt, "--log-keys", missing}, "--log-keys"},
		{"witness policy unreadable", []string{pkt, "--witness-policy", missing}, "--witness-policy"},
		{"trust root unreadable", []string{pkt, "--trust-root", missing}, "--trust-root"},
		{"rekor key unreadable", []string{pkt, "--rekor-key", missing}, "--rekor-key"},
		{"attest key unreadable", []string{pkt, "--attest-key", missing}, "--attest-key"},
		{"recipient keys without name", []string{pkt, "--recipient-keys", "bad"}, "<recipient name>=<file>"},
		{"recipient keys empty name", []string{pkt, "--recipient-keys", "=" + file}, "<recipient name>=<file>"},
		{"recipient keys empty file", []string{pkt, "--recipient-keys", "a="}, "<recipient name>=<file>"},
		{"recipient keys unreadable", []string{pkt, "--recipient-keys", "a=" + missing}, "--recipient-keys"},
		{"packet flag without sample", []string{"--packet", pkt}, "go with --sample"},
		{"sample-record without sample", []string{"--sample-record", file}, "go with --sample"},
		{"sample with directory", []string{"--sample", file, pkt}, "--sample takes a file"},
		{"sample with unreadable log keys", []string{"--sample", file, "--log-keys", missing}, "--log-keys"},
		{"sample with unreadable record", []string{"--sample", file, "--sample-record", missing}, "--sample-record"},
		{"sample with missing packet", []string{"--sample", file, "--packet", missing}, "is not a packet directory"},
		{"statement with directory", []string{"--statement", file, pkt}, "--statement takes a file"},
		{"statement with sample", []string{"--statement", file, "--sample", file}, "--statement takes a file"},
		{"statement flags without statement", []string{"--statement-keys", file}, "go with --statement"},
		{"issuer flag without statement", []string{"--statement-issuer", "i"}, "go with --statement"},
		{"status without statement", []string{"--status", file}, "go with --statement"},
		{"independent witness without statement", []string{"--independent-witness", "w=k"}, "go with --statement"},
		{"bare independent witness name", []string{"--statement", file, "--independent-witness", "w"}, "a name alone is a label"},
		{"independent witness empty key", []string{"--statement", file, "--independent-witness", "w="}, "a name alone is a label"},
		{"statement keys unreadable", []string{"--statement", file, "--statement-keys", missing}, "--statement-keys"},
		{"statement keys not keys", []string{"--statement", file, "--statement-keys", file}, "--statement-keys"},
		{"statement status unreadable", []string{"--statement", file, "--status", missing}, "--status"},
		{"statement recipient malformed", []string{"--statement", file, "--recipient-keys", "bad"}, "<recipient name>=<file>"},
		{"statement recipient unreadable", []string{"--statement", file, "--recipient-keys", "a=" + missing}, "--recipient-keys"},
		{"statement missing packet", []string{"--statement", file, "--packet", missing}, "is not a packet directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errb := runMain(t, append(tc.args, "--no-seen")...)
			if code != 2 {
				t.Fatalf("exit %d, want 2\nstdout: %s\nstderr: %s", code, out, errb)
			}
			if !strings.Contains(errb, tc.want) {
				t.Fatalf("stderr lacks %q:\n%s", tc.want, errb)
			}
			if strings.Contains(out, "VERIFIED") {
				t.Fatalf("a refusal printed a verdict:\n%s", out)
			}
		})
	}
}

// A directory that is not a packet FAILS (exit 1): it is never read as verified or merely unestablished, and the
// report says what could not be read.
func TestMainFailsAnEmptyOrAlteredPacket(t *testing.T) {
	d := t.TempDir()
	junk := filepath.Join(d, "junk")
	if err := os.Mkdir(junk, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(junk, "MANIFEST.json"), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"empty": t.TempDir(), "garbage manifest": junk} {
		t.Run(name, func(t *testing.T) {
			code, out, errb := runMain(t, dir, "--no-seen")
			if code != 1 {
				t.Fatalf("exit %d, want 1\n%s%s", code, out, errb)
			}
			if !strings.Contains(out, "[FAIL] manifest") || !strings.Contains(out, "FAILED: the packet does not verify") {
				t.Fatalf("report lacks the failure:\n%s", out)
			}
		})
	}
}

// Trust inputs that are supplied are reported with their source; garbage keys cannot turn a failing packet into a pass.
func TestMainReportsSuppliedTrustInputsAndKeepsFailing(t *testing.T) {
	d := t.TempDir()
	keys := filepath.Join(d, "log.keys")
	if err := os.WriteFile(keys, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runMain(t, t.TempDir(), "--no-seen", "--log-keys", keys)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s", code, out)
	}
	if !strings.Contains(out, keys) {
		t.Fatalf("the supplied log keys file is not named in the report:\n%s", out)
	}
}

// A statement or sample file that does not exist fails (exit 1): not a refusal and not a pass.
func TestMainFailsAMissingStatementOrSampleFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.json")
	for _, args := range [][]string{{"--statement", missing}, {"--sample", missing}} {
		code, out, errb := runMain(t, append(args, "--no-seen")...)
		if code != 1 || strings.Contains(out, "VERIFIED: every") {
			t.Fatalf("%v: exit %d\n%s%s", args, code, out, errb)
		}
	}
}

// --no-seen writes no note of checkpoints seen anywhere under the user config dir.
func TestMainNoSeenWritesNothing(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("HOME", cfg)
	t.Setenv("AppData", cfg)
	runMain(t, t.TempDir(), "--no-seen")
	if _, err := os.Stat(filepath.Join(cfg, "clearance")); err == nil {
		t.Fatalf("--no-seen created a clearance config directory")
	}
}
