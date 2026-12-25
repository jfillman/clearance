package main

// SDK-19, Done when 1 for the generic CLI gate: `clearance gate hold`, `release` and `run` pin the core's token key and
// can require a verified token, end to end against `clearance core --memory`, with and without a signing key.

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

const notPinned = "not pinned or required"

// gateTrust is a helm example gate whose change is tier 1 (cleared by policy) on a core with signing key keyFile, or
// none for "". ran counts the applies `run` started.
type gateTrust struct {
	g    gateCLI
	deps gateDeps
	ran  int
}

func newGateTrust(t *testing.T, keyFile string) *gateTrust {
	t.Helper()
	gt := &gateTrust{g: newGateCLI(t, startGateCoreWithKey(t, keyFile), "helm")}
	gt.deps = gateDeps{env: map[string]string{}, describe: fixedOutput(gateExamples[1].output(1)),
		apply: func(context.Context, []string, io.Writer) (int, string, error) { gt.ran++; return 0, "", nil }}
	return gt
}

func (gt *gateTrust) hold(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return gt.g.run(t, gateHold, gt.deps, append(append([]string{}, greenChecks...), args...)...)
}

func (gt *gateTrust) release(t *testing.T, id string, args ...string) (int, string, string) {
	t.Helper()
	return gt.g.run(t, gateRelease, gt.deps, append([]string{"--clearance", id}, args...)...)
}

func (gt *gateTrust) apply(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	argv := append(append([]string{}, greenChecks...), args...)
	return gt.g.run(t, gateRun, gt.deps, append(argv, "--", "helm", "upgrade")...)
}

func TestGatePinnedKey(t *testing.T) {
	priv, pub, tp := keyPair(t)
	_, otherPub, otherTP := keyPair(t)
	gt := newGateTrust(t, priv)

	// No option: as before (the token is checked against the core's own keys), and one line says what is trusted.
	code, out, stderr := gt.hold(t)
	if code != 0 || !strings.Contains(out, "\nroot ") || strings.Count(stderr, notPinned) != 1 {
		t.Fatalf("hold, no option: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	if code, out, stderr := gt.hold(t, "--no-wait"); code != 0 || !strings.Contains(out, "\nroot ") || strings.Count(stderr, notPinned) != 1 {
		t.Fatalf("hold --no-wait, no option: exit %d\n%s\n%s", code, out, stderr)
	}
	if code, out, stderr := gt.release(t, id); code != 0 || !strings.Contains(out, " released") || strings.Count(stderr, notPinned) != 1 {
		t.Fatalf("release, no option: exit %d\n%s\n%s", code, out, stderr)
	}

	// The right pin, as a key file or a thumbprint, with or without --require-token, and --require-token alone.
	for _, args := range [][]string{
		{"--trusted-key-file", pub, "--require-token"},
		{"--trusted-key-thumbprint", tp, "--require-token"},
		{"--trusted-key-thumbprint", otherTP, "--trusted-key-thumbprint", tp},
		{"--require-token"},
	} {
		if code, out, stderr := gt.release(t, id, args...); code != 0 || !strings.Contains(out, " released") || strings.Contains(stderr, "token") {
			t.Fatalf("release %v: exit %d\n%s\n%s", args, code, out, stderr)
		}
		for _, more := range [][]string{nil, {"--no-wait"}} {
			if code, out, stderr := gt.hold(t, append(more, args...)...); code != 0 || !strings.Contains(out, "\nroot ") || strings.Contains(stderr, "token") {
				t.Fatalf("hold %v %v: exit %d\n%s\n%s", more, args, code, out, stderr)
			}
		}
	}

	// A wrong pin: the core serves its own key, which the gate does not pin. Refused on every path that could let an
	// apply proceed, --no-wait included, and run never starts the apply.
	for _, args := range [][]string{
		{"--trusted-key-file", otherPub, "--require-token"},
		{"--trusted-key-thumbprint", otherTP, "--require-token"},
		{"--trusted-key-file", otherPub},
		{"--trusted-key-thumbprint", otherTP},
	} {
		refused := func(what string, code int, out, stderr string) {
			t.Helper()
			if code != 1 || strings.Contains(out, " released") || strings.Contains(out, "root ") ||
				!strings.Contains(stderr, "not signed by a pinned key") || !strings.Contains(stderr, "do not apply") {
				t.Fatalf("%s %v: exit %d\n%s\n%s", what, args, code, out, stderr)
			}
		}
		code, out, stderr := gt.release(t, id, args...)
		refused("release", code, out, stderr)
		code, out, stderr = gt.hold(t, args...)
		refused("hold", code, out, stderr)
		code, out, stderr = gt.hold(t, append([]string{"--no-wait"}, args...)...)
		refused("hold --no-wait", code, out, stderr)
		code, out, stderr = gt.apply(t, args...)
		refused("run", code, out, stderr)
	}
	if gt.ran != 0 {
		t.Fatalf("run started the apply %d times with a wrong pin", gt.ran)
	}

	// The environment, which a flag replaces.
	gt.deps.env = map[string]string{"CLEARANCE_TRUSTED_KEY_THUMBPRINTS": otherTP + ", ", "CLEARANCE_REQUIRE_TOKEN": "true"}
	if code, _, stderr := gt.release(t, id); code != 1 || !strings.Contains(stderr, "not signed by a pinned key") {
		t.Fatalf("env, wrong pin: exit %d\n%s", code, stderr)
	}
	if code, _, stderr := gt.release(t, id, "--trusted-key-thumbprint", tp); code != 0 {
		t.Fatalf("flag over env: exit %d\n%s", code, stderr)
	}
	gt.deps.env = map[string]string{"CLEARANCE_TRUSTED_KEY_FILE": pub}
	if code, _, stderr := gt.release(t, id); code != 0 || strings.Contains(stderr, notPinned) {
		t.Fatalf("env key file: exit %d\n%s", code, stderr)
	}

	// The right pin through run: the apply starts once. Then no option through run: the line is printed once, though run
	// is both hold and release.
	gt.deps.env = map[string]string{}
	if code, out, stderr := gt.apply(t, "--trusted-key-file", pub, "--require-token"); code != 0 || gt.ran != 1 || strings.Contains(stderr, notPinned) {
		t.Fatalf("run, right pin: exit %d, %d applies\n%s\n%s", code, gt.ran, out, stderr)
	}
	fresh := newGateTrust(t, priv)
	if code, out, stderr := fresh.apply(t); code != 0 || fresh.ran != 1 || strings.Count(stderr, notPinned) != 1 {
		t.Fatalf("run, no option: exit %d, %d applies\n%s\n%s", code, fresh.ran, out, stderr)
	}
}

// A core with no signing key issues no token: a pin or --require-token refuses, whatever --require-token says beside a
// pin, and run never applies. No option proceeds as before.
func TestGateRequireTokenWithNoSigningKey(t *testing.T) {
	_, pub, tp := keyPair(t)
	gt := newGateTrust(t, "")
	code, out, stderr := gt.hold(t)
	if code != 0 || !strings.Contains(stderr, "the core issued no live clearance token") || strings.Count(stderr, notPinned) != 1 {
		t.Fatalf("hold, no option: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	if code, out, stderr := gt.release(t, id); code != 0 || !strings.Contains(out, " released") || !strings.Contains(stderr, "the core issued no live clearance token") {
		t.Fatalf("release, no option: exit %d\n%s\n%s", code, out, stderr)
	}
	for _, args := range [][]string{{"--require-token"}, {"--require-token", "--trusted-key-file", pub}, {"--require-token", "--trusted-key-thumbprint", tp},
		{"--trusted-key-file", pub}, {"--trusted-key-thumbprint", tp}, {"--trusted-key-file", pub, "--require-token=false"}} {
		refused := func(what string, code int, out, stderr string) {
			t.Helper()
			if code != 1 || strings.Contains(out, " released") || strings.Contains(out, "root ") || !strings.Contains(stderr, id+" has no live clearance token") {
				t.Fatalf("%s %v: exit %d\n%s\n%s", what, args, code, out, stderr)
			}
		}
		code, out, stderr := gt.release(t, id, args...)
		refused("release", code, out, stderr)
		code, out, stderr = gt.hold(t, args...)
		refused("hold", code, out, stderr)
		code, out, stderr = gt.hold(t, append([]string{"--no-wait"}, args...)...)
		refused("hold --no-wait", code, out, stderr)
		code, out, stderr = gt.apply(t, args...)
		refused("run", code, out, stderr)
	}
	if gt.ran != 0 {
		t.Fatalf("run started the apply %d times with no token", gt.ran)
	}
	gt.deps.env = map[string]string{"CLEARANCE_TRUSTED_KEY_THUMBPRINTS": tp, "CLEARANCE_REQUIRE_TOKEN": "false"}
	if code, out, stderr := gt.release(t, id); code != 1 || strings.Contains(out, " released") || !strings.Contains(stderr, id+" has no live clearance token") {
		t.Fatalf("release, pinned in the environment: exit %d\n%s\n%s", code, out, stderr)
	}
}

// --require-token=false beside a pin has no effect, and each command says so once (run, which is hold and release,
// included): only for the flag, given beside a pin.
func TestGateRequireTokenFalseBesideAPin(t *testing.T) {
	const line = ": --require-token=false has no effect: a pinned key requires a token\n"
	priv, pub, tp := keyPair(t)
	gt := newGateTrust(t, priv)
	code, out, stderr := gt.hold(t, "--trusted-key-file", pub, "--require-token=false")
	if code != 0 || strings.Count(stderr, "clearance gate hold"+line) != 1 {
		t.Fatalf("hold: exit %d\n%s\n%s", code, out, stderr)
	}
	id := strings.Fields(out)[0]
	if code, _, stderr := gt.release(t, id, "--trusted-key-thumbprint", tp, "--require-token=false"); code != 0 || strings.Count(stderr, "clearance gate release"+line) != 1 {
		t.Fatalf("release: exit %d\n%s", code, stderr)
	}
	for _, args := range [][]string{{"--require-token=false"}, {"--trusted-key-file", pub}, {"--trusted-key-file", pub, "--require-token"}} {
		if code, _, stderr := gt.release(t, id, args...); code != 0 || strings.Contains(stderr, "no effect") {
			t.Fatalf("release %v: exit %d\n%s", args, code, stderr)
		}
	}
	gt.deps.env = map[string]string{"CLEARANCE_REQUIRE_TOKEN": "false"}
	if code, _, stderr := gt.release(t, id, "--trusted-key-file", pub); code != 0 || strings.Contains(stderr, "no effect") {
		t.Fatalf("release, the variable: exit %d\n%s", code, stderr)
	}
	gt.deps.env = map[string]string{}
	if code, _, stderr := gt.apply(t, "--trusted-key-file", pub, "--require-token=false"); code != 0 || gt.ran != 1 || strings.Count(stderr, "no effect") != 1 {
		t.Fatalf("run: exit %d, %d applies\n%s", code, gt.ran, stderr)
	}
}

// A setting that does not read is exit 2 before the dry run, never "not pinned". report checks no token: it takes no
// trust flag, and a bad environment value does not keep an outcome from being recorded.
func TestGateTrustUsage(t *testing.T) {
	priv, _, _ := keyPair(t)
	gt := newGateTrust(t, priv)
	code, out, stderr := gt.hold(t)
	if code != 0 {
		t.Fatalf("hold: exit %d\n%s", code, stderr)
	}
	id := strings.Fields(out)[0]
	described := 0
	ok := gt.deps
	gt.deps.describe = func(context.Context, string, []string, io.Writer) ([]byte, error) { described++; return nil, nil }
	for _, args := range [][]string{
		{"--trusted-key-thumbprint", "not-a-thumbprint"},
		{"--trusted-key-file", filepath.Join(t.TempDir(), "missing.pem")},
		{"--trusted-key-file", priv}, // a private key is not a pin
	} {
		for what, run := range map[string]func() (int, string, string){
			"hold":    func() (int, string, string) { return gt.hold(t, args...) },
			"release": func() (int, string, string) { return gt.release(t, id, args...) },
			"run":     func() (int, string, string) { return gt.apply(t, args...) },
		} {
			if code, _, stderr := run(); code != exitUsage {
				t.Errorf("%s %v: exit %d\n%s", what, args, code, stderr)
			}
		}
	}
	gt.deps.env = map[string]string{"CLEARANCE_REQUIRE_TOKEN": "maybe"}
	if code, _, stderr := gt.release(t, id); code != exitUsage || !strings.Contains(stderr, "CLEARANCE_REQUIRE_TOKEN") {
		t.Errorf("bad env: exit %d\n%s", code, stderr)
	}
	if described != 0 || gt.ran != 0 {
		t.Errorf("a bad setting ran the dry run %d times and the apply %d times", described, gt.ran)
	}
	ok.env = gt.deps.env
	if code, _, _ := gt.g.run(t, gateReport, ok, "--clearance", id, "--exit-code", "0", "--require-token"); code != exitUsage {
		t.Errorf("report --require-token: exit %d", code)
	}
	if code, _, stderr := gt.g.run(t, gateReport, ok, "--clearance", id, "--exit-code", "0"); code != 0 {
		t.Errorf("report with a bad CLEARANCE_REQUIRE_TOKEN: exit %d\n%s", code, stderr)
	}
}
