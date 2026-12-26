package charttest

import (
	"os"
	"strings"
	"testing"
)

// syncFullEnv is the set of CLEARANCE_SYNC_SEND* variables the core gets when full-values.yaml also turns the sender on with
// every setting: off by default, they are not in the full render itself, so TestFullCoversEveryCoreVariable looks for them here.
func syncFullEnv(t *testing.T) map[string]bool {
	t.Helper()
	objs := render(t, "-f", valuesFile("full-values.yaml"), "--set", "sync.send.enabled=true", "--set", "sync.send.url=https://receiver.example.test",
		"--set", "sync.send.stream=site-a", "--set", "sync.send.audience=receiver.example.test", "--set", "sync.send.cursorFile=/var/lib/clearance/sync/cursor",
		"--set", "sync.send.maxRecords=100", "--set", "sync.send.maxBodyBytes=1048576", "--set", "sync.send.maxRecordBytes=131072", "--set", "sync.send.interval=10s", "--set", "sync.send.maxBackoff=5m")
	out := map[string]bool{}
	for k := range env(container(t, find(objs, "Deployment", "t-clearance-core"))) {
		if strings.HasPrefix(k, "CLEARANCE_SYNC_SEND") {
			out[k] = true
		}
	}
	return out
}

// The sync sender is off by default: not one env var, volume or mount of it is rendered. (The byte comparison with the last
// release's render, for every values file, is TestDefaultRenderIsByteIdenticalToTheLastRelease.)
func TestSyncSenderRendersNothingByDefault(t *testing.T) {
	text, err := helm(t, "-f", valuesFile("full-values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"CLEARANCE_SYNC_SEND", "sync-token", "/var/run/secrets/clearance-sync"} {
		if strings.Contains(text, s) {
			t.Errorf("the default render mentions %q", s)
		}
	}
}

// Turned on, the core gets its settings and a projected token bound to the receiver's audience, read-only, and the chart adds
// no Secret and no cluster-scoped object.
func TestSyncSenderRendersItsSettingsAndTokenProjection(t *testing.T) {
	on := render(t, "-f", valuesFile("sync-values.yaml"))
	assertHardened(t, on)
	core := find(on, "Deployment", "t-clearance-core")
	e := env(container(t, core))
	for k, v := range map[string]string{"CLEARANCE_SYNC_SEND": "true", "CLEARANCE_SYNC_SEND_URL": "https://receiver.example.test",
		"CLEARANCE_SYNC_SEND_STREAM": "site-a", "CLEARANCE_SYNC_SEND_BINDING": "checkpoint",
		"CLEARANCE_SYNC_SEND_TOKEN_FILE": "/var/run/secrets/clearance-sync/token", "CLEARANCE_SYNC_SEND_MAX_RECORDS": "250",
		"CLEARANCE_SYNC_SEND_INTERVAL": "10s"} {
		if e[k] != v {
			t.Errorf("%s = %q, want %q", k, e[k], v)
		}
	}
	for _, k := range []string{"CLEARANCE_SYNC_SEND_CURSOR_FILE", "CLEARANCE_SYNC_SEND_MAX_BODY", "CLEARANCE_SYNC_SEND_MAX_BACKOFF"} {
		if v, ok := e[k]; ok {
			t.Errorf("%s = %q was not set", k, v)
		}
	}
	var mounted, projected bool
	for _, m := range get(container(t, core), "volumeMounts").([]any) {
		if get(m, "name") == "sync-token" && get(m, "mountPath") == "/var/run/secrets/clearance-sync" && get(m, "readOnly") == true {
			mounted = true
		}
	}
	for _, v := range get(core, "spec", "template", "spec", "volumes").([]any) {
		if get(v, "name") == "sync-token" && get(v, "projected", "sources", 0, "serviceAccountToken", "path") == "token" &&
			get(v, "projected", "sources", 0, "serviceAccountToken", "audience") == "receiver.example.test" &&
			get(v, "projected", "sources", 0, "serviceAccountToken", "expirationSeconds") == 3600 {
			projected = true
		}
	}
	if !mounted || !projected {
		t.Errorf("the token is not projected for the receiver's audience (mount %v, volume %v)", mounted, projected)
	}
	// Only the core gets it.
	if _, ok := env(container(t, find(on, "Deployment", "t-clearance-api")))["CLEARANCE_SYNC_SEND"]; ok {
		t.Error("the api got the sender's settings")
	}
	// Nothing else is added: the same objects as the ledger it is built on, with nothing cluster-scoped or secret new.
	base := render(t, "-f", valuesFile("sync-values.yaml"), "--set", "sync.send.enabled=false", "--set", "sync.send.url=", "--set", "sync.send.stream=",
		"--set", "sync.send.audience=", "--set", "sync.send.maxRecords=0", "--set", "sync.send.interval=")
	if strings.Join(kinds(on), ",") != strings.Join(kinds(base), ",") {
		t.Errorf("the sender adds objects:\n%v\n%v", kinds(on), kinds(base))
	}
	if len(kinds(base)) < 5 {
		t.Fatalf("the comparison is vacuous: %v", kinds(base))
	}
}

// A binding of none is for a ledger that is off, and the token's expiry is the one the user sets.
func TestSyncSenderBindingNoneNeedsNoLedger(t *testing.T) {
	objs := render(t, "-f", valuesFile("minimal-values.yaml"), "--set", "sync.send.enabled=true", "--set", "sync.send.url=https://receiver.example.test",
		"--set", "sync.send.stream=lab", "--set", "sync.send.audience=receiver.example.test", "--set", "sync.send.binding=none",
		"--set", "sync.send.tokenExpirationSeconds=7200")
	core := find(objs, "Deployment", "t-clearance-core")
	if env(container(t, core))["CLEARANCE_SYNC_SEND_BINDING"] != "none" {
		t.Error("binding")
	}
	for _, v := range get(core, "spec", "template", "spec", "volumes").([]any) {
		if get(v, "name") == "sync-token" && get(v, "projected", "sources", 0, "serviceAccountToken", "expirationSeconds") != 7200 {
			t.Errorf("expiry %v", get(v, "projected", "sources", 0, "serviceAccountToken", "expirationSeconds"))
		}
	}
}

// What would silently do nothing, or cannot run, is refused at render time.
func TestSyncSenderRefusals(t *testing.T) {
	good := []string{"--set", "sync.send.enabled=true", "--set", "sync.send.url=https://receiver.example.test", "--set", "sync.send.stream=lab",
		"--set", "sync.send.audience=receiver.example.test", "--set", "sync.send.binding=none"}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"a setting with the sender off":  {[]string{"--set", "sync.send.url=https://receiver.example.test"}, "sync.send.enabled"},
		"a binding with the sender off":  {[]string{"--set", "sync.send.binding=none"}, "sync.send.enabled"},
		"no url":                         {[]string{"--set", "sync.send.enabled=true", "--set", "sync.send.stream=lab", "--set", "sync.send.audience=a"}, "sync.send.url"},
		"no audience":                    {[]string{"--set", "sync.send.enabled=true", "--set", "sync.send.url=https://r.example.test", "--set", "sync.send.stream=lab"}, "audience"},
		"checkpoint binding, no ledger":  {append(append([]string{}, good...), "--set", "sync.send.binding=checkpoint"), "ledger.enabled"},
		"a binding that is not one":      {append(append([]string{}, good...), "--set", "sync.send.binding=maybe"), "checkpoint or none"},
		"a token life under ten minutes": {append(append([]string{}, good...), "--set", "sync.send.tokenExpirationSeconds=60"), "600 to 86400"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := helm(t, append([]string{"-f", valuesFile("minimal-values.yaml")}, c.args...)...)
			if err == nil {
				t.Fatalf("rendered:\n%.300s", out)
			}
			if !strings.Contains(out, c.want) {
				t.Fatalf("the refusal does not say %q:\n%s", c.want, out)
			}
		})
	}
}

// A size written as a number in a values file reaches the core as an integer. Helm reads such numbers as floats, and a
// plain quote rendered 1048576 as "1.048576e+06", which the core's integer parser refuses, so the core would not start.
func TestSyncSenderSizesFromAValuesFileStayIntegers(t *testing.T) {
	f := t.TempDir() + "/sizes.yaml"
	if err := os.WriteFile(f, []byte("sync:\n  send:\n    maxRecords: 1000\n    maxRecordBytes: 131072\n    maxBodyBytes: 1048576\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := env(container(t, find(render(t, "-f", valuesFile("sync-values.yaml"), "-f", f), "Deployment", "t-clearance-core")))
	for k, want := range map[string]string{"CLEARANCE_SYNC_SEND_MAX_RECORDS": "1000", "CLEARANCE_SYNC_SEND_MAX_RECORD_BYTES": "131072",
		"CLEARANCE_SYNC_SEND_MAX_BODY": "1048576"} {
		if got := e[k]; got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

// A fractional size is refused at render, not truncated to a smaller limit than the one written.
func TestSyncSenderRefusesAFractionalSize(t *testing.T) {
	f := t.TempDir() + "/frac.yaml"
	if err := os.WriteFile(f, []byte("sync:\n  send:\n    maxBodyBytes: 1048576.5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr, err := helm(t, "-f", valuesFile("sync-values.yaml"), "-f", f)
	if err == nil || !strings.Contains(stderr, "sync.send.maxBodyBytes must be a whole number") {
		t.Fatalf("want a refusal naming sync.send.maxBodyBytes, got %v: %s", err, stderr)
	}
}
