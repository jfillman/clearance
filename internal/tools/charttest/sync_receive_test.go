package charttest

import (
	"encoding/json"
	"strings"
	"testing"
)

// receiveSet turns the receiver on in a values file that has a provider to append as.
var receiveSet = []string{"--set", "sync.receive.enabled=true",
	"--set-json", `providers=[{"name":"sender","version":"1","principals":["sender-system/event-sender"],"kinds":["audit.event"],"routes":["sync.entries"]}]`}

// receiveFullEnv is the set of receiver variables the core gets when every setting is on: off by default, they are not in the
// full render itself, so TestFullCoversEveryCoreVariable looks for them here.
func receiveFullEnv(t *testing.T) map[string]bool {
	t.Helper()
	objs := render(t, append([]string{"-f", valuesFile("full-values.yaml"), "--set", "sync.receive.limits.maxEntries=50",
		"--set", "sync.receive.limits.maxBodyBytes=65536", "--set", "sync.receive.limits.maxRecords=50", "--set", "sync.receive.limits.maxStreamBodyBytes=1048576", "--set", "sync.receive.rate.requestsPerSecond=5", "--set", "sync.receive.rate.bytesPerSecond=1000",
		"--set", "sync.receive.maxQueue=4", "--set", "sync.receive.refusalInterval=10m", "--set", "admins={user:admin}",
		"--set", "sync.receive.witness.keys=example+00000000+AAAA", "--set", "sync.receive.witness.min=1"}, receiveSet[:2]...)...)
	out := map[string]bool{}
	for k := range env(container(t, find(objs, "Deployment", "t-clearance-core"))) {
		if strings.HasPrefix(k, "CLEARANCE_SYNC_") && !strings.HasPrefix(k, "CLEARANCE_SYNC_SEND") {
			out[k] = true
		}
	}
	return out
}

// The receiver is off by default: not one variable of it is rendered. (The byte comparison with the last release's render, for
// every values file, is TestDefaultRenderIsByteIdenticalToTheLastRelease.)
func TestSyncReceiverRendersNothingByDefault(t *testing.T) {
	text, err := helm(t, "-f", valuesFile("full-values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"CLEARANCE_SYNC_RECEIVE", "CLEARANCE_SYNC_MAX_ENTRIES", "CLEARANCE_SYNC_RATE", "CLEARANCE_SYNC_MAX_QUEUE"} {
		if strings.Contains(text, s) {
			t.Errorf("the default render mentions %q", s)
		}
	}
}

// Turned on, the core gets its settings and the chart adds no object: the same kinds as without the receiver.
func TestSyncReceiverRendersItsSettings(t *testing.T) {
	on := render(t, "-f", valuesFile("sync-receive-values.yaml"))
	assertHardened(t, on)
	assertNoClusterScopedObject(t, on)
	e := env(container(t, find(on, "Deployment", "t-clearance-core")))
	for k, v := range map[string]string{"CLEARANCE_SYNC_RECEIVE": "true", "CLEARANCE_SYNC_MAX_ENTRIES": "200", "CLEARANCE_SYNC_MAX_BODY": "2097152", "CLEARANCE_SYNC_MAX_RECORDS": "250", "CLEARANCE_SYNC_MAX_STREAM_BODY": "8388608",
		"CLEARANCE_SYNC_RATE": "10,2097152", "CLEARANCE_SYNC_MAX_QUEUE": "16", "CLEARANCE_SYNC_REFUSAL_INTERVAL": "30m"} {
		if e[k] != v {
			t.Errorf("%s = %q, want %q", k, e[k], v)
		}
	}
	if !strings.Contains(e["CLEARANCE_PROVIDERS"], `"routes":["sync.entries"]`) {
		t.Errorf("CLEARANCE_PROVIDERS %q", e["CLEARANCE_PROVIDERS"])
	}
	if _, ok := env(container(t, find(on, "Deployment", "t-clearance-api")))["CLEARANCE_SYNC_RECEIVE"]; ok {
		t.Error("the api got the receiver's settings")
	}
	off := render(t, "-f", valuesFile("sync-receive-values.yaml"), "--set", "sync.receive.enabled=false", "--set", "sync.receive.limits.maxEntries=0",
		"--set", "sync.receive.limits.maxBodyBytes=0", "--set", "sync.receive.limits.maxRecords=0", "--set", "sync.receive.limits.maxStreamBodyBytes=0", "--set", "sync.receive.rate.requestsPerSecond=0", "--set", "sync.receive.rate.bytesPerSecond=0",
		"--set", "sync.receive.maxQueue=0", "--set", "sync.receive.refusalInterval=")
	if strings.Join(kinds(on), ",") != strings.Join(kinds(off), ",") {
		t.Errorf("the receiver adds objects:\n%v\n%v", kinds(on), kinds(off))
	}
	if len(kinds(off)) < 5 {
		t.Fatalf("the comparison is vacuous: %v", kinds(off))
	}
	// Only what it is set to is rendered: the defaults are the core's.
	min := render(t, append([]string{"-f", valuesFile("minimal-values.yaml")}, receiveSet...)...)
	me := env(container(t, find(min, "Deployment", "t-clearance-core")))
	if me["CLEARANCE_SYNC_RECEIVE"] != "true" {
		t.Error("not on")
	}
	for _, k := range []string{"CLEARANCE_SYNC_MAX_ENTRIES", "CLEARANCE_SYNC_MAX_BODY", "CLEARANCE_SYNC_MAX_RECORDS", "CLEARANCE_SYNC_MAX_STREAM_BODY", "CLEARANCE_SYNC_RATE", "CLEARANCE_SYNC_MAX_QUEUE", "CLEARANCE_SYNC_REFUSAL_INTERVAL"} {
		if v, ok := me[k]; ok {
			t.Errorf("%s = %q was not set", k, v)
		}
	}
}

// What would silently do nothing, or leave a receiver nobody could use, is refused at render time.
func TestSyncReceiverRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"a setting with the receiver off": {[]string{"--set", "sync.receive.maxQueue=4"}, "sync.receive.enabled"},
		"a limit with the receiver off":   {[]string{"--set", "sync.receive.limits.maxBodyBytes=65536"}, "sync.receive.enabled"},
		"no appender and no admin":        {[]string{"--set", "sync.receive.enabled=true"}, "no one could use"},
		"a provider that is no appender": {[]string{"--set", "sync.receive.enabled=true",
			"--set-json", `providers=[{"name":"gw","version":"1","principals":["a/b"]}]`}, "no one could use"},
		"a fractional record limit":          {append(append([]string{}, receiveSet...), "--set-json", "sync.receive.limits.maxRecords=2.7"), "sync.receive.limits.maxRecords"},
		"half a rate":                        {append(append([]string{}, receiveSet...), "--set", "sync.receive.rate.requestsPerSecond=5"), "together"},
		"witness keys with the receiver off": {[]string{"--set", "sync.receive.witness.keys=example+00000000+AAAA"}, "sync.receive.enabled"},
		"a witness minimum with no keys":     {append(append([]string{}, receiveSet...), "--set", "sync.receive.witness.min=2"), "witness.keys"},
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
	// An admin alone is a way in: a new receiver is bootstrapped by it.
	render(t, "-f", valuesFile("minimal-values.yaml"), "--set", "sync.receive.enabled=true", "--set", "admins={user:admin}")
}

// With witness keys the core gets the keys file from a ConfigMap, the minimum, and a pod annotation that restarts it on a change;
// without them none of it is rendered.
func TestSyncReceiverWitnessKeys(t *testing.T) {
	on := render(t, "-f", valuesFile("sync-witness-values.yaml"))
	assertHardened(t, on)
	assertNoClusterScopedObject(t, on)
	dep := find(on, "Deployment", "t-clearance-core")
	e := env(container(t, dep))
	if e["CLEARANCE_SYNC_WITNESS_KEYS_FILE"] != "/etc/clearance/sync-witness/keys" || e["CLEARANCE_SYNC_WITNESS_MIN"] != "1" {
		t.Errorf("%q %q", e["CLEARANCE_SYNC_WITNESS_KEYS_FILE"], e["CLEARANCE_SYNC_WITNESS_MIN"])
	}
	mounted := false
	for _, m := range get(container(t, dep), "volumeMounts").([]any) {
		if mm, _ := m.(obj); mm["name"] == "sync-witness" && mm["mountPath"] == "/etc/clearance/sync-witness" && mm["readOnly"] == true {
			mounted = true
		}
	}
	if !mounted {
		t.Error("the core container does not mount sync-witness read-only at /etc/clearance/sync-witness")
	}
	cm := find(on, "ConfigMap", "t-clearance-core-sync-witness")
	if !strings.Contains(toJSON(t, cm), "example-witness+") {
		t.Errorf("the keys are not in the ConfigMap: %v", cm)
	}
	if !strings.Contains(toJSON(t, dep), "checksum/sync-witness") || !strings.Contains(toJSON(t, dep), "t-clearance-core-sync-witness") {
		t.Error("the Deployment neither mounts the keys nor restarts on a change")
	}
	off := render(t, "-f", valuesFile("sync-witness-values.yaml"), "--set", "sync.receive.witness.keys=", "--set", "sync.receive.witness.min=0")
	oe := env(container(t, find(off, "Deployment", "t-clearance-core")))
	for _, k := range []string{"CLEARANCE_SYNC_WITNESS_KEYS_FILE", "CLEARANCE_SYNC_WITNESS_MIN"} {
		if _, ok := oe[k]; ok {
			t.Errorf("%s rendered with no keys", k)
		}
	}
	if len(kinds(on)) != len(kinds(off))+1 {
		t.Errorf("the keys add exactly one object (a ConfigMap): %v %v", kinds(on), kinds(off))
	}
}

func toJSON(t *testing.T, o any) string {
	t.Helper()
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
