package main

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
	"github.com/jfillman/clearance/internal/token/trust"
)

func heldRender(t *testing.T, change func(*env)) []map[string]any {
	t.Helper()
	e := newEnv(t)
	e.core.answer = &client.Change{ID: "ch-held", State: "holding", Tier: 2}
	if change != nil {
		change(e)
	}
	o, objs, err := e.generate(t)
	if err != nil || o != Held {
		t.Fatal(o, err)
	}
	return objs
}

// waitOf is the wait of a held change with a pinned key, whose Job also names the tree: the hook, the ConfigMap and the ordinary Job.
func waitOf(t *testing.T, cfg Config, change, root string, set func(*Config)) (hook, data, job map[string]any) {
	t.Helper()
	if set != nil {
		set(&cfg)
	}
	objs, err := waitObjectsFor(cfg, change, "sha256:"+strings.Repeat(root, 64))
	if err != nil || len(objs) != 3 {
		t.Fatalf("%d objects, %v", len(objs), err)
	}
	return objs[0], objs[1], objs[2]
}

func pinnedConfig(t *testing.T) Config {
	t.Helper()
	e, _ := pinnedEnv(t, false)
	return e.cfg
}

func nameOf(o map[string]any) string { return o["metadata"].(map[string]any)["name"].(string) }

func containerOf(job map[string]any) map[string]any {
	return job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
}

func TestAHeldRenderAlsoHasAWaitJobThatIsNoHook(t *testing.T) {
	objs := heldRender(t, nil)
	hook, data, job := objs[len(objs)-3], objs[len(objs)-2], objs[len(objs)-1]
	tree, _ := ann(objs[0])[AnnTree].(string)
	if tree == "" {
		t.Fatal("no tree stamp to compare with")
	}
	bare, name := strings.TrimPrefix(tree, "sha256:"), waitname.ForSync("gate-api", "prod", "hangar-prod")
	// All of them: the agent reads <prefix>/tree of a live object as what was deployed, so neither may carry it.
	want := func(wave string) map[string]any {
		return map[string]any{
			"argocd.argoproj.io/sync-wave":          wave,
			"argocd.argoproj.io/compare-options":    "IgnoreExtraneous",
			"argocd.argoproj.io/ignore-healthcheck": "true",
			"clearance.hangar.io/change":            "ch-held",
			"clearance.hangar.io/injected":          "Sync wait: clearance awaiting approval",
			"clearance.hangar.io/wait-tree":         bare,
		}
	}
	forData, forJob := want("-1000000001"), want("-1000000000")
	forJob["argocd.argoproj.io/sync-options"] = "Force=true,Replace=true"
	if !reflect.DeepEqual(ann(data), forData) || !reflect.DeepEqual(ann(job), forJob) {
		t.Errorf("annotations %v\nand %v\nwant %v\nand %v", ann(data), ann(job), forData, forJob)
	}
	if data["kind"] != "ConfigMap" || nameOf(data) != name || !reflect.DeepEqual(data["data"], map[string]any{"change": "ch-held", "tree": bare}) || data["immutable"] != nil {
		t.Errorf("the ConfigMap: %v", data)
	}
	for _, o := range []map[string]any{data, job} {
		if md := o["metadata"].(map[string]any); md["namespace"] != "app-gate-api-prod" || !waitname.IsSync(nameOf(o)) {
			t.Errorf("%v/%v", md["namespace"], md["name"])
		}
	}
	if ann(hook)["argocd.argoproj.io/hook"] != "PreSync" || ann(hook)["clearance.hangar.io/wait-tree"] != nil {
		t.Errorf("the hook changed: %v", ann(hook))
	}
	if b, _ := json.Marshal(hook); strings.Contains(string(b), "CLEARANCE_WAIT_") {
		t.Errorf("the hook reads a ConfigMap: %s", b)
	}
}

// The ordinary Job runs what the hook runs: put its ConfigMap's values in for the variables, take the variables out, and it is the hook's spec.
func TestTheSecondJobRunsWhatTheHookRuns(t *testing.T) {
	cfg := pinnedConfig(t)
	const status = "http://status.example.test"
	for _, url := range []string{"", status} {
		hook, data, job := waitOf(t, cfg, "ch-1", "a", func(c *Config) { c.StatusURL = url })
		c, d := containerOf(job), data["data"].(map[string]any)
		for i, v := range [][2]string{{"CLEARANCE_WAIT_CHANGE", "change"}, {"CLEARANCE_WAIT_TREE", "tree"}} {
			want := map[string]any{"name": v[0], "valueFrom": map[string]any{"configMapKeyRef": map[string]any{"name": nameOf(data), "key": v[1]}}}
			if got := c["env"].([]any)[2+i]; !reflect.DeepEqual(got, want) {
				t.Errorf("variable %d: %v, want %v", 2+i, got, want)
			}
		}
		args := c["args"].([]any)
		if args[1] != "$(CLEARANCE_WAIT_CHANGE)" || args[5] != "$(CLEARANCE_WAIT_TREE)" {
			t.Errorf("%v", args)
		}
		args[1], args[5] = d["change"], d["tree"]
		c["env"] = slices.Delete(c["env"].([]any), 2, 4)
		if !reflect.DeepEqual(hook["spec"], job["spec"]) {
			t.Errorf("the two Jobs do not run the same:\n%v\n%v", hook["spec"], job["spec"])
		}
	}
}

// Between two held changes the names and the Job's spec are the same: a pod template cannot change, and the retry of a sync of chosen
// objects knows the names it began with. And the ConfigMap and the Job always differ together: with only one of them out of sync, self-heal
// would run a wait for the change before, or none.
func TestTheNextChangeAltersTheConfigMapAndTheJobTogether(t *testing.T) {
	cfg := pinnedConfig(t)
	_, data, job := waitOf(t, cfg, "ch-1", "a", nil)
	for what, next := range map[string][2]string{"another change": {"ch-2", "a"}, "another tree of the same change": {"ch-1", "b"}, "both": {"ch-2", "b"}} {
		_, nextData, nextJob := waitOf(t, cfg, next[0], next[1], nil)
		if nameOf(data) != nameOf(nextData) || nameOf(job) != nameOf(nextJob) {
			t.Errorf("%s: another name", what)
		}
		if !reflect.DeepEqual(job["spec"], nextJob["spec"]) {
			t.Errorf("%s: another spec, which a server-side dry run refuses", what)
		}
		if reflect.DeepEqual(data, nextData) || reflect.DeepEqual(job, nextJob) {
			t.Errorf("%s: the ConfigMap or the Job is the same", what)
		}
	}
	if _, sameData, sameJob := waitOf(t, cfg, "ch-1", "a", nil); !reflect.DeepEqual(data, sameData) || !reflect.DeepEqual(job, sameJob) {
		t.Error("the same change and tree: another ConfigMap or Job")
	}
}

func TestAnotherSpecGivesTheSecondJobAnotherName(t *testing.T) {
	cfg := pinnedConfig(t)
	_, data, job := waitOf(t, cfg, "ch-1", "a", nil)
	seen := map[string]string{nameOf(job): "the first"}
	for what, set := range map[string]func(*Config){
		"image":       func(c *Config) { c.WaitImage = "ghcr.io/jfillman/clearance-wait:next" },
		"core URL":    func(c *Config) { c.CoreURL = "http://other.test" },
		"status URL":  func(c *Config) { c.StatusURL = "http://status.test" },
		"timeout":     func(c *Config) { c.WaitTimeout = 2 * time.Hour },
		"CA":          func(c *Config) { c.WaitCAConfigMap = "ca" },
		"host alias":  func(c *Config) { c.WaitHost = "10.0.0.1=core.test" },
		"IDs":         func(c *Config) { c.PodIDs = PodIDsPlatform },
		"thumbprints": func(c *Config) { c.Trust = trust.Trust{} },
	} {
		_, otherData, other := waitOf(t, cfg, "ch-1", "a", set)
		if was, ok := seen[nameOf(other)]; ok {
			t.Errorf("%s: the name of %s", what, was)
		}
		seen[nameOf(other)] = what
		if nameOf(otherData) != nameOf(data) {
			t.Errorf("%s: the ConfigMap has another name", what)
		}
	}
}

func TestTheSecondJobFollowsTheProductDomain(t *testing.T) {
	cfg := pinnedConfig(t)
	const old, nu = "clearance.hangar.io/", "clearance.example/"
	for step, prefixes := range map[string][]string{"1": {old}, "2": {nu, old}, "3": {nu}} {
		m, err := product.NewMigration("clearance.example", step)
		if err != nil {
			t.Fatal(err)
		}
		_, data, job := waitOf(t, cfg, "ch-1", "a", func(c *Config) { c.Product = m })
		for _, o := range []map[string]any{data, job} {
			a, own := ann(o), 3 // the wave and the two that keep it out of the Application's state
			if o["kind"] == "Job" {
				own++
			}
			if len(a) != own+3*len(prefixes) {
				t.Errorf("step %s: %v", step, a)
			}
			for _, p := range prefixes {
				if a[p+"wait-tree"] != strings.Repeat("a", 64) || a[p+"change"] != "ch-1" || a[p+"injected"] == nil ||
					o["metadata"].(map[string]any)["labels"].(map[string]any)[p+"injected"] != "wait" {
					t.Errorf("step %s: %v lacks %s", step, o["metadata"], p)
				}
			}
		}
	}
}

func TestTheSettingLeavesTheHookAlone(t *testing.T) {
	on, off := heldRender(t, nil), heldRender(t, func(e *env) { e.cfg.WaitSyncJob = false })
	if !reflect.DeepEqual(on[:len(on)-2], off) {
		t.Errorf("off is not the render without its last two objects:\n%v", off)
	}
}

func TestParseSyncJob(t *testing.T) {
	for v, want := range map[string]bool{"": true, "on": true, " off ": false, "off": false} {
		if got, err := ParseSyncJob(v); err != nil || got != want {
			t.Errorf("%q: %v %v", v, got, err)
		}
	}
	for _, v := range []string{"false", "Off", "0", "no"} {
		if _, err := ParseSyncJob(v); err == nil || !strings.Contains(err.Error(), SyncJobEnv) {
			t.Errorf("%q accepted: %v", v, err)
		}
	}
}

func TestDoctorSaysWhatTheSecondJobNeeds(t *testing.T) {
	for v, want := range map[string]struct{ name, level, text string }{
		"":    {"wait-job", levelOK, "must be version " + syncJobAgentChart},
		"off": {"wait-job", levelWarn, "does not wait for the approval"},
		"no":  {"setting", levelFail, SyncJobEnv},
	} {
		f := newDoctorFixture(t)
		f.env[SyncJobEnv] = v
		cs, _, _ := f.run(t)
		doctorWant(t, cs, want.name, want.level, want.text)
	}
}
