package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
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

func TestAHeldRenderAlsoHasAWaitJobThatIsNoHook(t *testing.T) {
	objs := heldRender(t, nil)
	hook, job := objs[len(objs)-2], objs[len(objs)-1]
	if !reflect.DeepEqual(hook["spec"], job["spec"]) {
		t.Errorf("the two Jobs do not run the same:\n%v\n%v", hook["spec"], job["spec"])
	}
	md := job["metadata"].(map[string]any)
	if md["name"] != waitname.ForSync("gate-api", "prod", "hangar-prod") || md["namespace"] != "app-gate-api-prod" {
		t.Errorf("%v/%v", md["namespace"], md["name"])
	}
	tree, _ := ann(objs[0])[AnnTree].(string)
	if tree == "" {
		t.Fatal("no tree stamp to compare with")
	}
	// All of them: the agent reads <prefix>/tree of a live object as what was deployed, so the Job must not carry it.
	want := map[string]any{
		"argocd.argoproj.io/sync-wave":          "-1000000000",
		"argocd.argoproj.io/sync-options":       "Force=true,Replace=true",
		"argocd.argoproj.io/compare-options":    "IgnoreExtraneous",
		"argocd.argoproj.io/ignore-healthcheck": "true",
		"clearance.hangar.io/change":            "ch-held",
		"clearance.hangar.io/injected":          "Sync wait: clearance awaiting approval",
		"clearance.hangar.io/wait-tree":         strings.TrimPrefix(tree, "sha256:"),
	}
	if !reflect.DeepEqual(ann(job), want) {
		t.Errorf("annotations %v\nwant %v", ann(job), want)
	}
	if ann(hook)["argocd.argoproj.io/hook"] != "PreSync" || ann(hook)["clearance.hangar.io/wait-tree"] != nil {
		t.Errorf("the hook changed: %v", ann(hook))
	}
}

// The name is the same for another change and another tree, or the retry of a sync of chosen objects would not know the Job; the Job is
// another object all the same, or self-heal would take the finished one for it.
func TestTheSecondJobKeepsItsNameAndNamesItsTree(t *testing.T) {
	cfg := newEnv(t).cfg
	job := func(change, root string) map[string]any {
		t.Helper()
		jobs, err := waitJobsFor(cfg, change, "sha256:"+strings.Repeat(root, 64))
		if err != nil || len(jobs) != 2 {
			t.Fatalf("%d Jobs, %v", len(jobs), err)
		}
		return jobs[1]
	}
	was := job("ch-1", "a")
	for what, now := range map[string]map[string]any{"another change": job("ch-2", "a"), "another tree of the same change": job("ch-1", "b")} {
		if was["metadata"].(map[string]any)["name"] != now["metadata"].(map[string]any)["name"] {
			t.Errorf("%s: another name", what)
		}
		if reflect.DeepEqual(was, now) {
			t.Errorf("%s: the same Job", what)
		}
	}
	if !reflect.DeepEqual(was, job("ch-1", "a")) {
		t.Error("the same change and tree: another Job")
	}
}

func TestTheSecondJobFollowsTheProductDomain(t *testing.T) {
	const old, nu = "clearance.hangar.io/", "clearance.example/"
	for step, prefixes := range map[string][]string{"1": {old}, "2": {nu, old}, "3": {nu}} {
		m, err := product.NewMigration("clearance.example", step)
		if err != nil {
			t.Fatal(err)
		}
		cfg := newEnv(t).cfg
		cfg.Product = m
		jobs, err := waitJobsFor(cfg, "ch-1", strings.Repeat("a", 64))
		if err != nil || len(jobs) != 2 {
			t.Fatalf("%d Jobs, %v", len(jobs), err)
		}
		a := ann(jobs[1])
		if len(a) != 4+3*len(prefixes) {
			t.Errorf("step %s: %v", step, a)
		}
		for _, p := range prefixes {
			if a[p+"wait-tree"] != strings.Repeat("a", 64) || a[p+"change"] != "ch-1" || a[p+"injected"] == nil {
				t.Errorf("step %s: %v lacks %s", step, a, p)
			}
		}
	}
}

func TestTheSettingLeavesTheHookAlone(t *testing.T) {
	on, off := heldRender(t, nil), heldRender(t, func(e *env) { e.cfg.WaitSyncJob = false })
	if !reflect.DeepEqual(on[:len(on)-1], off) {
		t.Errorf("off is not the render without its last object:\n%v", off)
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
