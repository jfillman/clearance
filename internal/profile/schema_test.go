package profile_test

// The agent-definition schema is Clearance's (schemas/agent-definition.schema.json). It reads the profile sections the
// core uses and passes any other profile section through unread (RawProfile), so a platform's own sections (here the
// lab's profile.glidepath and profile.airframe) validate as they did when the core embedded the platform's stricter
// schema. These tests hold that: every definition the stricter schema accepted still parses to the same definition
// and tiers the same, and a section that is not an object is refused.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/internal/definitions/deftest"
	"github.com/jfillman/clearance/internal/profile"
	"github.com/jfillman/clearance/internal/review"
	"github.com/jfillman/clearance/internal/vocab"
)

// fixtures are every definition fixture: the shipped ones and this package's, whose profile carries a platform's own
// sections (glidepath and airframe, with every field the stricter schema allowed in them).
func fixtures(t *testing.T) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, dir := range []string{agents, "testdata/agents"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			d, err := profile.DecodeYAML(raw)
			if err != nil {
				t.Fatal(err)
			}
			out[strings.TrimSuffix(filepath.Base(f), ".yaml")] = d
		}
	}
	if len(out) < 6 {
		t.Fatalf("found %d fixtures", len(out))
	}
	return out
}

// stricter is the platform's own schema as the core embedded it before (testdata), whose profile was closed.
func stricter(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := os.ReadFile("testdata/stricter-agent-definition.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("https://example.com/agent-definition.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("https://example.com/agent-definition.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func clone(t *testing.T, d map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// summary is what the core reads of a parsed definition.
func summary(d profile.AgentDefinition) string {
	keys := make([]string, 0, len(d.RawProfile))
	for k := range d.RawProfile {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return fmt.Sprintf("kind=%s identity=%s/%s ceiling=T%d tools=%v models=%v network=%s compute=%s repos=%v apis=%v "+
		"denyPaths=+%v fieldAllow=%v fieldDeny=+%v runsIn=%s triggers=%d owner=%q profile=%v",
		d.Kind, d.IdentityType, d.ServiceAccount, d.Limits.TierCeiling, d.Limits.Tools, d.Limits.Models,
		d.Limits.Network.Label(), d.Limits.Compute, d.ReposAllow, d.APIAllow,
		d.DenyPaths[len(profile.BaselineDenyPaths()):], d.FieldAllow, d.FieldDeny[len(profile.BaselineDenyFields()):],
		d.RunsIn(), len(d.Triggers), d.Owner, keys)
}

// tiers are the review tiers of: adding the agent, an unchanged release, and widening each profile section's apps the
// vocabulary scopes an agent by.
func tiers(t *testing.T, d map[string]any) string {
	t.Helper()
	reg := deftest.Tools()
	add, _ := review.Classify(nil, d, reg)
	same, _ := review.Classify(d, clone(t, d), reg)
	out := fmt.Sprintf("add=T%d same=T%d", add, same)
	for _, s := range vocab.Get().ProfileSections {
		w := clone(t, d)
		p := w["profile"].(map[string]any)
		sec, _ := p[s].(map[string]any)
		if sec == nil {
			sec = map[string]any{}
		}
		sec["apps"] = append(append([]any{}, list(sec["apps"])...), "another-app")
		p[s] = sec
		wt, _ := review.Classify(d, w, reg)
		out += fmt.Sprintf(" widen-%s=T%d", s, wt)
	}
	var problems []string
	for _, p := range review.Validate(d, reg, profile.Parser(), review.Options{}) {
		problems = append(problems, p.Rule)
	}
	return out + fmt.Sprintf(" problems=%v", problems)
}

func list(v any) []any { l, _ := v.([]any); return l }

// The parse and the tier of every existing definition, recorded from the core while it embedded the stricter schema.
var unchanged = map[string]struct{ parsed, tiers string }{
	"coding-agent": {
		"kind=task identity=delegated/ ceiling=T1 tools=[argo.app.get argo.sync.lower catalog.read glidepath.run.cancel glidepath.run.rerun human.request human.request.get logs.query metrics.query repo.pr.open repo.pr.open_upper run.close run.spawn xr.request] models=[claude-sonnet-5] network=clearance+model compute=small repos=[jfillman/*] apis=[] denyPaths=+[] fieldAllow=[] fieldDeny=+[] runsIn=cluster triggers=1 owner=\"\" profile=[compute glidepath limits models network repos tierCeiling tools]",
		"add=T3 same=T0 widen-glidepath=T3 widen-airframe=T3 problems=[DF-TOOL DF-TOOL]"},
	"nightly-reviewer": {
		"kind=scheduled identity=workload/autopilot-runs/nightly-reviewer ceiling=T0 tools=[argo.app.get catalog.read metrics.query] models=[claude-sonnet-5] network=clearance+model compute=small repos=[] apis=[] denyPaths=+[] fieldAllow=[] fieldDeny=+[] runsIn=cluster triggers=1 owner=\"\" profile=[compute limits models network tierCeiling tools]",
		"add=T2 same=T0 widen-glidepath=T3 widen-airframe=T3 problems=[]"},
	"orchestrator": {
		"kind=team identity=delegated/ ceiling=T1 tools=[argo.app.get catalog.read human.request human.request.get run.close run.spawn] models=[claude-sonnet-5] network=clearance+model compute=small repos=[] apis=[] denyPaths=+[] fieldAllow=[] fieldDeny=+[] runsIn=cluster triggers=1 owner=\"group:default/platform\" profile=[compute limits models network tierCeiling tools]",
		"add=T3 same=T0 widen-glidepath=T3 widen-airframe=T3 problems=[]"},
	"platform-agent": {
		"kind=event identity=workload/autopilot-runs/platform-agent ceiling=T1 tools=[catalog.read glidepath.run.get glidepath.runs.list repo.pr.open] models=[claude-sonnet-5] network=clearance+model compute=medium repos=[jfillman/example-app] apis=[example-api] denyPaths=+[secrets/**] fieldAllow=[/env] fieldDeny=+[/image] runsIn=cluster triggers=1 owner=\"group:default/platform\" profile=[airframe apis compute glidepath limits models network repos tierCeiling tools]",
		"add=T3 same=T0 widen-glidepath=T3 widen-airframe=T3 problems=[]"},
	"researcher": {
		"kind=task identity=delegated/ ceiling=T0 tools=[argo.app.get catalog.read logs.query metrics.query] models=[claude-sonnet-5] network=clearance+model compute=small repos=[] apis=[] denyPaths=+[] fieldAllow=[] fieldDeny=+[] runsIn=cluster triggers=1 owner=\"\" profile=[compute limits models network tierCeiling tools]",
		"add=T2 same=T0 widen-glidepath=T3 widen-airframe=T3 problems=[]"},
	"triage-agent": {
		"kind=event identity=workload/holmesgpt/holmes ceiling=T1 tools=[argo.app.get catalog.read human.request human.request.get logs.query metrics.query repo.pr.open] models=[claude-sonnet-5] network=clearance+model compute=small repos=[jfillman/*] apis=[] denyPaths=+[] fieldAllow=[] fieldDeny=+[] runsIn=cluster triggers=1 owner=\"\" profile=[compute limits models network repos tierCeiling tools]",
		"add=T3 same=T0 widen-glidepath=T3 widen-airframe=T3 problems=[DF-IDENTITY]"},
}

func TestEveryExistingDefinitionParsesAndTiersAsBefore(t *testing.T) {
	old := stricter(t)
	fx := fixtures(t)
	names := make([]string, 0, len(fx))
	for n := range fx {
		names = append(names, n)
	}
	sort.Strings(names)
	if !slices.Equal(names, []string{"coding-agent", "nightly-reviewer", "orchestrator", "platform-agent", "researcher", "triage-agent"}) {
		t.Fatalf("fixtures %v: record each new one in unchanged", names)
	}
	for _, n := range names {
		d := fx[n]
		if err := old.Validate(clone(t, d)); err != nil {
			t.Fatalf("%s: the stricter schema refuses it, so it says nothing about compatibility: %v", n, err)
		}
		got, err := profile.Parse(d)
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		want := unchanged[n]
		if s := summary(got); s != want.parsed {
			t.Errorf("%s parses differently:\n got %s\nwant %s", n, s, want.parsed)
		}
		if s := tiers(t, d); s != want.tiers {
			t.Errorf("%s tiers differently:\n got %s\nwant %s", n, s, want.tiers)
		}
	}
}

// A profile key the schema does not name is a platform's own section: an object passes, and the core hands it on
// unread in RawProfile; anything else is refused.
func TestAProfileSectionTheSchemaDoesNotNameMustBeAnObject(t *testing.T) {
	d := doc(t)
	section := map[string]any{"apps": []any{"example-app"}, "anything": map[string]any{"nested": true}}
	prof(d)["example-platform"] = section
	got, err := profile.Parse(d)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.RawProfile["example-platform"], section) {
		t.Fatalf("RawProfile[example-platform] = %v", got.RawProfile["example-platform"])
	}
	for _, v := range []any{"example-app", []any{"example-app"}, json.Number("1"), true, nil} {
		d := doc(t)
		prof(d)["example-platform"] = v
		_, err := profile.Parse(d)
		if err == nil || !strings.Contains(err.Error(), "profile/example-platform") {
			t.Errorf("profile.example-platform = %#v: err %v, want it refused", v, err)
		}
	}
}

// The sections the core reads stay closed: the open profile does not loosen them.
func TestTheSectionsTheCoreReadsStayClosed(t *testing.T) {
	for name, set := range map[string]func(p map[string]any){
		"repos":  func(p map[string]any) { p["repos"] = map[string]any{"allow": []any{"a/b"}, "other": true} },
		"limits": func(p map[string]any) { p["limits"].(map[string]any)["other"] = json.Number("1") },
		"apis":   func(p map[string]any) { p["apis"] = map[string]any{"allow": []any{"example-api"}, "other": true} },
		"tools":  func(p map[string]any) { p["tools"] = map[string]any{} },
		"tier":   func(p map[string]any) { p["tierCeiling"] = "T3" },
	} {
		d := doc(t)
		set(prof(d))
		if _, err := profile.Parse(d); err == nil {
			t.Errorf("%s: a malformed core section was accepted", name)
		}
	}
}
