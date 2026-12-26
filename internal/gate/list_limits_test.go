package gate_test

import (
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
)

func numbered(n int, format string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(format, i)
	}
	return out
}

// A full list of changed fields counts as not complete: the change is tier 3, whatever the listed fields are.
func TestAFullListOfFieldsCountsAsNotComplete(t *testing.T) {
	web := func(fields []string, images ...string) []any {
		return objs(obj("Deployment", "web", "changed", fields, images, "apps/v1"))
	}
	labels := numbered(gate.MaxFields, "/metadata/labels/k%03d")
	for _, c := range []struct {
		name    string
		objects []any
		tier    int
		rule    string
		classes []string
	}{
		{"labels, one below the limit", web(labels[1:]), 0, "metadata-only", []string{"none"}},
		{"labels, at the limit", web(labels), 3, gate.RuleFieldsFull, []string{"availability"}},
		{"images, one below the limit", web(numbered(gate.MaxFields-1, "/spec/template/spec/containers/%d/image")), 1, "image-bump", []string{"availability"}},
		{"images, at the limit", web(numbered(gate.MaxFields, "/spec/template/spec/containers/%d/image")), 3, gate.RuleFieldsFull, []string{"availability"}},
		{"a sensitive field in the list names itself", web(append(slices.Clone(labels[1:]), "/spec/template/spec/hostNetwork")), 3, "field:hostNetwork",
			[]string{"availability", "security-boundary"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newGate(t)
			got := f.register(t, "ci", change(map[string]any{"objects": c.objects}))
			if got.Tier != c.tier || len(got.Reasons) != 1 || got.Reasons[0].Rule != c.rule {
				t.Errorf("tier %d, reasons %v; want tier %d by %s", got.Tier, got.Reasons, c.tier, c.rule)
			}
			if held := got.State == gate.StateHolding; held != (c.tier == 3) {
				t.Errorf("state %s", got.State)
			}
			if cl := gate.OperationalClasses(got, gate.DefaultPolicy()); !reflect.DeepEqual(cl, c.classes) {
				t.Errorf("classes %v, want %v", cl, c.classes)
			}
		})
	}
}

func TestAFullListOfPathsCountsAsNotComplete(t *testing.T) {
	paths := numbered(gate.MaxPaths, "docs/%04d.md")
	for _, c := range []struct {
		name    string
		paths   []string
		tier    int
		classes []string
	}{
		{"one below the limit", paths[1:], 0, []string{"none"}},
		{"at the limit", paths, 3, []string{"availability"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newGate(t)
			got := f.register(t, "ci", change(map[string]any{"paths": strs(c.paths)}))
			cut := slices.ContainsFunc(got.Reasons, func(r gate.Reason) bool { return r.Rule == gate.RulePathsFull })
			if got.Tier != c.tier || cut != (c.tier == 3) {
				t.Errorf("tier %d, cut %v; want tier %d", got.Tier, cut, c.tier)
			}
			if cl := gate.OperationalClasses(got, gate.DefaultPolicy()); !reflect.DeepEqual(cl, c.classes) {
				t.Errorf("classes %v, want %v", cl, c.classes)
			}
		})
	}
}

// A holding change takes the tier of what it is registered with now, in both directions.
func TestAHoldingChangeWithAFullListIsTieredAgain(t *testing.T) {
	f := newGate(t)
	at := func(n int) map[string]any {
		return change(map[string]any{"objects": objs(obj("Deployment", "web", "changed", numbered(n, "/spec/template/spec/x%d"), nil, "apps/v1"))})
	}
	for _, c := range []struct{ fields, tier int }{{3, 2}, {gate.MaxFields, 3}, {3, 2}} {
		if got := f.register(t, "ci", at(c.fields)); got.State != gate.StateHolding || got.Tier != c.tier {
			t.Errorf("%d fields: %s, tier %d; want tier %d", c.fields, got.State, got.Tier, c.tier)
		}
	}
}

func TestAFullListOfFieldsUnderOtherRules(t *testing.T) {
	labels := numbered(gate.MaxFields, "/metadata/labels/k%03d")
	stamps := gate.DefaultPolicy()
	stamps.ReleaseStamps = labels
	web := func(fields []string) map[string]any {
		return map[string]any{"objects": objs(obj("Deployment", "web", "changed", fields, nil, "apps/v1"))}
	}
	agent := func(b map[string]any) map[string]any {
		b["proposer"], b["proposerKind"], b["agent"] = "autopilot-runs/release-proposer", "agent", "release-proposer"
		b["checks"] = map[string]any{"ci": "pass", "provenance": "confirmed", "render": "ok"}
		return b
	}
	with := func(b map[string]any, k string, v any) map[string]any { b[k] = v; return b }
	for _, c := range []struct {
		name string
		body map[string]any
		pol  gate.Policy
		tier int
		rule string
	}{
		{"release stamps, one below the limit", web(labels[1:]), stamps, 0, "release-stamp"},
		{"release stamps, at the limit", web(labels), stamps, 3, gate.RuleFieldsFull},
		{"an agent's, one below the limit", agent(web(labels[1:])), gate.DefaultPolicy(), 1, "provenance:agent"},
		{"an agent's, at the limit", agent(web(labels)), gate.DefaultPolicy(), 3, gate.RuleFieldsFull},
		{"a repository's rules for tier 2", with(web(labels), "policy", map[string]any{"tiers": map[string]any{"2": map[string]any{
			"kinds": strs([]string{"Deployment"}), "fields": strs([]string{"/metadata/labels"}), "paths": strs([]string{"**"})}}}),
			gate.DefaultPolicy(), 3, gate.RuleFieldsFull},
		{"a repository that adds the kind to tier 3", with(web(labels), "policy", map[string]any{"tiers": map[string]any{"3": map[string]any{
			"kinds": strs([]string{"Deployment"})}}}), gate.DefaultPolicy(), 3, "kind:Deployment"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cl := mustClassify(t, change(c.body), c.pol)
			if cl.Tier != c.tier || !has(ruleList(cl), c.rule) || (cl.Decision == "clear") != (c.tier < 2) {
				t.Errorf("tier %d, %s, %v; want tier %d by %s", cl.Tier, cl.Decision, ruleList(cl), c.tier, c.rule)
			}
		})
	}
}

// The files are read before the subject's own rules, so a full list of them holds a plan at tier 3 too.
func TestAFullListOfPathsHoldsAPlan(t *testing.T) {
	for n, tier := range map[int]int{gate.MaxPaths - 1: 1, gate.MaxPaths: 3} {
		body := tfChange(plan(nil, res("aws_vpc.main", "aws_vpc", update, "/tags/team")), map[string]any{"paths": strs(numbered(n, "docs/%04d.md"))})
		if cl := mustClassify(t, body, gate.DefaultPolicy()); cl.Tier != tier {
			t.Errorf("%d files: tier %d %v, want %d", n, cl.Tier, ruleList(cl), tier)
		}
	}
}
