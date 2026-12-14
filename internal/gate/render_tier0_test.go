package gate_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
)

// emptyTree is sha256 of nothing: the digest of a render with no objects.
const emptyTree = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// withChecks is change()'s checks (ci pass, provenance not-agent, admission pass) with render set to v, or without
// render when v is "".
func withChecks(render string) map[string]any {
	c := map[string]any{"ci": "pass", "provenance": "not-agent", "admission": "pass"}
	if render != "" {
		c["render"] = render
	}
	return c
}

func hasReason(c gate.Classification, rule string, tier int) bool {
	return slices.ContainsFunc(c.Reasons, func(r gate.Reason) bool { return r.Rule == rule && r.Tier == tier })
}

// A manifest-tree change with nothing to tier clears at tier 0 only when its render is ok: a render that failed, errored,
// is unknown or was not sent cannot be told from one that rendered to nothing, so it holds at tier 2 (checks:render).
// An empty-tree digest is unbound, tier 1 for a manifest tree: it clears only when every tier-1 check is ok. A
// terraform-plan subject and a definition release have no rendered tree and are tiered as before.
func TestAManifestTreeClearsAtTierZeroOnlyWhenItsRenderIsOK(t *testing.T) {
	pol := baseline
	cases := []struct {
		name     string
		body     map[string]any
		decision string
		tier     int
		reason   string // a reason the classification must have, "rule@tier"; "" for none
	}{
		{"no objects, render failed", change(map[string]any{"checks": withChecks("failed")}), "hold", 2, "checks:render"},
		{"no objects, render error", change(map[string]any{"checks": withChecks("error")}), "hold", 2, "checks:render"},
		{"no objects, render unknown", change(map[string]any{"checks": withChecks("unknown")}), "hold", 2, "checks:render"},
		{"no objects, render missing", change(map[string]any{"checks": withChecks("")}), "hold", 2, "checks:render"},
		{"no objects, no checks at all", change(map[string]any{"checks": nil}), "hold", 2, "checks:render"},
		{"no objects, render ok", change(nil), "clear", 0, ""},
		{"a non-runtime path, render missing", change(map[string]any{"paths": strs([]string{"docs/x.md"}), "checks": withChecks("")}), "hold", 2, "checks:render"},
		{"a non-runtime path, render ok", change(map[string]any{"paths": strs([]string{"docs/x.md"})}), "clear", 0, ""},
		{"the empty-tree digest, every check ok", change(map[string]any{"treeDigest": emptyTree}), "clear", 1, "tree:unbound"},
		{"the empty-tree digest, render missing", change(map[string]any{"treeDigest": emptyTree, "checks": withChecks("")}), "hold", 2, "checks:render"},
		{"the empty-tree digest, ci failed", change(map[string]any{"treeDigest": emptyTree, "checks": map[string]any{"ci": "fail",
			"provenance": "not-agent", "render": "ok"}}), "hold", 2, "checks:ci"},
		{"a terraform plan with no changes, no render", tfChange(plan(nil, res("aws_vpc.lab", "aws_vpc", noop)), nil), "clear", 1, ""},
		{"a definition release, empty-tree digest, no objects, no render", release(defDoc(t), defDoc(t),
			map[string]any{"treeDigest": emptyTree, "objects": []any{}}), "clear", 0, "tree:unbound"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := mustClassify(t, tc.body, pol)
			if c.Decision != tc.decision || c.Tier != tc.tier {
				t.Fatalf("%s tier %d, want %s tier %d: %+v", c.Decision, c.Tier, tc.decision, tc.tier, c.Reasons)
			}
			switch tc.reason {
			case "":
			case "tree:unbound":
				want := 1
				if tc.decision == "clear" && tc.tier == 0 {
					want = 0 // a definition's unbound tree stays tier 0
				}
				if !hasReason(c, "tree:unbound", want) {
					t.Fatalf("no tree:unbound at tier %d: %+v", want, c.Reasons)
				}
			default:
				if !hasReason(c, tc.reason, 2) {
					t.Fatalf("no %s at tier 2: %+v", tc.reason, c.Reasons)
				}
			}
		})
	}
}

// The repro cases of clearance#394, through Service.Register: the standard change with no objects and render failed,
// error, unknown or absent held; the empty-tree digest with render ok in flag mode cleared at tier 1, not 0.
func TestIssue394RenderReproCases(t *testing.T) {
	for _, v := range []string{"failed", "error", "unknown", ""} {
		f := newGate(t)
		out := f.register(t, "ci", change(map[string]any{"objects": []any{}, "checks": withChecks(v)}))
		if out.State != gate.StateHolding || out.Tier != 2 ||
			!slices.ContainsFunc(out.Reasons, func(r gate.Reason) bool { return r.Rule == "checks:render" && r.Tier == 2 }) {
			t.Fatalf("render %q: %s tier %d %+v", v, out.State, out.Tier, out.Reasons)
		}
	}
	f := newGate(t)
	f.svc.Config.UnboundTree = gate.UnboundFlag
	out := f.register(t, "ci", change(map[string]any{"objects": []any{}, "treeDigest": emptyTree}))
	if out.State != gate.StateCleared || out.Tier != 1 || !slices.Contains(out.Subject.Flags, gate.FlagUnboundTree) {
		t.Fatalf("empty tree: %s tier %d %+v", out.State, out.Tier, out.Reasons)
	}
}

// A held change's requirement names its outside groups as a JSON list, never null, also when the policy has none (the
// published schema and the Python client read a list): a hold on a core with no outside groups set is now a common case.
func TestAHoldWithNoOutsideGroupsListsNone(t *testing.T) {
	pol := baseline
	pol.OutsideGroups = []string{}
	c := mustClassify(t, change(map[string]any{"checks": withChecks("")}), pol)
	if c.Requirement == nil || c.Requirement.OutsideGroups == nil {
		t.Fatalf("%+v", c.Requirement)
	}
	raw, err := json.Marshal(c.Requirement)
	if err != nil || !strings.Contains(string(raw), `"outsideGroups":[]`) {
		t.Fatal(string(raw), err)
	}
}
