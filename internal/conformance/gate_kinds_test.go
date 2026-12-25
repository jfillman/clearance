package conformance

// SDK-17: the gate role for a kind of a pack. The examples' full runs are cmd/clearance's TestGateExamplesConformance;
// these are the parts a run's outcome alone does not show.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
	"github.com/jfillman/clearance/internal/kinds/packs"
)

const helmKind = "com.example.helm-release"

// helmPack is the Helm example's pack, changed by edit, signed with a throwaway key.
func helmPack(t *testing.T, edit func(map[string]any)) packs.Config {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "gates", "helm", "pack.json"))
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc)
		if raw, err = json.Marshal(doc); err != nil {
			t.Fatal(err)
		}
	}
	key := kindstest.NewKey(t)
	dir := t.TempDir()
	path := kindstest.WritePack(t, dir, "helm.json", raw, key.Sign(t, raw))
	signers, err := kinds.ParseSigners(`[{"publicKeyFile": ` + strconv.Quote(kindstest.Write(t, dir, "signer.pem", key.PEM)) + `}]`)
	if err != nil {
		t.Fatal(err)
	}
	return packs.Config{Entries: []string{path}, Signers: signers}
}

func fixturesOf(t *testing.T, cfg packs.Config) *Assertion {
	t.Helper()
	opt := Options{Role: RoleGate, Kind: helmKind, KindPacks: cfg}
	opt.defaults()
	k, err := loadPackKind(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{opt: opt, kind: k, rep: &Report{Role: RoleGate}}
	h.gateFixtures()
	a := h.rep.Get("gate.kind-fixtures")
	if a == nil || a.Level != L1 {
		t.Fatalf("%+v", a)
	}
	return a
}

// TestPackKindFixtures (SDK-17 Done when 2): gate.kind-fixtures runs the fixture tests of the pack the run loads
// (signature, then kinds.ParsePack): the example's pass; a pack one of whose fixtures expects another tier fails the
// assertion, an L1 one, so the gate reaches no level.
func TestPackKindFixtures(t *testing.T) {
	if a := fixturesOf(t, helmPack(t, nil)); !a.Pass || !strings.Contains(a.Detail, "4 fixture tests, 0 failed") {
		t.Fatalf("the example's pack: %+v", a)
	}
	broken := helmPack(t, func(doc map[string]any) {
		for _, x := range doc["tests"].([]any) {
			tc := x.(map[string]any)
			if tc["name"] == "a ConfigMap alone is tier 1" {
				tc["expect"] = map[string]any{"tier": 2}
			}
		}
	})
	a := fixturesOf(t, broken)
	if a.Pass || !strings.Contains(a.Detail, "1 failed") || !strings.Contains(a.Detail, "a ConfigMap alone is tier 1") {
		t.Fatalf("a failing fixture: %+v", a)
	}
	// Every other assertion passing, the gate still reaches no level.
	var as []Assertion
	for id := range GateLevels {
		as = append(as, Assertion{ID: id, Pass: id != a.ID})
	}
	if got := reached(as); got != "" {
		t.Fatalf("reached %q", got)
	}
}

// TestPackKindOptions: a kind no pack of the run has is a usage error, as is a pack kind with no pack at all; a
// described gate is not a gate of a built-in kind; a pack kind needs the described flow.
func TestPackKindOptions(t *testing.T) {
	for _, opt := range []Options{
		{Provider: "http://127.0.0.1:1", Role: RoleGate, Kind: helmKind},
		{Provider: "http://127.0.0.1:1", Role: RoleGate, Kind: "com.example.other", KindPacks: helmPack(t, nil)},
	} {
		if _, err := Run(context.Background(), opt); err == nil {
			t.Errorf("%s: no error", opt.Kind)
		}
	}
	for _, c := range []struct {
		info Info
		kind string
		ok   bool
	}{
		{Info{Flow: FlowDescribed}, helmKind, true},
		{Info{Flow: FlowDescribed, Kinds: []string{helmKind}}, helmKind, true},
		{Info{Flow: FlowDescribed, Kinds: []string{"com.example.other"}}, helmKind, false},
		{Info{Flow: FlowDescribed}, "manifest-tree", false},
		{Info{}, helmKind, false},
		{Info{Flow: FlowTerraformPlan}, helmKind, false},
	} {
		if err := checkGateInfo(c.info, c.kind); (err == nil) != c.ok {
			t.Errorf("%+v %s: %v", c.info, c.kind, err)
		}
	}
}

// TestKindRegistration: the harness's own registration of a pack kind is the pack's fixture of that tier, on the
// change's target and commit, its root recomputed; a tier no fixture expects is an error the assertion reports.
func TestKindRegistration(t *testing.T) {
	opt := Options{Role: RoleGate, Kind: helmKind, KindPacks: helmPack(t, nil)}
	opt.defaults()
	k, err := loadPackKind(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{opt: opt, kind: k, info: Info{Name: "helm-ci", Version: "1", Flow: FlowDescribed}}
	c := h.changeAt("gt-x", 7, 3)
	if c.regErr != nil || c.regID == "" || c.changeID != "" {
		t.Fatalf("%+v", c)
	}
	req, err := parseChange(c.reg)
	if err != nil || req.ID() != c.regID {
		t.Fatalf("%v %s", err, c.regID)
	}
	d := req.Description
	if d.Subject.Kind != helmKind || d.Target.Scope != changeCluster || d.Source.Commit != c.head || d.Source.PR != 7 ||
		d.DescribedBy.Provider != "helm-ci" || len(d.Items) != 1 || d.Items[0].Type != "Secret" {
		t.Fatalf("%+v", d)
	}
	if computed, err := d.VerifyRoot(); err != nil || !computed {
		t.Fatalf("root: %v", err)
	}
	ev, err := k.Evaluate(d)
	if err != nil || ev.Tier != 3 {
		t.Fatalf("tier %v %v", ev, err)
	}
	var body map[string]any
	if err := json.Unmarshal(c.body, &body); err != nil || body["tier"] != float64(3) {
		t.Fatalf("the provider's change: %s", c.body)
	}
	// Tier 0: the kind has none, so a change meant to clear by policy comes to 1.
	if c := h.changeAt("gt-y", 8, 0); c.regErr != nil || !strings.Contains(string(c.body), `"tier":1`) {
		t.Fatalf("%+v", c)
	}
	h.kind.Tests = nil
	if c := h.changeAt("gt-z", 9, 2); c.regErr == nil {
		t.Fatal("no fixture of tier 2, no error")
	}
}

// TestTierZero: a pack kind has a tier 0 when an item rule gives one, written in CEL or as a row of the rule table.
func TestTierZero(t *testing.T) {
	none := func(map[string]any) {}
	rule := func(m map[string]any) {
		m["itemRules"] = append(m["itemRules"].([]any), map[string]any{"name": "helm:config", "types": []any{"ConfigMap"}, "when": "true", "tier": 0})
	}
	row := func(m map[string]any) {
		m["rows"] = []any{map[string]any{"name": "helm:config", "when": map[string]any{"type": []any{"ConfigMap"}}, "tier": 0}}
	}
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		want bool
	}{{"no tier 0", none, false}, {"an item rule", rule, true}, {"a row", row, true}} {
		opt := Options{Role: RoleGate, Kind: helmKind, KindPacks: helmPack(t, c.edit)}
		opt.defaults()
		k, err := loadPackKind(context.Background(), opt)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := (&harness{opt: opt, kind: k}).tierZero(); got != c.want {
			t.Errorf("%s: tierZero %v", c.name, got)
		}
	}
	if (&harness{}).tierZero() {
		t.Error("a built-in kind's run has no pack kind")
	}
}

// packHarness is a gate-role harness of the Helm example's kind, its pack changed by edit.
func packHarness(t *testing.T, edit func(map[string]any)) *harness {
	t.Helper()
	opt := Options{Role: RoleGate, Kind: helmKind, KindPacks: helmPack(t, edit)}
	opt.defaults()
	k, err := loadPackKind(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	return &harness{opt: opt, kind: k, info: Info{Name: "helm-ci", Version: "1", Flow: FlowDescribed}, rep: &Report{Role: RoleGate},
		proxy: &coreProxy{regs: map[string][]json.RawMessage{}}}
}

// TestTierZeroOfARow: a tier 0 rule written as a row is one: the harness asks for a tier 0 change and does not say
// the kind has none.
func TestTierZeroOfARow(t *testing.T) {
	if packHarness(t, nil).tierZero() {
		t.Fatal("the example's kind has no rule of tier 0")
	}
	h := packHarness(t, func(doc map[string]any) {
		doc["rows"] = []any{map[string]any{"name": "zero:row", "when": map[string]any{"type": []any{"NeverUsed"}}, "tier": 0,
			"reason": "a row of tier 0"}}
		doc["itemRules"], doc["tests"] = []any{}, []any{} // only rows
	})
	if !h.tierZero() || h.describedTier(0) != 0 {
		t.Fatalf("tier 0 %v, a change of tier 0 is asked for at %d", h.tierZero(), h.describedTier(0))
	}
}

// TestKindRegistrationKeepsTheBase: the fixture's source.base reaches the core, which a kind's check may read.
func TestKindRegistrationKeepsTheBase(t *testing.T) {
	base := strings.Repeat("b", 40)
	h := packHarness(t, func(doc map[string]any) {
		for _, x := range doc["tests"].([]any) {
			d := x.(map[string]any)["description"].(map[string]any)
			src, _ := d["source"].(map[string]any)
			if src == nil {
				src = map[string]any{"repo": "example/app", "commit": strings.Repeat("a", 40)}
				d["source"] = src
			}
			src["base"] = base
		}
	})
	c := h.changeAt("gt-base", 7, 3)
	req, err := parseChange(c.reg)
	if c.regErr != nil || err != nil {
		t.Fatal(c.regErr, err)
	}
	if s := req.Description.Source; s.Base != base || s.Repo != changeRepo || s.Commit != c.head || s.PR != 7 {
		t.Fatalf("%+v", s)
	}
}

// TestKindRegistrationTheKindRefuses: a kind whose check wants its fixtures' own repository refuses the harness's; the
// run says so, and does not leave the gate to fail for it.
func TestKindRegistrationTheKindRefuses(t *testing.T) {
	h := packHarness(t, func(doc map[string]any) {
		doc["consistency"] = []any{map[string]any{"name": "x:repo", "expr": `change.source.repo != "` + changeRepo + `"`, "message": "another repository"}}
	})
	if c := h.changeAt("gt-refused", 7, 3); c.regErr == nil || !strings.Contains(c.regErr.Error(), "another repository") {
		t.Fatalf("%v", c.regErr)
	}
}

// TestAnotherKindRegistered: a gate that registers a change of another kind, or of another version of this one, fails
// gate.describe-deterministic: the report names the kind under test.
func TestAnotherKindRegistered(t *testing.T) {
	h := packHarness(t, nil)
	c := h.changeAt("gt-kind", 7, 3)
	put := func(edit func(subject map[string]any)) {
		var body map[string]any
		if err := json.Unmarshal(c.reg, &body); err != nil {
			t.Fatal(err)
		}
		if edit != nil {
			edit(body["description"].(map[string]any)["subject"].(map[string]any))
		}
		raw := mustRaw(body)
		if _, err := parseChange(raw); err != nil {
			t.Fatal(err)
		}
		h.proxy.regs["x"] = append(h.proxy.regs["x"], raw)
	}
	check := func(pass bool, want string) {
		t.Helper()
		h.rep.Assertions = []Assertion{{ID: "gate.describe-deterministic", Pass: true}}
		h.gateRegisteredKind()
		if a := h.rep.Assertions[0]; a.Pass != pass || !strings.Contains(a.Detail, want) {
			t.Fatalf("%+v, want %v %q", a, pass, want)
		}
	}
	put(nil)
	check(true, "")
	put(func(s map[string]any) { s["version"] = h.kind.Version + 1 })
	check(false, helmKind+" version "+strconv.Itoa(h.kind.Version+1))
	h.proxy.regs = map[string][]json.RawMessage{}
	put(func(s map[string]any) { s["kind"] = "com.example.other" })
	check(false, "com.example.other version")
}

// TestLearnFirstRegistration: a gate that describes the same commit again with another root (its bound files changed
// under it, as in gate.changed-digest-refused and gate.outcome-mismatch) registers a second change for the head; the
// harness keeps the change it handed the gate, the first one registered.
func TestLearnFirstRegistration(t *testing.T) {
	opt := Options{Role: RoleGate, Kind: helmKind, KindPacks: helmPack(t, nil)}
	opt.defaults()
	k, err := loadPackKind(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{opt: opt, kind: k, info: Info{Name: "helm-ci", Version: "1", Flow: FlowDescribed}}
	h.proxy = &coreProxy{next: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		regs: map[string][]json.RawMessage{}, replay: map[string]string{}, dropAfter: map[string]bool{},
		heads: map[string]string{}}
	first := h.changeAt("gt-redescribed", 13, 2)
	again := h.changeAt("gt-redescribed", 13, 3) // the same commit, described again: other items, another root
	if first.head != again.head || first.regID == again.regID || first.regErr != nil || again.regErr != nil {
		t.Fatalf("%s %s %v %v", first.regID, again.regID, first.regErr, again.regErr)
	}
	for _, body := range []json.RawMessage{first.reg, again.reg} {
		r := httptest.NewRequest(http.MethodPost, "/v1/clearances", bytes.NewReader(body))
		h.proxy.register(httptest.NewRecorder(), r, body)
	}
	if got := h.learnedID(first, Status{ChangeID: again.regID}); got != first.regID {
		t.Fatalf("learned %s, want the first registration %s (the second is %s)", got, first.regID, again.regID)
	}
	if got := len(h.proxy.registrations(again.regID)); got != 1 {
		t.Fatalf("%d registrations of the second change", got)
	}
	// Nothing registered for a head: the provider's status names the change.
	if got := h.learnedID(h.changeAt("gt-unseen", 14, 2), Status{ChangeID: "ch-0123456789abcdef"}); got != "ch-0123456789abcdef" {
		t.Fatalf("learned %q", got)
	}
}

// TestPackKindUntrusted: the run loads a pack only as the core does. An unsigned pack, or one signed by a key the
// run's signers do not list, is a run that cannot start.
func TestPackKindUntrusted(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "gates", "helm", "pack.json"))
	if err != nil {
		t.Fatal(err)
	}
	listed, other := kindstest.NewKey(t), kindstest.NewKey(t)
	dir := t.TempDir()
	signers, err := kinds.ParseSigners(`[{"publicKeyFile": ` + strconv.Quote(kindstest.Write(t, dir, "signer.pem", listed.PEM)) + `}]`)
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"unsigned":           kindstest.WritePack(t, t.TempDir(), "helm.json", raw, nil),
		"an unlisted signer": kindstest.WritePack(t, t.TempDir(), "helm.json", raw, other.Sign(t, raw)),
		"a pack changed after it was signed": kindstest.WritePack(t, t.TempDir(), "helm.json",
			[]byte(strings.Replace(string(raw), `"defaultTier": 1`, `"defaultTier": 2`, 1)), listed.Sign(t, raw)),
	} {
		cfg := packs.Config{Entries: []string{path}, Signers: signers}
		rep, err := Run(context.Background(), Options{Provider: "http://127.0.0.1:1", Role: RoleGate, Kind: helmKind, KindPacks: cfg})
		if err == nil || rep != nil || !strings.Contains(err.Error(), "the kind packs") {
			t.Errorf("%s: %v %v", name, rep, err)
		}
	}
}
