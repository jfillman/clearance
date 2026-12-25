package gate_test

// SDK-2: a change of a kind loaded from a signed pack, registered as a change description.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/schemas"
)

// loadedSet signs each pack with a throwaway key and loads it the way the core does (verify, then parse).
func loadedSet(t *testing.T, packFiles ...[]byte) *kinds.Set {
	t.Helper()
	key := kindstest.NewKey(t)
	dir := t.TempDir()
	tr, err := kinds.NewTrust([]kinds.Signer{{PublicKeyFile: kindstest.Write(t, dir, "k.pem", key.PEM)}}, "", readFile)
	if err != nil {
		t.Fatal(err)
	}
	var ps []*kinds.Pack
	for i, raw := range packFiles {
		p, err := kinds.LoadPack(string(rune('a'+i))+".json", raw, key.Sign(t, raw), tr)
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, p)
	}
	set, err := kinds.NewSet(ps)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func kindGate(t *testing.T, packFiles ...[]byte) *fixture {
	t.Helper()
	f := newGate(t)
	f.svc.Kinds = loadedSet(t, packFiles...)
	return f
}

// described is a registration body: the description and what only a request carries.
func described(desc map[string]any, over map[string]any) map[string]any {
	b := map[string]any{"description": desc, "proposer": "user:dana", "proposerKind": "person",
		"checks": map[string]any{"ci": "pass", "provenance": "not-agent"}}
	for k, v := range over {
		if v == nil {
			delete(b, k)
		} else {
			b[k] = v
		}
	}
	raw, _ := json.Marshal(b)
	v, _ := pycompat.Decode(strings.NewReader(string(raw)))
	return v.(map[string]any)
}

// withKey sets k in body, even to nil (described deletes a key given nil).
func withKey(body map[string]any, k string, v any) map[string]any {
	body[k] = v
	return body
}

func item(typ, id, op string, fields ...string) kindstest.Item {
	return kindstest.Item{Type: typ, ID: id, Op: op, Fields: fields}
}

func ruleNames(rs []gate.Reason) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Rule)
	}
	return out
}

func evidenceSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.EvidenceV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	const url = "urn:evidence"
	if err := c.AddResource(url, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(url)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// SDK-2 Done when 1: the test pack, signed with a throwaway key, tiers a fixture by rule; the change lists every rule
// that fired with its class; every record of the change carries the kind, its version and the pack's digest.
func TestADescribedChangeIsTieredByItsPacksRulesAndRecordsThePack(t *testing.T) {
	pack := kindstest.Pack(t)
	f := kindGate(t, pack)
	desc := kindstest.Description(t, "prod", nil, item("table", "public.users", "delete"), item("index", "users_email", "create"),
		item("table", "public.orders", "update", "/columns/total"))
	out := f.register(t, "billing", described(desc, nil))
	if out.State != gate.StateHolding || out.Tier != 3 || out.Requirement == nil {
		t.Fatalf("%+v", out)
	}
	rules := ruleNames(out.Reasons)
	for _, want := range []string{"db:drop", "db:index", gate.RuleDefaultTier} {
		if !slices.Contains(rules, want) {
			t.Errorf("the reasons do not name %s: %v", want, rules)
		}
	}
	got := map[string][]string{}
	for _, fr := range out.Firing {
		got[fr.Rule] = fr.Class
	}
	if !slices.Equal(got["db:drop"], []string{"data-integrity"}) || !slices.Equal(got["db:index"], []string{"availability"}) || len(got) != 2 {
		t.Fatalf("firing %+v", out.Firing)
	}
	if !slices.Equal(out.OperationalClasses, []string{"availability", "data-integrity"}) {
		t.Fatalf("classes %v", out.OperationalClasses)
	}
	want := kinds.Ref{Name: kindstest.KindName, PackVersion: "1", PackDigest: kinds.PackDigest(pack)}
	if out.Kind == nil || *out.Kind != want {
		t.Fatalf("kind %+v", out.Kind)
	}
	if out.Subject.Kind != kindstest.KindName || out.Subject.Digests["sha256"] != desc["subject"].(map[string]any)["root"] {
		t.Fatalf("subject %+v", out.Subject)
	}
	if out.App != "billing" || out.Env != "prod" || out.Cluster != "db-main" || out.Repo != "example/migrations" || out.PR != 3 {
		t.Fatalf("target %+v", out)
	}
	sch := evidenceSchema(t)
	recs := f.changeRecords(t)
	if len(recs) < 1 {
		t.Fatalf("%d records", len(recs))
	}
	for _, r := range recs {
		k, _ := r["kind"].(map[string]any)
		if k["name"] != want.Name || k["pack_version"] != want.PackVersion || k["pack_digest"] != want.PackDigest || !inList(r["verified"], "kind") {
			t.Errorf("%s: kind %v (verified %v)", r["tool"], r["kind"], r["verified"])
		}
		raw, _ := json.Marshal(r)
		inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err := sch.Validate(inst); err != nil {
			t.Errorf("%s: the record is not the evidence schema's: %v", r["tool"], err)
		}
	}
	// The same description again re-evaluates the same change; nothing new is opened.
	again := f.register(t, "billing", described(desc, nil))
	if again.ID != out.ID {
		t.Fatalf("%s != %s", again.ID, out.ID)
	}
	// A record of a built-in kind names the kind, with no pack.
	g := newGate(t)
	m := g.register(t, "ci", change(map[string]any{"objects": imageBump}))
	if m.Kind == nil || *m.Kind != (kinds.Ref{Name: gate.KindManifestTree}) {
		t.Fatalf("%+v", m.Kind)
	}
	for _, r := range g.changeRecords(t) {
		if k, _ := r["kind"].(map[string]any); k["name"] != gate.KindManifestTree || k["pack_digest"] != "" {
			t.Errorf("%s: %v", r["tool"], r["kind"])
		}
	}
}

func TestATier1DescribedChangeClearsByPolicyWithItsChecks(t *testing.T) {
	f := kindGate(t, kindstest.Pack(t))
	desc := kindstest.Description(t, "prod", nil, item("table", "public.orders", "update", "/columns/total"))
	if out := f.register(t, "billing", described(desc, nil)); out.State != gate.StateCleared || out.Tier != 1 {
		t.Fatalf("%+v", out)
	}
	// Without its CI the same change is tier 2.
	desc = kindstest.Description(t, "staging", nil, item("table", "public.orders", "update", "/columns/total"))
	out := f.register(t, "billing", described(desc, map[string]any{"checks": map[string]any{"provenance": "not-agent"}}))
	if out.State != gate.StateHolding || out.Tier != 2 || !slices.Contains(ruleNames(out.Reasons), "checks:ci") {
		t.Fatalf("%+v", out)
	}
	// A change rule: a migration with no window is raised one tier, to at least 2.
	desc = kindstest.Description(t, "dev", map[string]any{"engine": "postgres"}, item("table", "public.orders", "update"))
	out = f.register(t, "billing", described(desc, nil))
	if out.Tier != 2 || !slices.Contains(ruleNames(out.Reasons), "db:no-window") {
		t.Fatalf("%+v", out)
	}
}

// SDK-2 Done when 2, at registration: a kind no pack has, an item type the kind does not list, a root that is not
// the items', and a built-in kind sent as a description are each refused, and nothing is recorded.
func TestADescribedChangeTheCoreCannotBindIsRefused(t *testing.T) {
	f := kindGate(t, kindstest.Pack(t))
	good := kindstest.Description(t, "prod", nil, item("table", "public.users", "update"))
	other := kindstest.Description(t, "prod", nil, item("table", "public.users", "update"))
	other["subject"].(map[string]any)["kind"] = "com.example.unloaded"
	badRoot := kindstest.Description(t, "prod", nil, item("table", "public.users", "update"))
	badRoot["subject"].(map[string]any)["root"] = strings.Repeat("a", 64)
	builtin := kindstest.Description(t, "prod", nil)
	builtin["subject"].(map[string]any)["kind"] = gate.KindTerraformPlan
	for name, tc := range map[string]struct {
		body map[string]any
		rule string
	}{
		"a kind no pack loads":      {described(other, nil), "DG-UNBOUND"},
		"an item type not listed":   {described(kindstest.Description(t, "prod", nil, item("view", "v", "create")), nil), "DG-UNBOUND"},
		"an op the type refuses":    {described(kindstest.Description(t, "prod", nil, item("index", "i", "update")), nil), "DG-UNBOUND"},
		"an undeclared fact":        {described(kindstest.Description(t, "prod", map[string]any{"engine": "postgres", "x": 1}), nil), "DG-UNBOUND"},
		"a consistency check fails": {described(kindstest.Description(t, "prod", map[string]any{"window": "night"}), nil), "DG-CONSISTENCY"},
		"a root that is not its":    {described(badRoot, nil), "DG-DESCRIPTION"},
		"a built-in kind":           {described(builtin, nil), "DG-BAD-CHANGE"},
		"a target that disagrees":   {described(good, map[string]any{"env": "staging"}), "DG-BAD-CHANGE"},
		"a tree digest beside it":   {described(good, map[string]any{"treeDigest": tree}), "DG-BAD-CHANGE"},
		"an empty tree digest":      {described(good, map[string]any{"treeDigest": ""}), "DG-BAD-CHANGE"},
		"a null tree digest":        {withKey(described(good, nil), "treeDigest", nil), "DG-BAD-CHANGE"},
		"objects beside it":         {described(good, map[string]any{"objects": imageBump}), "DG-BAD-CHANGE"},
	} {
		_, err := f.svc.Register(f.ctx, principals["billing"], tc.body)
		rule, _ := ruleOf(err)
		var bc *gate.BadChange
		if errorsAs(err, &bc) {
			rule = "DG-BAD-CHANGE"
		}
		if err == nil || rule != tc.rule {
			t.Errorf("%s: want %s, got %v (%s)", name, tc.rule, err, rule)
		}
	}
	if n := len(f.records(t, "")); n != 0 {
		t.Fatalf("%d records written for refused registrations", n)
	}
	// With no packs loaded at all, the test kind is unknown too.
	g := newGate(t)
	if _, err := g.svc.Register(g.ctx, principals["billing"], described(good, nil)); err == nil {
		t.Fatal("a described change registers on a core with no packs")
	}
}

// SDK-2 Done when 3: an item rule and a change rule that error at run time give tier 3, the reason naming the rule
// and the error.
func TestARuleThatErrorsAtRunTimeRaisesToTier3(t *testing.T) {
	k := kindstest.Kind()
	k["name"] = "com.example.flaky"
	k["itemRules"] = []any{map[string]any{"name": "flaky:rows", "types": []any{"table"}, "when": "item.attrs.rows > 1000", "tier": 2}}
	k["changeRules"] = []any{map[string]any{"name": "flaky:window", "when": "change.subject.facts.window == 'day'", "tier": 2}}
	raw, _ := json.Marshal(k)
	f := kindGate(t, raw)
	retag := func(d map[string]any) map[string]any {
		d["subject"].(map[string]any)["kind"] = "com.example.flaky"
		return d
	}
	// requireErrored: the rule's firing is in out.Firing, with its error and tier 3.
	requireErrored := func(out *gate.Change, rule string) {
		t.Helper()
		for _, fr := range out.Firing {
			if fr.Rule == rule {
				if fr.Error == "" || fr.Tier != 3 {
					t.Fatalf("%s: %+v", rule, fr)
				}
				return
			}
		}
		t.Fatalf("%s is not in Firing: %+v", rule, out.Firing)
	}
	// The item rule reads an attr the item does not carry.
	d := retag(kindstest.Description(t, "prod", nil, item("table", "public.users", "update")))
	out := f.register(t, "billing", described(d, nil))
	if out.Tier != 3 {
		t.Fatalf("item rule: tier %d %+v", out.Tier, out.Reasons)
	}
	requireErrored(out, "flaky:rows")
	found := false
	for _, r := range out.Reasons {
		if strings.HasPrefix(r.Rule, "flaky:rows: the rule could not be evaluated") && strings.Contains(r.Rule, "no such key") && r.Tier == 3 {
			found = true
		}
	}
	if !found {
		t.Fatalf("item rule: the reasons do not name the rule and its error: %+v", out.Reasons)
	}
	// The change rule reads a fact the change does not carry.
	d = retag(kindstest.Description(t, "staging", map[string]any{"engine": "postgres"}))
	out = f.register(t, "billing", described(d, nil))
	if out.Tier != 3 {
		t.Fatalf("change rule: tier %d %+v", out.Tier, out.Reasons)
	}
	found = false
	for _, r := range out.Reasons {
		if r.Subject == "the change" && strings.HasPrefix(r.Rule, "flaky:window: the rule could not be evaluated") && strings.Contains(r.Rule, "no such key") {
			found = true
		}
	}
	if !found {
		t.Fatalf("change rule: %+v", out.Reasons)
	}
	requireErrored(out, "flaky:window")
}

// An override's fields are RFC 6901 pointers: "/columns" covers itself and what is under it; a trailing "/" names a
// member whose name is empty, so "/columns/" covers neither "/columns" nor "/columns/total" (CodeRabbit, PR #514).
func TestItemOverrideFieldsArePointers(t *testing.T) {
	for _, c := range []struct {
		pointer, field string
		want           bool
	}{
		{"/columns", "/columns", true},
		{"/columns", "/columns/total", true},
		{"/columns", "/columnsx", false},
		{"/columns/", "/columns/total", false},
		{"/columns/", "/columns", false},
		{"/columns/", "/columns/", true},
		{"/columns/", "/columns//x", true},
	} {
		o := gate.ItemOverride{Tier: 3, Type: "table", Fields: []string{c.pointer}}
		if got := o.Matches("k", "table", []string{c.field}); got != c.want {
			t.Errorf("%q over %q: %v, want %v", c.pointer, c.field, got, c.want)
		}
	}
}

// SDK-2 Done when 4: a tiers.2.items override raises an item; nothing in clearance.yaml lowers one.
func TestItemOverridesOnlyRaise(t *testing.T) {
	pack := kindstest.Pack(t)
	f := kindGate(t, pack)
	update := func(env string, policy map[string]any, items ...kindstest.Item) *gate.Change {
		t.Helper()
		over := map[string]any{}
		if policy != nil {
			over["policy"] = policy
		}
		return f.register(t, "billing", described(kindstest.Description(t, env, nil, items...), over))
	}
	tiers := func(n string, entries ...map[string]any) map[string]any {
		l := []any{}
		for _, e := range entries {
			l = append(l, e)
		}
		return map[string]any{"tiers": map[string]any{n: map[string]any{"items": l}}}
	}
	orders := item("table", "public.orders", "update", "/columns/total")
	for _, tc := range []struct {
		name   string
		policy map[string]any
		want   int
	}{
		{"no override", nil, 1},
		{"tier 2 on the type", tiers("2", map[string]any{"type": "table"}), 2},
		{"tier 3 on a type glob", tiers("3", map[string]any{"type": "t*"}), 3},
		{"tier 2 for this kind", tiers("2", map[string]any{"kind": "com.example.*", "type": "table"}), 2},
		{"another kind", tiers("2", map[string]any{"kind": "com.other.*", "type": "table"}), 1},
		{"another type", tiers("3", map[string]any{"type": "index"}), 1},
		{"a field it changes", tiers("2", map[string]any{"type": "table", "fields": []any{"/columns"}}), 2},
		{"a field it does not change", tiers("2", map[string]any{"type": "table", "fields": []any{"/owner"}}), 1},
	} {
		env := strings.ReplaceAll(tc.name, " ", "-")
		out := update(env, tc.policy, orders)
		if out.Tier != tc.want {
			t.Errorf("%s: tier %d, want %d (%v)", tc.name, out.Tier, tc.want, ruleNames(out.Reasons))
		}
		if tc.want > 1 && !slices.Contains(ruleNames(out.Reasons), "clearance.yaml:items:tiers."+string(rune('0'+tc.want))) {
			t.Errorf("%s: the reason does not name the override: %v", tc.name, ruleNames(out.Reasons))
		}
	}
	// A tier-3 drop under a tier-2 override stays tier 3.
	if out := update("a-drop", tiers("2", map[string]any{"type": "table"}), item("table", "public.users", "delete")); out.Tier != 3 {
		t.Errorf("an override lowered a drop: %d", out.Tier)
	}
	// Nothing names a lower tier: tiers 0 and 1, and a tier of an entry's own, are refused.
	for name, pol := range map[string]map[string]any{
		"tiers.0.items": tiers("0", map[string]any{"type": "table"}),
		"tiers.1.items": tiers("1", map[string]any{"type": "table"}),
		"an entry tier": tiers("2", map[string]any{"type": "table", "tier": 0}),
		"no type":       tiers("2", map[string]any{"kind": "com.example.*"}),
	} {
		if _, err := gate.DefaultPolicy().Tightened(pol); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// SDK-2 Done when 5: every CLEARANCE_PROTECTED_ENVIRONMENTS value the tests use parses to the same protection, and a
// kind-qualified entry protects only its kind.
func TestProtectedEntriesKeepTheirMeaningAndTakeAKind(t *testing.T) {
	type q struct{ kind, cluster, env string }
	probes := []q{{gate.KindManifestTree, "prod-east", "prod"}, {gate.KindManifestTree, "dev-east", "dev"},
		{gate.KindTerraformPlan, "", "prod"}, {kindstest.KindName, "db-main", "prod"}, {kindstest.KindName, "", "prod"},
		{gate.KindManifestTree, "lab-west", "x"}, {gate.KindManifestTree, "anything", "dev"}}
	// The values in this repository's tests and chart fixtures, read before SDK-2 as "<cluster>/<env>" globs.
	for _, entries := range [][]string{nil, {"prod-east/*"}, {"prod-east/*", "*/prod"}, {"lab-west/*"}, {"prod-east/prod"},
		{"*/*"}, {"prod-*/*", "*/prod"}} {
		parsed, err := gate.ParseProtected(entries)
		if err != nil || !slices.Equal(parsed, entries) && len(entries) > 0 {
			t.Fatalf("%v: %v %v", entries, parsed, err)
		}
		for _, p := range probes {
			before := len(entries) == 0 || pycompat.MatchAny(p.cluster+"/"+p.env, entries)
			if got := gate.ProtectsKind(parsed, p.kind, p.cluster, p.env); got != before {
				t.Errorf("%v %+v: %v, before SDK-2 %v", entries, p, got, before)
			}
		}
	}
	// A kind-qualified entry protects its kind only; an empty scope matches only a "*" cluster glob.
	entries := []string{"com.example.*:db-*/prod", "terraform-plan:*/prod"}
	if _, err := gate.ParseProtected(entries); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		q
		want bool
	}{
		{q{kindstest.KindName, "db-main", "prod"}, true},
		{q{kindstest.KindName, "db-main", "dev"}, false},
		{q{kindstest.KindName, "", "prod"}, false},
		{q{"com.other.db", "db-main", "prod"}, false},
		{q{gate.KindManifestTree, "db-main", "prod"}, false},
		{q{gate.KindTerraformPlan, "", "prod"}, true},
		{q{gate.KindManifestTree, "prod-east", "prod"}, false},
	} {
		if got := gate.ProtectsKind(entries, c.kind, c.cluster, c.env); got != c.want {
			t.Errorf("%+v: %v, want %v", c.q, got, c.want)
		}
	}
	for _, bad := range []string{":a/b", "Com.Example:a/b", "k:a:b/c", "k:a", "k:/b", "a b:c/d"} {
		if _, err := gate.ParseProtected([]string{bad}); err == nil {
			t.Errorf("%q parses", bad)
		}
	}
	// Registered: a described change to an environment only another kind's entry names is unprotected, tier 0.
	f := kindGate(t, kindstest.Pack(t))
	f.svc.Config.Protected = []string{"terraform-plan:*/prod", "prod-east/prod"}
	out := f.register(t, "billing", described(kindstest.Description(t, "prod", nil, item("table", "t", "delete")), nil))
	if out.Tier != 0 || out.State != gate.StateCleared || out.Reasons[0].Rule != "unprotected" {
		t.Fatalf("%+v", out)
	}
	f.svc.Config.Protected = []string{"com.example.db-*:db-main/prod"}
	out = f.register(t, "billing", described(kindstest.Description(t, "prod", nil, item("table", "t2", "delete")), nil))
	if out.Tier != 3 {
		t.Fatalf("%+v", out)
	}
}

// A ":" inside a bracket expression is part of the glob, not a kind qualifier: "[!x:]*/prod" protected db-main/prod
// before SDK-2 and still does, for every kind (CodeRabbit, PR #514). A kind part whose "[" never closes is refused.
func TestABracketColonStaysABareEntry(t *testing.T) {
	for _, e := range []string{"[!x:]*/prod", "[:]db-*/prod", "db-[a:]*/prod"} {
		parsed, err := gate.ParseProtected([]string{e})
		if err != nil || !slices.Equal(parsed, []string{e}) {
			t.Fatalf("%q: %v %v", e, parsed, err)
		}
		if pe := gate.SplitProtected(e); pe.Kind != "" || pe.Where != e {
			t.Errorf("%q split as %+v", e, pe)
		}
	}
	for _, kind := range []string{gate.KindManifestTree, gate.KindTerraformPlan, kindstest.KindName, "x"} {
		if !gate.ProtectsKind([]string{"[!x:]*/prod"}, kind, "db-main", "prod") {
			t.Errorf("%s: db-main/prod is not protected by [!x:]*/prod", kind)
		}
		if gate.ProtectsKind([]string{"[!x:]*/prod"}, kind, "db-main", "dev") {
			t.Errorf("%s: db-main/dev is protected by [!x:]*/prod", kind)
		}
	}
	// A kind glob may hold a closed bracket; a colon after it still qualifies the entry.
	if pe := gate.SplitProtected("com.example.db-[ab]:db-*/prod"); pe.Kind != "com.example.db-[ab]" || pe.Where != "db-*/prod" {
		t.Errorf("%+v", pe)
	}
	for _, bad := range []string{"[ab:db-*/prod", "k:[!x:]*:a/prod"} {
		if _, err := gate.ParseProtected([]string{bad}); err == nil {
			t.Errorf("%q parses", bad)
		}
	}
}

func TestExplainAnswersForALoadedKind(t *testing.T) {
	pack := kindstest.Pack(t)
	f := kindGate(t, pack)
	d := mustDescribe(t, kindstest.Description(t, "prod", nil, item("grant.select", "reporting", "create"), item("index", "i", "delete")))
	ex, err := f.svc.Explain(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Tier != 3 || ex.Pack == nil || ex.Pack.PackDigest != kinds.PackDigest(pack) || len(ex.Firing) != 2 {
		t.Fatalf("%+v", ex)
	}
	if _, err := newGate(t).svc.Explain(context.Background(), d); err == nil {
		t.Fatal("a core with no packs explains the kind")
	}
	// An unprotected destination still runs the consistency rules, as registration does (CodeRabbit, PR #514): a
	// description that fails one is refused, not explained at tier 0; one that passes is tier 0, unprotected.
	f.svc.Config.Protected = []string{"prod-east/prod"}
	bad := mustDescribe(t, kindstest.Description(t, "prod", map[string]any{"window": "night"}))
	if _, err := f.svc.Explain(context.Background(), bad); err == nil {
		t.Fatal("an unprotected description that fails a consistency rule is explained")
	} else if rule, _ := ruleOf(err); rule != "DG-CONSISTENCY" {
		t.Fatalf("%v (%s)", err, rule)
	}
	ex, err = f.svc.Explain(context.Background(), d)
	if err != nil || ex.Tier != 0 || len(ex.Reasons) != 1 || ex.Reasons[0].Rule != "unprotected" {
		t.Fatalf("%+v %v", ex, err)
	}
}

// The change request schema and the parser agree on described bodies.
// The owner's decision on SDK-2's question 1: description is one of the request's shapes, never combined with
// subject, treeDigest, definition or objects; the schema says so as a oneOf, and the parser agrees on every case.
func TestTheChangeRequestSchemaTakesADescription(t *testing.T) {
	var top struct {
		AllOf []map[string]json.RawMessage `json:"allOf"`
	}
	if err := json.Unmarshal(schemas.ChangeRequestV1, &top); err != nil {
		t.Fatal(err)
	}
	oneOf := 0
	for _, e := range top.AllOf {
		if raw, ok := e["oneOf"]; ok && bytes.Contains(raw, []byte(`"description"`)) {
			oneOf++
		}
	}
	if oneOf != 1 {
		t.Fatalf("the schema has %d oneOf over description, want 1", oneOf)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.ChangeRequestV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("urn:cr", doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("urn:cr")
	if err != nil {
		t.Fatal(err)
	}
	desc := kindstest.Description(t, "prod", nil, item("table", "t", "update"))
	for name, tc := range map[string]struct {
		body map[string]any
		ok   bool
	}{
		"a description alone":           {described(desc, nil), true},
		"with its target and source":    {described(desc, map[string]any{"app": "billing", "env": "prod", "cluster": "db-main", "repo": "example/migrations", "pr": 3, "head": kindstest.Commit}), true},
		"with a subject":                {described(desc, map[string]any{"subject": map[string]any{"kind": "terraform-plan"}}), false},
		"with a tree digest":            {described(desc, map[string]any{"treeDigest": tree}), false},
		"with an empty tree digest":     {described(desc, map[string]any{"treeDigest": ""}), false},
		"with objects":                  {described(desc, map[string]any{"objects": imageBump}), false},
		"with a definition":             {described(desc, map[string]any{"definition": map[string]any{"name": "x", "new": map[string]any{}}}), false},
		"no proposer":                   {described(desc, map[string]any{"proposer": nil}), false},
		"with empty objects":            {described(desc, map[string]any{"objects": []any{}}), true},
		"with a null definition":        {described(desc, map[string]any{"definition": nil}), true},
		"a manifest change, unchanged":  {change(nil), true},
		"a plan change, unchanged":      {tfChange(plan(nil, map[string]any{"address": "aws_vpc.a", "type": "aws_vpc", "actions": []any{"update"}}), nil), true},
		"a manifest change, no cluster": {change(map[string]any{"cluster": nil}), false},
	} {
		_, perr := gate.ParseRequest(tc.body)
		verr := sch.Validate(any(tc.body))
		if (perr == nil) != tc.ok || (verr == nil) != tc.ok {
			t.Errorf("%s: parser %v, schema %v, want ok %v", name, perr, verr, tc.ok)
		}
	}
}

func readFile(p string) ([]byte, error) { return os.ReadFile(p) }

func errorsAs(err error, target any) bool { return errors.As(err, target) }

func mustDescribe(t *testing.T, m map[string]any) *describe.Description {
	t.Helper()
	d, err := describe.Parse(m)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A verifier running in app-<app>-cicd registers a described change for its own app only: another app's pipeline
// cannot take a token for billing's change (review of SDK-2, fix 1).
func TestAVerifierIsBoundToItsOwnAppForADescribedChange(t *testing.T) {
	f := kindGate(t, kindstest.Pack(t))
	desc := kindstest.Description(t, "prod", nil, item("table", "public.orders", "update"))
	_, err := f.svc.Register(f.ctx, principals["ci"], described(desc, nil))
	if rule, _ := ruleOf(err); rule != "DG-VERIFIER-APP" {
		t.Fatalf("another app's verifier: %v", err)
	}
	if n := len(f.records(t, "")); n != 0 {
		t.Fatalf("%d records written for a refused registration", n)
	}
	if out := f.register(t, "billing", described(desc, nil)); out.App != "billing" {
		t.Fatalf("%+v", out)
	}
	f.svc.Config.VerifierAppBindingOff = true
	if _, err := f.svc.Register(f.ctx, principals["ci"], described(desc, nil)); err != nil {
		t.Fatal(err)
	}
}

// A change registered again after its pack was replaced names the pack, the rules that fired and the description of
// this evaluation, not the first registration's (review of SDK-2, fix 2).
func TestReRegistrationAfterAPackReloadRecordsTheNewPacksRules(t *testing.T) {
	f := kindGate(t, kindstest.Pack(t))
	desc := kindstest.Description(t, "prod", nil, item("index", "users_email", "create"))
	first := f.register(t, "billing", described(desc, nil))
	if first.Tier != 2 || len(first.Firing) != 1 || first.Firing[0].Rule != "db:index" {
		t.Fatalf("%+v", first)
	}
	// The pack in force now tiers an index 3 under another rule name and class.
	k := kindstest.Kind()
	k["itemRules"] = []any{map[string]any{"name": "db:index-locks", "types": []any{"index"}, "when": "true", "tier": 3,
		"class": []any{"data-integrity"}}}
	reloaded, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	f.svc.Kinds = loadedSet(t, reloaded)
	again := f.register(t, "billing", described(desc, map[string]any{"checks": map[string]any{"ci": "pass", "provenance": "not-agent", "render": "ok"}}))
	if again.ID != first.ID {
		t.Fatalf("%s != %s", again.ID, first.ID)
	}
	if again.Kind == nil || again.Kind.PackDigest != kinds.PackDigest(reloaded) {
		t.Fatalf("kind %+v, want the reloaded pack %s", again.Kind, kinds.PackDigest(reloaded))
	}
	if again.Tier != 3 || len(again.Firing) != 1 || again.Firing[0].Rule != "db:index-locks" {
		t.Fatalf("tier %d firing %+v", again.Tier, again.Firing)
	}
	if !slices.Equal(again.OperationalClasses, []string{"data-integrity"}) {
		t.Fatalf("classes %v", again.OperationalClasses)
	}
	stored := f.get(t, first.ID)
	if stored.Kind == nil || stored.Kind.PackDigest != kinds.PackDigest(reloaded) || stored.Firing[0].Rule != "db:index-locks" {
		t.Fatalf("stored %+v %+v", stored.Kind, stored.Firing)
	}
}

// A described change with items is never recorded as none (#549): with no class from a fired rule it has the mapping's
// fallback, availability. A class a fired rule names is recorded alone, and a change with no items is still none.
func TestADescribedChangeWithNoNamedClassHasTheFallbackClass(t *testing.T) {
	k := kindstest.Kind()
	k["itemRules"] = []any{
		map[string]any{"name": "db:drop", "types": []any{"table"}, "when": "item.op == 'delete'", "tier": 3, "class": []any{"data-integrity"}},
		map[string]any{"name": "db:index", "types": []any{"index"}, "when": "true", "tier": 2},
	}
	k["changeRules"] = []any{
		map[string]any{"name": "db:no-window", "when": "!has(change.subject.facts.window)", "tier": 2},
		map[string]any{"name": "db:mysql", "when": "change.subject.facts.engine == 'mysql'", "tier": 2, "class": []any{"privilege"}},
	}
	raw, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	noWindow := map[string]any{"engine": "postgres"}
	for _, c := range []struct {
		name  string
		facts map[string]any
		items []kindstest.Item
		fired []string
		want  []string
	}{
		{"an item rule with no class", nil, []kindstest.Item{item("index", "users_email", "create")}, []string{"db:index"}, []string{"availability"}},
		{"a change rule with no class", noWindow, []kindstest.Item{item("table", "public.orders", "update")}, []string{"db:no-window"}, []string{"availability"}},
		{"no rule fires", nil, []kindstest.Item{item("table", "public.orders", "update")}, nil, []string{"availability"}},
		{"a rule names a class", nil, []kindstest.Item{item("table", "public.users", "delete")}, []string{"db:drop"}, []string{"data-integrity"}},
		{"a class beside a rule with none", nil, []kindstest.Item{item("table", "public.users", "delete"), item("index", "users_email", "create")},
			[]string{"db:drop", "db:index"}, []string{"data-integrity"}},
		{"no items", nil, nil, nil, []string{"none"}},
		{"no items, a rule with no class", noWindow, nil, []string{"db:no-window"}, []string{"none"}},
		{"no items, a rule names a class", map[string]any{"engine": "mysql", "window": "night"}, nil, []string{"db:mysql"}, []string{"privilege"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := kindGate(t, raw)
			out := f.register(t, "billing", described(kindstest.Description(t, "prod", c.facts, c.items...), nil))
			var fired []string
			for _, fr := range out.Firing {
				fired = append(fired, fr.Rule)
			}
			if !slices.Equal(fired, c.fired) {
				t.Fatalf("fired %v, want %v", fired, c.fired)
			}
			if !slices.Equal(out.OperationalClasses, c.want) || out.ClassMapping != gate.OperationalClassMapping() {
				t.Fatalf("classes %v (%s), want %v", out.OperationalClasses, out.ClassMapping, c.want)
			}
			recs := f.records(t, "")
			recs = slices.DeleteFunc(recs, func(r map[string]any) bool { return r["tool"] == "deploy.config" }) // no change, so no class
			if len(recs) == 0 {
				t.Fatal("no records")
			}
			for _, r := range recs {
				if got := classesOf(t, r); !slices.Equal(got, c.want) {
					t.Errorf("%s: classes %v, want %v", r["tool"], got, c.want)
				}
			}
		})
	}
}

// A held change registered again has its classes computed again, so it names the mapping that computed them, not the
// one it was stored with (#549): stored before I-1 with neither, and stored under an older mapping.
func TestAHeldChangeRegisteredAgainNamesTheMappingOfItsNewClasses(t *testing.T) {
	for _, c := range []struct {
		name    string
		classes []string
		mapping string
	}{
		{"stored with an empty mapping", nil, ""},
		{"stored with an older mapping", []string{gate.OpClassNone}, "opclass/1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := kindGate(t, kindstest.Pack(t))
			desc := kindstest.Description(t, "prod", nil, item("table", "public.orders", "update", "/columns/total"))
			// Held for its missing CI, so the second registration, with it, clears the change and writes a record.
			held := f.register(t, "billing", described(desc, map[string]any{"checks": map[string]any{"provenance": "not-agent"}}))
			if held.State != gate.StateHolding {
				t.Fatalf("state %s", held.State)
			}
			stored := f.get(t, held.ID)
			stored.OperationalClasses, stored.ClassMapping = c.classes, c.mapping
			f.seed(t, stored)
			if got := f.get(t, held.ID); !slices.Equal(got.OperationalClasses, c.classes) || got.ClassMapping != c.mapping {
				t.Fatalf("stored %v (%q)", got.OperationalClasses, got.ClassMapping)
			}
			before := len(f.records(t, ""))

			again := f.register(t, "billing", described(desc, nil))
			if again.ID != held.ID || again.State != gate.StateCleared {
				t.Fatalf("%s %s, want %s cleared", again.ID, again.State, held.ID)
			}
			want := []string{gate.ClassAvailability}
			for _, ch := range []*gate.Change{again, f.get(t, held.ID)} {
				if !slices.Equal(ch.OperationalClasses, want) || ch.ClassMapping != gate.OperationalClassMapping() {
					t.Errorf("the change: classes %v (%q), want %v (%s)", ch.OperationalClasses, ch.ClassMapping, want, gate.OperationalClassMapping())
				}
			}
			recs := f.records(t, "")[before:]
			if len(recs) == 0 {
				t.Fatal("the second registration wrote no record")
			}
			for _, r := range recs {
				if got := classesOf(t, r); !slices.Equal(got, want) || r["class_mapping"] != gate.OperationalClassMapping() {
					t.Errorf("%s: classes %v (%v), want %v (%s)", r["tool"], got, r["class_mapping"], want, gate.OperationalClassMapping())
				}
			}
		})
	}
}
