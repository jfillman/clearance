package gate_test

// SDK-6: the Terraform tier table moved from Go into the embedded kind terraform-plan. These tests replay every
// recorded terraform-plan fixture in testdata (the golden subject corpus, internal/tfplan's plans, the conformance
// harness's plans) and a sweep of generated plans through the kind engine (gate.PlanTier) and through the Go table
// as it was before the move (legacyPlanTier, kept here verbatim as the reference), under the baseline and under
// policies that set their own TFTier3Types, TFTagFields and tier-2 types, and fail on any difference in tier or
// reasons.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/conformance"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/tfplan"
)

// ---- the Go table before SDK-6 (internal/gate/terraform.go at 00bd423c), the reference ----

func legacyGlobs(path string, gs []string) bool {
	for _, g := range gs {
		if pycompat.Match(path, g) || (strings.HasPrefix(g, "**/") && pycompat.Match(path, g[3:])) {
			return true
		}
	}
	return false
}

func legacyAction(r gate.Resource) string {
	switch {
	case len(r.Actions) == 2:
		return "replace"
	case slices.Equal(r.Actions, []string{"delete"}):
		return "destroy"
	}
	return r.Actions[0]
}

func legacyTagOnly(fields, tags []string) bool {
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		if !slices.ContainsFunc(tags, func(t string) bool { return f == t || strings.HasPrefix(f, t+"/") }) {
			return false
		}
	}
	return true
}

func legacyResourceTier(r gate.Resource, protected bool, pol gate.Policy) gate.Reason {
	act := legacyAction(r)
	if (act == "destroy" || act == "replace") && protected {
		return gate.Reason{Subject: r.Address, Rule: "tf:" + act, Tier: 3}
	}
	for _, tr := range pol.TFTier3Types {
		if legacyGlobs(r.Type, tr.Types) {
			return gate.Reason{Subject: r.Address, Rule: "tf-type:" + tr.Category, Tier: 3}
		}
	}
	if act == "update" && legacyTagOnly(r.Fields, pol.TFTagFields) {
		if legacyGlobs(r.Type, pol.TFTier2Types) {
			return gate.Reason{Subject: r.Address, Rule: "tf-type:tier2", Tier: 2}
		}
		return gate.Reason{Subject: r.Address, Rule: "tf:tag-only", Tier: 1}
	}
	return gate.Reason{Subject: r.Address, Rule: "tf:" + act, Tier: 2}
}

func legacyMaxTier(rs []gate.Reason) int {
	m := 0
	for _, r := range rs {
		m = max(m, r.Tier)
	}
	return m
}

func legacyPlanTier(d *describe.Description, protected, targeted bool, pol gate.Policy, reasons []gate.Reason) ([]gate.Reason, int) {
	changed := 0
	var replaced []string
	for _, it := range d.Items {
		r := gate.ItemResource(it)
		changed++
		reasons = append(reasons, legacyResourceTier(r, protected, pol))
		if r.ActionReason == "replace_by_request" {
			replaced = append(replaced, r.Address)
		}
	}
	tier := legacyMaxTier(reasons)
	if changed == 0 {
		reasons = append(reasons, gate.Reason{Subject: "the plan", Rule: "tf:no-change", Tier: 1})
		tier = max(tier, 1)
	}
	if targeted || len(replaced) > 0 {
		up := min(3, max(2, tier+1))
		if targeted {
			reasons = append(reasons, gate.Reason{Subject: "the plan", Rule: "tf:targeted", Tier: up})
		}
		for _, a := range replaced {
			reasons = append(reasons, gate.Reason{Subject: a, Rule: "tf:replace-requested", Tier: up})
		}
		tier = up
	}
	return reasons, tier
}

// legacyTier3 and legacyTags are the baseline's table as the Go code held it before SDK-6 (DefaultTerraformTier3,
// DefaultTagFields): the embedded kind must give exactly these.
var legacyTier3 = []gate.TypeRule{
	{Category: "iam", Types: []string{"aws_iam_*", "aws_ssoadmin_*", "aws_organizations_policy*", "aws_lambda_permission",
		"aws_s3_bucket_policy", "aws_sqs_queue_policy", "aws_sns_topic_policy", "aws_ecr_repository_policy",
		"aws_secretsmanager_secret_policy", "google_*_iam_*", "google_service_account*", "google_organization_policy",
		"azurerm_role_assignment", "azurerm_role_definition", "azurerm_user_assigned_identity", "azuread_*",
		"kubernetes_*role*", "kubernetes_service_account*"}},
	{Category: "security-group", Types: []string{"aws_security_group", "aws_security_group_rule", "aws_default_security_group",
		"aws_vpc_security_group_*", "google_compute_firewall*", "azurerm_network_security_group", "azurerm_network_security_rule"}},
	{Category: "network-acl", Types: []string{"aws_network_acl", "aws_network_acl_*", "aws_default_network_acl"}},
	{Category: "kms", Types: []string{"aws_kms_*", "google_kms_*", "azurerm_key_vault*"}},
	{Category: "database", Types: []string{"aws_db_*", "aws_rds_*", "aws_dynamodb_*", "aws_docdb_*", "aws_neptune_*", "aws_redshift_*",
		"aws_elasticache_*", "aws_memorydb_*", "aws_dax_*", "aws_keyspaces_*", "aws_timestreamwrite_*",
		"google_sql_*", "google_spanner_*", "google_bigtable_*", "google_firestore_*", "google_alloydb_*",
		"azurerm_*sql*", "azurerm_cosmosdb_*", "azurerm_redis_*"}},
}

var legacyTags = []string{"/tags", "/tags_all", "/labels", "/description"}

// ---- the policies and path reasons each plan is replayed under ----

type tfPolicy struct {
	name string
	pol  gate.Policy
}

func tfPolicies(t *testing.T) []tfPolicy {
	t.Helper()
	def := gate.DefaultPolicy()
	with := func(f func(p *gate.Policy)) gate.Policy {
		p := gate.DefaultPolicy()
		f(&p)
		return p
	}
	yaml, err := def.Tightened(map[string]any{"workspaces": map[string]any{"protected": []any{"network/*"},
		"tiers": map[string]any{"3": map[string]any{"types": []any{"aws_route53_*", "aws_vpc"}}, "2": map[string]any{"types": []any{"aws_subnet"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return []tfPolicy{
		{"baseline", def},
		{"tier-2 types", with(func(p *gate.Policy) { p.TFTier2Types = []string{"aws_route53_*", "aws_vpc"} })},
		{"custom TFTier3Types", with(func(p *gate.Policy) {
			p.TFTier3Types = []gate.TypeRule{{Category: "network", Types: []string{"aws_vpc", "aws_subnet"}}, {Category: "iam", Types: []string{"aws_iam_role"}}}
		})},
		{"TFTier3Types only one category", with(func(p *gate.Policy) { p.TFTier3Types = gate.DefaultTerraformTier3()[:1] })},
		{"no TFTier3Types", with(func(p *gate.Policy) { p.TFTier3Types = nil })},
		{"custom TFTagFields", with(func(p *gate.Policy) { p.TFTagFields = []string{"/tags"} })},
		{"no TFTagFields", with(func(p *gate.Policy) { p.TFTagFields = nil })},
		{"a root tag field", with(func(p *gate.Policy) { p.TFTagFields = []string{""} })},
		{"a clearance.yaml", yaml},
		{"odd categories and globs", with(func(p *gate.Policy) {
			p.TFTier3Types = append([]gate.TypeRule{{Category: "Has Spaces", Types: []string{"aws_vpc"}}, {Category: "empty", Types: nil},
				{Category: "tier2", Types: []string{"aws_subnet"}}, {Category: "dup", Types: []string{"aws_nothing"}},
				{Category: "globstar", Types: []string{"**/aws_instance", ""}}, {Category: "dup", Types: []string{"aws_ec2_*"}}}, p.TFTier3Types...)
			p.TFTier2Types = []string{"**/aws_route53_record"}
		})},
	}
}

var tfPathReasons = map[string][]gate.Reason{
	"no paths":       nil,
	"a docs path":    {{Subject: "docs/x.md", Rule: "non-runtime", Tier: 0}},
	"a tier-2 path":  {{Subject: "net/x.tf", Rule: "path:tier2", Tier: 2}},
	"clearance.yaml": {{Subject: "clearance.yaml", Rule: "path:clearance.yaml", Tier: 3}},
}

// replayPlan compares the kind engine with the Go table for one description under every policy, protection and
// path prefix, and returns how many comparisons it made.
func replayPlan(t *testing.T, name string, d *describe.Description, pols []tfPolicy) int {
	t.Helper()
	targeted, _ := d.Subject.Facts["targeted"].(bool)
	n := 0
	for _, p := range pols {
		for _, protected := range []bool{true, false} {
			for pname, paths := range tfPathReasons {
				want, wantTier := legacyPlanTier(d, protected, targeted, p.pol, slices.Clone(paths))
				got, gotTier := gate.PlanTier(d, protected, targeted, p.pol, slices.Clone(paths))
				where := fmt.Sprintf("%s [%s, protected %t, %s]", name, p.name, protected, pname)
				if gotTier != wantTier || !slices.Equal(got, want) {
					t.Errorf("%s:\n  kind tier %d %v\n  Go   tier %d %v", where, gotTier, got, wantTier, want)
				}
				n++
			}
		}
	}
	return n
}

// Done-when 1 (and 2's table): every terraform-plan fixture in testdata gives identical tiers and reasons through
// the kind as through the Go table, under the baseline and under policies with their own TFTier3Types, TFTagFields
// and tier-2 types.
func TestTerraformPackReplaysEveryFixture(t *testing.T) {
	// The baseline is the Go table's, so the reference below runs the table as it was.
	if !slices.EqualFunc(gate.DefaultTerraformTier3(), legacyTier3, func(a, b gate.TypeRule) bool {
		return a.Category == b.Category && slices.Equal(a.Types, b.Types)
	}) || !slices.Equal(gate.DefaultTagFields(), legacyTags) {
		t.Fatalf("the embedded kind's baseline is not the Go table's:\n%+v\n%v", gate.DefaultTerraformTier3(), gate.DefaultTagFields())
	}
	pols := tfPolicies(t)
	fixtures, comparisons := 0, 0
	// The golden subject corpus (SDK-1): every terraform-plan registration.
	f, err := os.Open(corpusPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var line corpusLine
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
			t.Fatal(err)
		}
		if s, _ := line.Request["subject"].(map[string]any); s == nil || s["kind"] != "terraform-plan" {
			continue
		}
		req, err := gate.ParseRequest(decoded(t, line.Request))
		if err != nil {
			t.Fatalf("%s: %v", line.Name, err)
		}
		d, err := gate.Describe(req)
		if err != nil {
			t.Fatal(err)
		}
		fixtures++
		comparisons += replayPlan(t, "corpus: "+line.Name, d, pols)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	// internal/tfplan's recorded `terraform show -json` plans, each also with -target.
	plans, _ := filepath.Glob("../tfplan/testdata/*.json")
	for _, p := range plans {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, targeted := range []bool{false, true} {
			s, err := tfplan.Compute([]byte("the saved plan "+p), raw, tfplan.Options{Workspace: gate.Workspace{Backend: "s3", Key: "k", Name: "default"}, Targeted: targeted})
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			fixtures++
			comparisons += replayPlan(t, fmt.Sprintf("tfplan %s (targeted %t)", filepath.Base(p), targeted), subjectDescription(t, s), pols)
		}
	}
	// The conformance harness's plans (internal/conformance): the fake workspace's, with and without changes.
	for _, changes := range []bool{false, true} {
		s, err := tfplan.Compute([]byte("conformance"), conformance.PlanJSON(changes), tfplan.Options{Workspace: gate.Workspace{Backend: "s3", Key: "k", Name: "default"}})
		if err != nil {
			t.Fatal(err)
		}
		fixtures++
		comparisons += replayPlan(t, fmt.Sprintf("conformance plan (changes %t)", changes), subjectDescription(t, s), pols)
	}
	// A sweep: every action list, with and without -replace, over types of every category and none, with field sets
	// that are and are not tag-only, alone and in pairs, targeted or not.
	types := []string{"aws_iam_role", "aws_security_group_rule", "aws_network_acl", "aws_kms_key", "aws_db_instance", "azurerm_mssql_server",
		"google_project_iam_member", "aws_vpc", "aws_subnet", "aws_instance", "aws_route53_record", "aws_ec2_thing"}
	actions := [][]string{{"create"}, {"update"}, {"delete"}, {"delete", "create"}, {"create", "delete"}}
	fieldSets := [][]string{nil, {"/tags/Owner"}, {"/tags"}, {"/tags_all/a", "/labels/b"}, {"/description"}, {"/tags/Owner", "/ami"}, {"/tagsx"}}
	var items []describe.Item
	for i, typ := range types {
		for j, a := range actions {
			for k, fs := range fieldSets {
				if a[0] != "update" && fs != nil {
					continue
				}
				r := gate.Resource{Address: fmt.Sprintf("%s.r%d_%d_%d", typ, i, j, k), Type: typ, Actions: a, Fields: fs}
				if len(a) == 2 && k == 0 && i%2 == 0 {
					r.ActionReason = "replace_by_request"
				}
				items = append(items, resourceItem(r))
			}
		}
	}
	for i, it := range items {
		for _, targeted := range []bool{false, true} {
			comparisons += replayPlan(t, fmt.Sprintf("sweep %s %s %v (targeted %t)", it.Op, it.Type, it.Fields, targeted),
				sweepDescription([]describe.Item{it}, targeted), pols)
			if i+1 < len(items) && i%3 == 0 {
				comparisons += replayPlan(t, fmt.Sprintf("sweep pair %d (targeted %t)", i, targeted), sweepDescription(items[i:i+2], targeted), pols)
			}
		}
	}
	comparisons += replayPlan(t, "sweep: the whole set", sweepDescription(items, false), pols)
	if fixtures < 30 || comparisons < 1000 {
		t.Fatalf("the replay ran %d fixtures and %d comparisons: it did not find the fixtures", fixtures, comparisons)
	}
	t.Logf("replayed %d recorded terraform-plan fixtures and a sweep of %d generated resource changes: %d comparisons "+
		"(%d policies x protected or not x %d path prefixes), identical tiers and reasons", fixtures, len(items), comparisons,
		len(pols), len(tfPathReasons))
}

// decoded is a request as Register sees it: decoded with numbers as json.Number.
func decoded(t *testing.T, m map[string]any) any {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	v, err := pycompat.Decode(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// resourceItem is a resource change as the core describes it (planItems).
func resourceItem(r gate.Resource) describe.Item {
	op := map[string]string{"create": "create", "update": "update", "destroy": "delete", "replace": "replace"}[legacyAction(r)]
	attrs := map[string]any{"actions": slices.Clone(r.Actions)}
	if r.ActionReason != "" {
		attrs["actionReason"] = r.ActionReason
	}
	return describe.Item{Type: r.Type, ID: r.Address, Op: op, Fields: slices.Clone(r.Fields), Attrs: attrs}
}

func sweepDescription(items []describe.Item, targeted bool) *describe.Description {
	z := strings.Repeat("0", 64)
	return &describe.Description{
		Subject: describe.Subject{Kind: "terraform-plan", Version: 1, RootFn: describe.RootPlan1, Root: strings.Repeat("1", 64),
			Facts: map[string]any{"workspace": map[string]any{"backend": "s3", "key": "k", "name": "default"},
				"versions": map[string]any{"terraform": "1.9.8", "providers": map[string]any{}}, "targeted": targeted,
				"planJsonDigest": z, "variableSetDigest": z}},
		Target: describe.Target{Environment: "lab", App: "network"}, Source: describe.Source{Repo: "example/infra", Commit: strings.Repeat("a", 40)},
		DescribedBy: describe.DescribedBy{Provider: describe.CoreProvider}, Items: items}
}

// subjectDescription is a computed subject as the core describes it.
func subjectDescription(t *testing.T, s *tfplan.Subject) *describe.Description {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"app": "network", "env": "lab", "repo": "example/infra", "pr": 1, "head": strings.Repeat("a", 40),
		"proposer": "user:dana", "proposerKind": "person", "paths": []any{}, "checks": map[string]any{}, "subject": s})
	if err != nil {
		t.Fatal(err)
	}
	v, err := pycompat.Decode(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	req, err := gate.ParseRequest(v)
	if err != nil {
		t.Fatal(err)
	}
	d, err := gate.Describe(req)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Done-when 2: a GatePolicy with its own TFTier3Types gives the tiers it gave before (the table above replays it);
// here, it replaces exactly the tf-type rows of the kind, in its order, and nothing else.
func TestAPolicysTerraformTableReplacesTheMatchingRows(t *testing.T) {
	base, err := gate.PlanKindRules(gate.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"tf:destroy", "tf:replace", "tf-type:iam", "tf-type:security-group", "tf-type:network-acl", "tf-type:kms",
		"tf-type:database", "tf:tag-only"}
	if !slices.Equal(base, want) {
		t.Fatalf("the embedded kind's item rules: %v", base)
	}
	p := gate.DefaultPolicy()
	p.TFTier3Types = []gate.TypeRule{{Category: "network", Types: []string{"aws_vpc"}}, {Category: "iam", Types: []string{"aws_iam_*"}}}
	p.TFTier2Types = []string{"aws_route53_*"}
	got, err := gate.PlanKindRules(p)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"tf:destroy", "tf:replace", "tf-type:network", "tf-type:iam", "tf-type:tier2", "tf:tag-only"}; !slices.Equal(got, want) {
		t.Fatalf("a policy's rows: %v", got)
	}
}

// A policy table that cannot be a kind tiers the plan 3, never lower.
func TestAPlanTheKindCannotTierIsTier3(t *testing.T) {
	p := gate.DefaultPolicy()
	p.TFTier3Types = []gate.TypeRule{{Category: "long", Types: []string{strings.Repeat("a", 300)}}}
	it := resourceItem(gate.Resource{Address: "aws_vpc.lab", Type: "aws_vpc", Actions: []string{"update"}, Fields: []string{"/tags/a"}})
	rs, tier := gate.PlanTier(sweepDescription([]describe.Item{it}, false), true, false, p, nil)
	if tier != 3 || len(rs) != 1 || !strings.HasPrefix(rs[0].Rule, "tf:kind: the plan could not be tiered") {
		t.Fatalf("tier %d %v", tier, rs)
	}
}

// A description with nil items is an empty plan (tier 1), as with an empty list; the caller's stays nil.
func TestAPlanWithNilItemsIsAnEmptyPlan(t *testing.T) {
	d := sweepDescription(nil, false)
	rs, tier := gate.PlanTier(d, true, false, gate.DefaultPolicy(), nil)
	if want := []gate.Reason{{Subject: "the plan", Rule: "tf:no-change", Tier: 1}}; tier != 1 || !slices.Equal(rs, want) {
		t.Fatalf("tier %d %v", tier, rs)
	}
	if d.Items != nil {
		t.Fatal("PlanTier wrote to the caller's description")
	}
}

// A caller's fact protected is never read: explain and registration set it from the core's protection.
func TestTheCoreSetsTheProtectedFact(t *testing.T) {
	it := resourceItem(gate.Resource{Address: "aws_instance.b", Type: "aws_instance", Actions: []string{"delete"}})
	d := sweepDescription([]describe.Item{it}, false)
	d.Subject.Facts["protected"] = false
	if _, tier := gate.PlanTier(d, true, false, gate.DefaultPolicy(), nil); tier != 3 {
		t.Fatalf("a caller's protected: false lowered a protected destroy: tier %d", tier)
	}
	if d.Subject.Facts["protected"] != false {
		t.Fatal("PlanTier wrote to the caller's description")
	}
}
