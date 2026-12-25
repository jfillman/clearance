package gate_test

// SDK-13 Done when 1: the Terraform tier table written as rule rows gives the same tiers as the same table written
// in CEL, on every fixture (the tier-table cases, the recorded plans in testdata, and generated plans), and both give
// the tiers planTier gives (the embedded kind's rules, SDK-6) and those of the Go table before SDK-6 (legacyPlanTier,
// terraform_pack_test.go).

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/tfplan"
)

// terraformCELKind is the Terraform table as an author would write it in CEL, without rows, written independently of
// the row compiler (no allUnder, no rule types).
func terraformCELKind(t *testing.T, p gate.Policy) *kinds.Compiled {
	t.Helper()
	b, err := kinds.Builtin(kinds.TerraformPlan)
	if err != nil {
		t.Fatal(err)
	}
	k := b.Kind
	k.Tests = nil // the embedded kind's fixtures are for its own rules
	three := func(n int) *int { return &n }
	k.ItemRules = []kinds.ItemRule{
		{Name: "tf:destroy", When: `item.op == "delete"`, Tier: three(3)},
		{Name: "tf:replace", When: `item.op == "replace"`, Tier: three(3)},
	}
	for _, r := range p.TFTier3Types {
		q, _ := json.Marshal(r.Types)
		k.ItemRules = append(k.ItemRules, kinds.ItemRule{Name: "tf-type:" + r.Category, When: fmt.Sprintf("glob(item.type, %s)", q), Tier: three(3)})
	}
	tags, _ := json.Marshal(p.TFTagFields)
	k.ItemRules = append(k.ItemRules, kinds.ItemRule{Name: "tf:tag-only", Tier: three(1),
		When: fmt.Sprintf(`item.op == "update" && has(item.fields) && item.fields.size() > 0 && item.fields.all(f, %s.exists(p, f == p || f.startsWith(p + "/")))`, tags)})
	k.ChangeRules = []kinds.ChangeRule{
		{Name: "tf:targeted", When: "has(change.subject.facts.targeted) && change.subject.facts.targeted", Raise: three(1), Floor: three(2)},
		{Name: "tf:replace-requested", When: `change.items.exists(i, has(i.attrs.actionReason) && i.attrs.actionReason == "replace_by_request")`, Raise: three(1), Floor: three(2)},
	}
	raw, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := kinds.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func planDescription(t *testing.T, rs []gate.Resource, targeted bool) *describe.Description {
	t.Helper()
	d := &describe.Description{
		Subject: describe.Subject{Kind: kinds.TerraformPlan, Version: 1, RootFn: describe.RootPlan1, Root: strings.Repeat("a", 64),
			Facts: map[string]any{
				"workspace": map[string]any{"backend": "s3", "key": "network/lab/terraform.tfstate", "name": "default"},
				"versions":  map[string]any{"terraform": "1.9.8", "providers": map[string]any{}},
				"targeted":  targeted, "planJsonDigest": planJSON, "variableSetDigest": varSet,
			}},
		Target:      describe.Target{Environment: "lab"},
		Items:       gate.PlanItemsForTest(rs),
		Source:      describe.Source{Repo: "example/infra", Commit: strings.Repeat("0", 40)},
		DescribedBy: describe.DescribedBy{Provider: "terraform-gate"},
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("the fixture is not a description: %v", err)
	}
	return d
}

type tfFixture struct {
	name     string
	rs       []gate.Resource
	targeted bool
}

func tfres(addr, typ string, actions []string, fields ...string) gate.Resource {
	return gate.Resource{Address: addr, Type: typ, Actions: actions, Fields: fields}
}

// tableFixtures are the plans of TestTheTerraformTierTable, as resources.
func tableFixtures() []tfFixture {
	requested := tfres("aws_instance.b", "aws_instance", replace)
	requested.ActionReason = "replace_by_request"
	return []tfFixture{
		{"destroy", []gate.Resource{tfres("aws_instance.bastion", "aws_instance", destroy)}, false},
		{"replace", []gate.Resource{tfres("aws_instance.bastion", "aws_instance", replace)}, false},
		{"create-before-destroy", []gate.Resource{tfres("aws_instance.b", "aws_instance", []string{"create", "delete"})}, false},
		{"iam", []gate.Resource{tfres("aws_iam_role.ci", "aws_iam_role", create)}, false},
		{"a tag on iam", []gate.Resource{tfres("aws_iam_role.ci", "aws_iam_role", update, "/tags/Owner")}, false},
		{"security group rule", []gate.Resource{tfres(`module.net.aws_security_group_rule.web["443"]`, "aws_security_group_rule", update, "/cidr_blocks/0")}, false},
		{"network acl", []gate.Resource{tfres("aws_network_acl.private", "aws_network_acl", update, "/ingress")}, false},
		{"kms", []gate.Resource{tfres("aws_kms_key.state", "aws_kms_key", create)}, false},
		{"database", []gate.Resource{tfres("aws_db_instance.main", "aws_db_instance", update, "/instance_class")}, false},
		{"google firewall", []gate.Resource{tfres("google_compute_firewall.ssh", "google_compute_firewall", update, "/source_ranges")}, false},
		{"tag-only", []gate.Resource{tfres("aws_vpc.lab", "aws_vpc", update, "/tags/Owner", "/tags_all/Owner")}, false},
		{"description-only", []gate.Resource{tfres("aws_ec2_managed_prefix_list.office", "aws_ec2_managed_prefix_list", update, "/description")}, false},
		{"beyond tags", []gate.Resource{tfres("aws_vpc.lab", "aws_vpc", update, "/tags/Owner", "/enable_dns_hostnames")}, false},
		{"create", []gate.Resource{tfres("aws_subnet.c", "aws_subnet", create)}, false},
		{"update naming no fields", []gate.Resource{tfres("aws_vpc.lab", "aws_vpc", update)}, false},
		{"no change", []gate.Resource{tfres("aws_vpc.lab", "aws_vpc", noop)}, false},
		{"target lifts tag-only", []gate.Resource{tfres("aws_vpc.lab", "aws_vpc", update, "/tags/Owner")}, true},
		{"target lifts 2 to 3", []gate.Resource{tfres("aws_subnet.c", "aws_subnet", create)}, true},
		{"target on no change", nil, true},
		{"-replace", []gate.Resource{requested}, false},
	}
}

// recordedFixtures are the plans in testdata, through the Terraform gate's own subject builder.
func recordedFixtures(t *testing.T) []tfFixture {
	t.Helper()
	var out []tfFixture
	for _, p := range []string{"../tfplan/testdata/create.json", "../tfplan/testdata/destroy.json", "../tfplan/testdata/replace.json",
		"../tfplan/testdata/tag-only.json", "../tfplan/testdata/update.json", "../hcprun/testdata/plan.json"} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, targeted := range []bool{false, true} {
			s, err := tfplan.Compute([]byte("the saved plan"), raw, tfplan.Options{Targeted: targeted})
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			out = append(out, tfFixture{fmt.Sprintf("%s targeted=%v", p, targeted), s.Resources, targeted})
		}
	}
	return out
}

// generatedFixtures are random plans over the table's types, actions, fields and -replace.
func generatedFixtures(n int, seed uint64) []tfFixture {
	rng := rand.New(rand.NewPCG(seed, 13))
	types := []string{"aws_instance", "aws_vpc", "aws_subnet", "aws_s3_bucket", "google_storage_bucket", "azurerm_linux_virtual_machine",
		"kubernetes_deployment", "aws_iam_role", "aws_iam_policy_attachment", "aws_security_group", "aws_vpc_security_group_ingress_rule",
		"aws_network_acl_rule", "aws_kms_alias", "google_kms_crypto_key", "azurerm_key_vault_secret", "aws_db_instance", "aws_rds_cluster",
		"google_sql_database", "azurerm_mssql_server", "google_project_iam_member", "kubernetes_cluster_role_binding", "aws_lambda_permission",
		"aws_s3_bucket_policy", "azuread_group", "aws_ssoadmin_permission_set", "aws_organizations_policy_attachment"}
	actions := [][]string{create, update, update, update, destroy, replace, {"create", "delete"}, noop, {"read"}}
	fields := []string{"/tags", "/tags/Owner", "/tags_all/Env", "/labels/team", "/description", "/ami", "/instance_type", "/tagsx", "/descriptions", "/ingress/0/cidr"}
	var out []tfFixture
	for i := range n {
		var rs []gate.Resource
		for j := range rng.IntN(6) {
			typ := types[rng.IntN(len(types))]
			res := gate.Resource{Address: fmt.Sprintf("%s.r%d", typ, j), Type: typ, Actions: actions[rng.IntN(len(actions))]}
			if slices.Equal(res.Actions, update) {
				for _, f := range fields {
					if rng.IntN(4) == 0 {
						res.Fields = append(res.Fields, f)
					}
				}
			}
			switch rng.IntN(6) {
			case 0:
				res.ActionReason = "replace_by_request"
			case 1:
				res.ActionReason = "replace_because_tainted"
			}
			rs = append(rs, res)
		}
		out = append(out, tfFixture{fmt.Sprintf("generated %d", i), rs, rng.IntN(4) == 0})
	}
	return out
}

func TestTheTerraformRowsAreTheCELAndTheGo(t *testing.T) {
	pol := baseline
	rows, err := gate.TerraformRowsKind(pol)
	if err != nil {
		t.Fatal(err)
	}
	cel := terraformCELKind(t, pol)
	fixtures := append(append(tableFixtures(), recordedFixtures(t)...), generatedFixtures(3000, 1)...)
	tiers := map[int]int{}
	for _, f := range fixtures {
		d := planDescription(t, f.rs, f.targeted)
		er, err1 := rows.Evaluate(d)
		ec, err2 := cel.Evaluate(d)
		if err1 != nil || err2 != nil {
			t.Fatalf("%s: rows %v, CEL %v", f.name, err1, err2)
		}
		if er.Tier != ec.Tier || !slices.Equal(er.Rules(), ec.Rules()) {
			t.Fatalf("%s: rows give tier %d %v, CEL tier %d %v", f.name, er.Tier, er.Rules(), ec.Tier, ec.Rules())
		}
		for i := range er.Items {
			if er.Items[i].Tier != ec.Items[i].Tier {
				t.Fatalf("%s: %s: rows tier %d, CEL tier %d", f.name, er.Items[i].ID, er.Items[i].Tier, ec.Items[i].Tier)
			}
		}
		core, err := gate.KindTierForTest(rows, d, pol)
		if err != nil {
			t.Fatal(err)
		}
		if kindTier := gate.PlanTierForTest(d, pol); core != kindTier {
			t.Fatalf("%s: the rows give tier %d in the core, the embedded kind %d (%v)", f.name, core, kindTier, er.Rules())
		}
		if _, goTier := legacyPlanTier(d, true, f.targeted, pol, nil); core != goTier {
			t.Fatalf("%s: the rows give tier %d in the core, the Go table %d (%v)", f.name, core, goTier, er.Rules())
		}
		tiers[core]++
	}
	// The fixtures reach every tier, so the comparison is not vacuous.
	for _, tier := range []int{1, 2, 3} {
		if tiers[tier] == 0 {
			t.Fatalf("no fixture gives tier %d: %v", tier, tiers)
		}
	}
}

// A GatePolicy that sets its own TFTier3Types, TFTagFields or TFTier2Types gets rows with exactly that effect, the
// effect planKind gives the embedded kind.
func TestTerraformRowsFollowThePolicy(t *testing.T) {
	pol := baseline
	pol.TFTier3Types = []gate.TypeRule{{Category: "storage", Types: []string{"aws_s3_*", "google_storage_*"}}}
	pol.TFTagFields = []string{"/tags"}
	pol.TFTier2Types = []string{"aws_vpc"}
	rows, err := gate.TerraformRowsKind(pol)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range append(tableFixtures(), generatedFixtures(2000, 2)...) {
		d := planDescription(t, f.rs, f.targeted)
		core, err := gate.KindTierForTest(rows, d, pol)
		if err != nil {
			t.Fatal(err)
		}
		if kindTier := gate.PlanTierForTest(d, pol); core != kindTier {
			t.Fatalf("%s: rows %d, the policy's kind %d", f.name, core, kindTier)
		}
		if _, goTier := legacyPlanTier(d, true, f.targeted, pol, nil); core != goTier {
			t.Fatalf("%s: rows %d, Go %d", f.name, core, goTier)
		}
	}
}

// A plan at a description's limit (describe.MaxItems resources, and the most fields one resource may name) keeps the tier
// and the reasons of the Go table: no rule runs into the CEL cost limit, which would raise the plan to tier 3. The times are
// logged beside the Go table's.
func TestAPlanAtTheLimitKeepsItsTier(t *testing.T) {
	tags := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("/tags/key-%03d", i)
		}
		return out
	}
	full := func(res func(i int) gate.Resource) []gate.Resource {
		out := make([]gate.Resource, describe.MaxItems)
		for i := range out {
			out[i] = res(i)
		}
		return out
	}
	addr := func(i int) string { return fmt.Sprintf("module.net[%d].aws_vpc.lab", i) }
	last := func(rs []gate.Resource, r gate.Resource) []gate.Resource { return append(rs[:len(rs)-1], r) }
	tagged := func(i int) gate.Resource { return tfres(addr(i), "aws_vpc", update, "/tags/Owner", "/tags_all/Owner") }
	requested := tfres("aws_instance.b", "aws_instance", replace)
	requested.ActionReason = "replace_by_request"
	for _, f := range []struct {
		tfFixture
		protected bool
		tier      int
	}{
		{tfFixture{"tags only", full(tagged), false}, true, 1},
		{tfFixture{"40 tags each", full(func(i int) gate.Resource { return tfres(addr(i), "aws_vpc", update, tags(40)...) }), false}, true, 1},
		{tfFixture{"one with the most fields", last(full(tagged), tfres("aws_vpc.last", "aws_vpc", update, tags(describe.MaxFields)...)), false}, true, 1},
		{tfFixture{"creates", full(func(i int) gate.Resource { return tfres(addr(i), "aws_vpc", create) }), false}, true, 2},
		{tfFixture{"tags only, targeted", full(tagged), true}, true, 2},
		{tfFixture{"tags only, the last is -replace, not protected", last(full(tagged), requested), false}, false, 3},
		{tfFixture{"tags only, the last destroys", last(full(tagged), tfres("aws_vpc.last", "aws_vpc", destroy)), false}, true, 3},
	} {
		d := planDescription(t, f.rs, f.targeted)
		if len(d.Items) != describe.MaxItems {
			t.Fatalf("%s: %d items", f.name, len(d.Items))
		}
		start := time.Now()
		got, tier := gate.PlanTier(d, f.protected, f.targeted, baseline, nil)
		kind := time.Since(start)
		start = time.Now()
		want, goTier := legacyPlanTier(d, f.protected, f.targeted, baseline, nil)
		table := time.Since(start)
		if tier != f.tier || goTier != f.tier || !slices.Equal(got, want) {
			t.Errorf("%s: the kind gives tier %d, the Go table %d, want %d; the same reasons: %v", f.name, tier, goTier, f.tier, slices.Equal(got, want))
		}
		t.Logf("%s: the kind %s, the Go table %s", f.name, kind.Round(time.Microsecond), table.Round(time.Microsecond))
	}
}
