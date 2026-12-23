package product

import (
	"reflect"
	"strings"
	"testing"
)

func TestLegacyDefaults(t *testing.T) {
	n := Names{}
	if !n.Legacy() || n.Group() != "clearance.hangar.io" || n.Key("rendered") != "clearance.hangar.io/rendered" ||
		n.PredicateType() != LegacyPredicateType || n.KindPrefix() != LegacyKindPrefix ||
		n.CRD("clearancegrants") != "clearancegrants.clearance.hangar.io" {
		t.Fatalf("the zero value is not the legacy names: %+v", n)
	}
	m, err := NewMigration("", "")
	if err != nil || m.Active() || m.Step != 0 || !m.StampLegacy() || m.StampNew() || !m.WriteLegacy() || m.WriteNew() ||
		m.RemoveLegacy() || !m.Primary().Legacy() {
		t.Fatalf("no domain must be today's behaviour: %+v %v", m, err)
	}
	if m, _ := NewMigration(LegacyDomain, "3"); m.Active() {
		t.Fatal("the legacy domain named explicitly is no migration")
	}
}

func TestDerivedNames(t *testing.T) {
	n, err := New("clearance.example")
	if err != nil {
		t.Fatal(err)
	}
	if n.Group() != "clearance.example" || n.Key("active") != "clearance.example/active" ||
		n.PredicateType() != "https://clearance.example/change-attestation/v1" || n.KindPrefix() != "example.clearance." ||
		n.CRD("clearancegrants") != "clearancegrants.clearance.example" {
		t.Fatalf("derived: %+v %s %s", n, n.PredicateType(), n.KindPrefix())
	}
}

func TestBadInputs(t *testing.T) {
	for _, d := range []string{"Clearance.Example", "example", "-x.example", "a..b", "https://clearance.example", "x/y.z",
		strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 101) + "example"} {
		if _, err := New(d); err == nil {
			t.Errorf("%q accepted", d)
		}
	}
	for _, s := range []string{"0", "4", "two"} {
		if _, err := ParseStep(s); err == nil {
			t.Errorf("step %q accepted", s)
		}
	}
}

func TestSteps(t *testing.T) {
	type row struct {
		stampOld, stampNew, writeOld, writeNew, primaryNew, remove bool
		keys                                                       []string
	}
	want := map[string]row{
		"1": {true, false, true, true, false, false, []string{"clearance.hangar.io/rendered", "clearance.example/rendered"}},
		"2": {true, true, true, true, true, false, []string{"clearance.example/rendered", "clearance.hangar.io/rendered"}},
		"3": {false, true, false, true, true, true, []string{"clearance.example/rendered", "clearance.hangar.io/rendered"}},
	}
	for s, w := range want {
		m, err := NewMigration("clearance.example", s)
		if err != nil {
			t.Fatal(err)
		}
		got := row{m.StampLegacy(), m.StampNew(), m.WriteLegacy(), m.WriteNew(), !m.Primary().Legacy(), m.RemoveLegacy(), m.StampKeys("rendered")}
		if !reflect.DeepEqual(got, w) {
			t.Errorf("step %s: %+v, want %+v", s, got, w)
		}
	}
}

func TestEnv(t *testing.T) {
	t.Setenv(EnvDomain, "clearance.example")
	t.Setenv(EnvStep, "2")
	m, err := FromEnv()
	if err != nil || m.Names.Domain != "clearance.example" || m.Step != Step2 {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestAcceptedPredicateTypes(t *testing.T) {
	n, _ := New("clearance.example")
	got := AcceptedPredicateTypes(n, Names{})
	if !reflect.DeepEqual(got, []string{LegacyPredicateType, "https://clearancehq.dev/change-attestation/v1",
		"https://clearance.example/change-attestation/v1"}) {
		t.Fatal(got)
	}
}

// The SDK-1 schema base derives from the same domain: the legacy base by default, https://D/schemas/ with D set.
func TestSchemaBaseFollowsTheDomain(t *testing.T) {
	if got := (Names{}).SchemaBase(); got != LegacySchemaBase {
		t.Fatal(got)
	}
	n, err := New("clearance.example")
	if err != nil {
		t.Fatal(err)
	}
	if got := n.SchemaBase(); got != "https://clearance.example/schemas/" {
		t.Fatal(got)
	}
}

// The compiled-in default is clearancehq.dev (docs/adr/0004): what a new install is told to name, and the schema ids.
func TestTheDefaultIsTheProductDomain(t *testing.T) {
	n := Default()
	if n.Legacy() || n.Group() != "clearancehq.dev" || n.PredicateType() != "https://clearancehq.dev/change-attestation/v1" ||
		n.KindPrefix() != "dev.clearancehq." || n.SchemaBase() != "https://clearancehq.dev/schemas/" {
		t.Fatalf("the default: %+v %s %s %s", n, n.PredicateType(), n.KindPrefix(), n.SchemaBase())
	}
	if got := AcceptedPredicateTypes(); !reflect.DeepEqual(got, []string{LegacyPredicateType, "https://clearancehq.dev/change-attestation/v1"}) {
		t.Fatalf("a verifier with no domain accepts %v", got)
	}
}

func TestUnnamed(t *testing.T) {
	for _, d := range []string{"", "  "} {
		if Named(d) {
			t.Errorf("%q counts as named", d)
		}
	}
	for _, d := range []string{LegacyDomain, "clearance.example"} {
		if !Named(d) {
			t.Errorf("%q does not count as named", d)
		}
	}
	m := Unnamed(ChartLine)
	for _, want := range []string{"productDomain", EnvDomain, "a new install sets productDomain: clearancehq.dev;",
		"an existing install keeps its names with productDomain: clearance.hangar.io"} {
		if !strings.Contains(strings.ToLower(m), strings.ToLower(want)) {
			t.Errorf("the message lacks %q: %s", want, m)
		}
	}
	m = Unnamed(EnvLine, EnvStepLine(Step3))
	for _, want := range []string{"sets CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev and CLEARANCE_DOMAIN_STEP=3;",
		"with CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io"} {
		if !strings.Contains(m, want) {
			t.Errorf("the environment form lacks %q: %s", want, m)
		}
	}
}

// SEP-18 (D-1): every reader takes a gate key under both prefixes at every step, the primary's first; writers set the
// legacy key at step 1, both at step 2 and the domain's alone at step 3. A value read under the legacy key at step 3 is
// a deprecated read. With no migration (or the legacy domain by name) there is one legacy key.
func TestKeysFollowTheSteps(t *testing.T) {
	const old, nu = "clearance.hangar.io/protected", "clearance.example/protected"
	want := map[string]struct {
		read, write []string
		deprecated  bool
	}{
		"":  {[]string{old}, []string{old}, false},
		"1": {[]string{old, nu}, []string{old}, false},
		"2": {[]string{nu, old}, []string{nu, old}, false},
		"3": {[]string{nu, old}, []string{nu}, true},
	}
	for s, w := range want {
		d := "clearance.example"
		if s == "" {
			d = LegacyDomain
		}
		m, err := NewMigration(d, s)
		if err != nil {
			t.Fatal(err)
		}
		if got := m.ReadKeys("protected"); !reflect.DeepEqual(got, w.read) {
			t.Errorf("step %q: read %v, want %v", s, got, w.read)
		}
		if got := m.WriteKeys("protected"); !reflect.DeepEqual(got, w.write) {
			t.Errorf("step %q: write %v, want %v", s, got, w.write)
		}
		if m.LegacyReadDeprecated() != w.deprecated {
			t.Errorf("step %q: deprecated %v", s, m.LegacyReadDeprecated())
		}
		// Each prefix alone is read at every step; only the legacy one at step 3 is a deprecated read.
		for _, k := range []string{old, nu} {
			if !m.Active() && k == nu {
				continue
			}
			v, dep := m.Lookup(map[string]string{k: "x"}, "protected")
			if v != "x" || dep != (w.deprecated && k == old) {
				t.Errorf("step %q: Lookup under %s = %q, %v", s, k, v, dep)
			}
			on, dep := m.LookupTrue(map[string]string{k: "true"}, "protected")
			if !on || dep != (w.deprecated && k == old) {
				t.Errorf("step %q: LookupTrue under %s = %v, %v", s, k, on, dep)
			}
		}
		if m.Active() {
			// Fail closed: "true" under either key wins over "false" under the other.
			for _, kv := range []map[string]string{{old: "true", nu: "false"}, {old: "false", nu: "true"}} {
				if on, _ := m.LookupTrue(kv, "protected"); !on {
					t.Errorf("step %q: %v reads as unprotected", s, kv)
				}
			}
			// The primary wins for a plain value.
			if v, _ := m.Lookup(map[string]string{old: "a", nu: "b"}, "protected"); v != map[bool]string{true: "b", false: "a"}[m.Step >= Step2] {
				t.Errorf("step %q: the primary's value is not first: %q", s, v)
			}
		}
	}
}

func TestComponentKeysAndWebhookNames(t *testing.T) {
	n, _ := New("clearance.example")
	if got := n.ComponentKey("observe-k8s", "beat"); got != "observe-k8s.clearance.example/beat" {
		t.Errorf("component key %s", got)
	}
	if got := (Names{}).ComponentKey("observe-k8s", "beat"); got != "observe-k8s.clearance.hangar.io/beat" {
		t.Errorf("legacy component key %s", got)
	}
	if got := n.WebhookName("grant-expiry"); got != "grant-expiry.clearance.example" || strings.Count(got, ".") < 2 {
		t.Errorf("webhook name %s", got)
	}
	if got := (Names{}).WebhookName("grant-expiry"); got != LegacyDomain {
		t.Errorf("legacy webhook name %s", got)
	}
}
