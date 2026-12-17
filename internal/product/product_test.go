package product

import (
	"reflect"
	"strings"
	"testing"
)

func TestLegacyDefaults(t *testing.T) {
	n := Default()
	if !n.Legacy() || n.Group() != "clearance.hangar.io" || n.Key("rendered") != "clearance.hangar.io/rendered" ||
		n.PredicateType() != LegacyPredicateType || n.KindPrefix() != LegacyKindPrefix ||
		n.CRD("clearancegrants") != "clearancegrants.clearance.hangar.io" {
		t.Fatalf("the default is not the legacy names: %+v", n)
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
	if !reflect.DeepEqual(got, []string{LegacyPredicateType, "https://clearance.example/change-attestation/v1"}) {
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

func TestUnsetWarning(t *testing.T) {
	for _, d := range []string{"", "  "} {
		w := UnsetWarning(d, ChartLine(LegacyDomain))
		for _, want := range []string{"productDomain", EnvDomain, NextDefaultDomain, "set productDomain: clearance.hangar.io before"} {
			if !strings.Contains(w, want) {
				t.Errorf("%q: the warning lacks %q: %s", d, want, w)
			}
		}
	}
	if w := UnsetWarning("", EnvLine(LegacyDomain)); !strings.Contains(w, "set CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io before") {
		t.Errorf("the environment line: %s", w)
	}
	for _, d := range []string{LegacyDomain, "clearance.example"} {
		if w := UnsetWarning(d, ChartLine(LegacyDomain)); w != "" {
			t.Errorf("%q is set, and warned: %s", d, w)
		}
	}
	if _, err := New(NextDefaultDomain); err != nil {
		t.Errorf("the announced default is not a product domain: %v", err)
	}
}
