package decide_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/decide/decidetest"
)

func fixtureData(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(decidetest.FixtureBundle())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A bundle whose source does not answer loads degraded: its tools are refused (R000) without counting against the
// session, and a whole reload restores them.
func TestADegradedBundleFailsClosedUntilReloaded(t *testing.T) {
	data := fixtureData(t)
	down := func(string, decide.SourceSpec) ([]byte, string, error) {
		return nil, "", &decide.SourceUnavailable{Err: errors.New("connection refused")}
	}
	b, err := decide.LoadBundle(data, down)
	if err != nil {
		t.Fatal(err)
	}
	if !b.Degraded() || len(b.Unavailable) == 0 || string(b.Data()) != string(data) {
		t.Fatalf("%+v", b.Unavailable)
	}
	e, err := decide.New(decide.Options{Bundles: []*decide.Bundle{b}, Environments: decidetest.Environments()})
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Degraded(); len(d) != 1 || d[0] != b {
		t.Fatalf("%v", d)
	}
	if names := e.BundleNames(); len(names) != 1 || names[0] != b.Spec.Name {
		t.Fatalf("%v", names)
	}
	r := decideJSON(t, e, "glidepath.runs.list", `{"app":"x"}`)
	if r.Decision || r.Context.Rule != "R000" || r.Context.Spend.Denial || r.Context.Tier == nil ||
		!strings.Contains(r.Context.Message, "is unavailable") || !strings.Contains(r.Context.Message, b.Spec.Name) {
		t.Fatalf("%+v", r.Context)
	}
	if got := e.Policy().Bundles; len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	// A core tool is still decided while the bundle is down.
	if ok := decideJSON(t, e, "catalog.read", `{"query":"x"}`); !ok.Decision {
		t.Fatalf("%+v", ok.Context)
	}

	// A reload with a bundle that is not loaded is refused, and the degraded policy stays in force.
	whole := decidetest.Bundle(t)
	other := *whole
	other.Spec.Name = "other"
	if err := e.Reload(&other); err == nil {
		t.Fatal("reloaded a bundle that was never loaded")
	}
	if len(e.Degraded()) != 1 {
		t.Fatal("a refused reload changed the policy")
	}
	if err := e.Reload(whole); err != nil {
		t.Fatal(err)
	}
	if len(e.Degraded()) != 0 {
		t.Fatalf("%v", e.Degraded())
	}
	r = decideJSON(t, e, "glidepath.runs.list", `{"app":"x"}`)
	if r.Context.Rule == "R000" {
		t.Fatalf("still failing closed after a whole reload: %+v", r.Context)
	}
}

func TestLoadBundleFailsOnABadSource(t *testing.T) {
	data := fixtureData(t)
	good, err := os.ReadFile(decidetest.FixtureSource())
	if err != nil {
		t.Fatal(err)
	}
	serve := func(doc []byte, err error) decide.Fetch {
		return func(string, decide.SourceSpec) ([]byte, string, error) { return doc, "test", err }
	}
	for _, c := range []struct {
		name  string
		data  []byte
		fetch decide.Fetch
		want  string
	}{
		{"no fetch configured", data, nil, "no source is configured"},
		{"fetch fails for good", data, serve(nil, errors.New("bad config")), "bad config"},
		{"document is not JSON", data, serve([]byte("{"), nil), "source"},
		{"document has no version", data, serve([]byte(`{}`), nil), "no integer version"},
		{"version is not an integer", data, serve([]byte(`{"contractVersion":"1"}`), nil), "no integer version"},
		{"version is a float", data, serve([]byte(`{"contractVersion":1.5}`), nil), "no integer version"},
		{"version is not listed", data, serve([]byte(`{"contractVersion":99}`), nil), "is version 99"},
		{"bundle is not JSON", []byte(`{`), serve(good, nil), "decide"},
		{"empty bundle", []byte(``), serve(good, nil), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := decide.LoadBundle(c.data, c.fetch)
			if err == nil || b != nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v %v, want an error containing %q", b, err, c.want)
			}
		})
	}
	if _, err := decide.LoadBundle(data, serve(good, nil)); err != nil {
		t.Fatalf("the unmodified fixture must load: %v", err)
	}
}

func TestAFixtureBundleToolIsDecidedUnderTheSameRules(t *testing.T) {
	e := engine(t)
	if got := e.Rules(); len(got) == 0 {
		t.Fatal("no rules")
	}
	if e.RuleBundle("R021") == "" && e.RuleBundle(e.Rules()[len(e.Rules())-1].ID) == "" {
		t.Error("a bundle's rules name their bundle")
	}
	if len(e.BundleNames()) != 1 {
		t.Errorf("%v", e.BundleNames())
	}
	// A bundle tool is decided under the same rules as a core one: an unlisted session tool is refused.
	r := decideJSON(t, e, "glidepath.runs.list", `{"app":"x"}`)
	if r.Decision || r.Context.Rule == "" {
		t.Fatalf("%+v", r.Context)
	}
}
