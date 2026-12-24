package generic

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// SDK-13: describe.map may be a mapping preset instead of CEL members (internal/kinds/presets).
func TestAPresetMap(t *testing.T) {
	dir := t.TempDir()
	out := `{"changes": [{"api": "apps/v1", "kind": "Deployment", "namespace": "shop", "name": "web", "change": "MODIFIED"},
	  {"api": "v1", "kind": "Secret", "namespace": "shop", "name": "db", "change": "unchanged"},
	  {"api": "v1", "kind": "Service", "namespace": "shop", "name": "canary", "change": "ADDED"}]}`
	if err := os.WriteFile(filepath.Join(dir, "out.json"), []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	base := `apiVersion: clearance.gate/v1
provider: x-ci
kind: {name: com.example.x}
target: {scope: s, environment: e, app: a}
describe:
  input: out.json
  items: output.changes
  map: {preset: operations, type: [api, kind], id: [namespace, name], action: change}
`
	if err := os.WriteFile(filepath.Join(dir, "gate.yaml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := Load(filepath.Join(dir, "gate.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := g.Describe(context.Background(), nil, in(), os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range res.Description.Items {
		got = append(got, it.Op+" "+it.Type+" "+it.ID)
	}
	if !slices.Equal(got, []string{"update apps/v1/Deployment shop/web", "create v1/Service shop/canary"}) {
		t.Fatalf("%v", got)
	}
	// An action the preset does not know refuses the describe step.
	bad := strings.Replace(out, "ADDED", "OWNERSHIP", 1)
	_ = os.WriteFile(filepath.Join(dir, "out.json"), []byte(bad), 0o600)
	if _, err := g.Describe(context.Background(), nil, in(), os.Stderr); err == nil || !strings.Contains(err.Error(), "OWNERSHIP") {
		t.Fatalf("an unknown action: %v", err)
	}
	// The schema and the decoder refuse a preset with what it does not take, or CEL members beside it.
	for name, doc := range map[string]string{
		"an unknown preset":       strings.Replace(base, "preset: operations", "preset: rows", 1),
		"op and action":           strings.Replace(base, "action: change}", "action: change, op: create}", 1),
		"CEL beside a preset":     strings.Replace(base, "action: change}", "action: change, attrs: \"{}\"}", 1),
		"diff with an action":     strings.Replace(base, "preset: operations", "preset: diff", 1),
		"a type that is a string": strings.Replace(base, "type: [api, kind]", "type: kind", 1),
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// where reads numbers and booleans as a tool writes them, in JSON and in YAML: a large number is not "1e+06", which
// matched nothing and left a change with no items. A member that is not there refuses the describe step.
func TestAPresetWhereReadsNumbersAndBooleans(t *testing.T) {
	dir := t.TempDir()
	describe := func(format, where, out string) ([]string, error) {
		t.Helper()
		doc := `apiVersion: clearance.gate/v1
provider: x-ci
kind: {name: com.example.x}
target: {scope: s, environment: e, app: a}
describe:
  input: out
  format: ` + format + `
  items: ` + map[string]string{"json": "output", "yaml": "output[0]"}[format] + `
  map: {preset: operations, op: create, where: {` + where + `}}
`
		for name, body := range map[string]string{"gate.yaml": doc, "out": out} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		g, err := Load(filepath.Join(dir, "gate.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		res, err := g.Describe(context.Background(), nil, in(), os.Stderr)
		if err != nil {
			return nil, err
		}
		var ids []string
		for _, it := range res.Description.Items {
			ids = append(ids, it.ID)
		}
		return ids, nil
	}
	for _, format := range []string{"json", "yaml"} { // JSON is YAML too
		for _, n := range []string{"1000000", "1000000.0", "1e+06"} {
			got, err := describe(format, `n: "1000000"`, `[{"type": "t", "id": "x", "n": `+n+`}, {"type": "t", "id": "y", "n": 1000001}]`)
			if err != nil || !slices.Equal(got, []string{"x"}) {
				t.Errorf("%s, n %s: %v %v", format, n, got, err)
			}
		}
		got, err := describe(format, `pending: "true"`, `[{"type": "t", "id": "x", "pending": true}, {"type": "t", "id": "y", "pending": false}]`)
		if err != nil || !slices.Equal(got, []string{"x"}) {
			t.Errorf("%s, a boolean: %v %v", format, got, err)
		}
		if got, err := describe(format, `meta.state: Pending`, `[{"type": "t", "id": "x"}]`); err == nil {
			t.Errorf("%s, no parent: %v", format, got)
		}
	}
}
