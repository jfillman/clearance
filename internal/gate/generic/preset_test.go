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
