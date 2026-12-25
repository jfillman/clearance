package presets

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/describe"
)

func load(t *testing.T, path string) any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func ops(items []describe.Item) []string {
	var out []string
	for _, it := range items {
		out = append(out, it.Op+" "+it.Type+" "+it.ID)
	}
	return out
}

func TestProposeOnTheSamples(t *testing.T) {
	for _, tc := range []struct {
		sample string
		path   []string
		m      Map
		items  []string
	}{
		{"testdata/flyway-info.json", []string{"migrations"},
			Map{Preset: Operations, Type: []string{"type"}, ID: []string{"version"}, Op: "create", Where: map[string]string{"state": "Pending"}},
			[]string{"create SQL 2", "create SQL 3"}},
		{"testdata/helm-diff.json", nil,
			Map{Preset: Operations, Type: []string{"api", "kind"}, ID: []string{"namespace", "name"}, Action: "change"},
			[]string{"update apps/v1/Deployment shop/web", "update v1/ConfigMap shop/web-config", "create v1/Service shop/web-canary",
				"delete rbac.authorization.k8s.io/v1/ClusterRole web-reader"}},
	} {
		v := load(t, tc.sample)
		p, err := Propose(v)
		if err != nil {
			t.Fatalf("%s: %v", tc.sample, err)
		}
		a, _ := json.Marshal(p.Map)
		b, _ := json.Marshal(tc.m)
		if !slices.Equal(p.Path, tc.path) || !bytes.Equal(a, b) {
			t.Fatalf("%s: %v %s, want %v %s", tc.sample, p.Path, a, tc.path, b)
		}
		list, err := p.List(v)
		if err != nil {
			t.Fatal(err)
		}
		items, err := p.Map.Items(list)
		if err != nil {
			t.Fatal(err)
		}
		if got := ops(items); !slices.Equal(got, tc.items) {
			t.Fatalf("%s: %v, want %v", tc.sample, got, tc.items)
		}
	}
}

func TestTheDiffPreset(t *testing.T) {
	list := []any{
		map[string]any{"type": "user", "id": "a", "after": map[string]any{"role": "x"}},
		map[string]any{"type": "user", "id": "b", "before": map[string]any{"role": "x"}},
		map[string]any{"type": "user", "id": "c", "before": map[string]any{"role": "x", "mail": "m"}, "after": map[string]any{"role": "y", "mail": "m"}},
		map[string]any{"type": "user", "id": "d", "before": map[string]any{"role": "x"}, "after": map[string]any{"role": "x"}},
		map[string]any{"type": "flag", "id": "e", "before": "on", "after": "off"},
	}
	items, err := Map{Preset: Diff}.Items(list)
	if err != nil {
		t.Fatal(err)
	}
	if got := ops(items); !slices.Equal(got, []string{"create user a", "delete user b", "update user c", "update flag e"}) {
		t.Fatalf("%v", got)
	}
	if !slices.Equal(items[2].Fields, []string{"/role"}) || items[3].Fields != nil {
		t.Fatalf("fields: %v %v", items[2].Fields, items[3].Fields)
	}
	// Values never become items: only pointers.
	b, _ := json.Marshal(items)
	if strings.Contains(string(b), `"y"`) || strings.Contains(string(b), "off") {
		t.Fatalf("a value reached the items: %s", b)
	}
}

// Negative: what a preset cannot read is an error, never a guess.
func TestAPresetRefusesWhatItCannotRead(t *testing.T) {
	for name, tc := range map[string]struct {
		m    Map
		list []any
	}{
		"an unknown action": {Map{Preset: Operations}, []any{map[string]any{"type": "t", "id": "1", "action": "OWNERSHIP"}}},
		"no action":         {Map{Preset: Operations}, []any{map[string]any{"type": "t", "id": "1"}}},
		"no type":           {Map{Preset: Operations, Op: "create"}, []any{map[string]any{"id": "1"}}},
		"an empty id":       {Map{Preset: Operations, Op: "create"}, []any{map[string]any{"type": "t", "id": ""}}},
		"an object id":      {Map{Preset: Operations, Op: "create"}, []any{map[string]any{"type": "t", "id": map[string]any{}}}},
		"where: no member":  {Map{Preset: Operations, Op: "create", Where: map[string]string{"state": ""}}, []any{map[string]any{"type": "t", "id": "1"}}},
		"where: another":    {Map{Preset: Operations, Op: "create", Where: map[string]string{"state": "Pending"}}, []any{map[string]any{"type": "t", "id": "1"}}},
		"where: no parent":  {Map{Preset: Operations, Op: "create", Where: map[string]string{"meta.state": "Pending"}}, []any{map[string]any{"type": "t", "id": "1"}}},
		"where: null":       {Map{Preset: Operations, Op: "create", Where: map[string]string{"state": ""}}, []any{map[string]any{"type": "t", "id": "1", "state": nil}}},
		"where: an object":  {Map{Preset: Operations, Op: "create", Where: map[string]string{"state": "Pending"}}, []any{map[string]any{"type": "t", "id": "1", "state": map[string]any{}}}},
		"neither side":      {Map{Preset: Diff}, []any{map[string]any{"type": "t", "id": "1"}}},
		"not an object":     {Map{Preset: Operations, Op: "create"}, []any{"x"}},
		"an unknown preset": {Map{Preset: "rows"}, nil},
		"op and action":     {Map{Preset: Operations, Op: "create", Action: "a"}, nil},
		"a bad op":          {Map{Preset: Operations, Op: "upsert"}, nil},
		"diff with an op":   {Map{Preset: Diff, Op: "create"}, nil},
	} {
		if _, err := tc.m.Items(tc.list); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A no-op is not an item; it is not an error either.
	items, err := Map{Preset: Operations}.Items([]any{map[string]any{"type": "t", "id": "1", "action": "no-op"}})
	if err != nil || len(items) != 0 {
		t.Fatalf("a no-op: %v %v", items, err)
	}
	// where compares a string, a number or a boolean as text; an element of another value is not an item.
	for _, tc := range []struct {
		want    string
		yes, no any
	}{{"true", true, false}, {"1", json.Number("1"), int64(2)}, {"1", json.Number("1.0"), "1.0"},
		{"1000000", float64(1000000), float64(1000001)}, {"1000000", json.Number("1e6"), int64(1000001)},
		{"9007199254740993", int64(9007199254740993), int64(9007199254740992)},
		{"12345678901234567890", float64(12345678901234567890), int64(1)}, {"", "", "x"}} {
		items, err := Map{Preset: Operations, Op: "create", Where: map[string]string{"pending": tc.want}}.Items([]any{
			map[string]any{"type": "t", "id": "yes", "pending": tc.yes}, map[string]any{"type": "t", "id": "no", "pending": tc.no}})
		if err != nil || len(items) != 1 || items[0].ID != "yes" {
			t.Errorf("where pending %q: %v %v", tc.want, items, err)
		}
	}
	// Propose refuses a sample with no list, and one with no action and no pending state.
	for name, v := range map[string]any{
		"no list":   map[string]any{"a": 1},
		"no action": []any{map[string]any{"type": "t", "id": "1"}},
		"no type":   []any{map[string]any{"id": "1", "action": "create"}},
	} {
		if _, err := Propose(v); err == nil {
			t.Errorf("Propose %s: accepted", name)
		}
	}
}

// Kubernetes objects (a rendered chart) are read by nested members, each an update; a member that is empty on some
// element (a repeatable migration's version) is not proposed as the id.
func TestProposeOnObjectsAndPartlyEmptyIDs(t *testing.T) {
	objs := []any{
		map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "web-config", "namespace": "web"}},
		map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": map[string]any{"name": "reader"}},
	}
	p, err := Propose(objs)
	if err != nil {
		t.Fatal(err)
	}
	items, err := p.Map.Items(objs)
	if err != nil {
		t.Fatal(err)
	}
	if got := ops(items); !slices.Equal(got, []string{"update v1/ConfigMap web/web-config", "update rbac.authorization.k8s.io/v1/ClusterRole reader"}) {
		t.Fatalf("%v (%+v)", got, p.Map)
	}
	// A sample with no namespace: the map still reads one, so two objects of one name in two namespaces are two items.
	if p, err = Propose(objs[1:]); err != nil || !slices.Equal(p.Map.ID, []string{"metadata.namespace", "metadata.name"}) {
		t.Fatalf("%v %+v", err, p.Map)
	}
	migrations := map[string]any{"migrations": []any{
		map[string]any{"category": "Versioned", "version": "1", "type": "SQL", "state": "Pending", "filepath": "V1__a.sql"},
		map[string]any{"category": "Repeatable", "version": "", "type": "SQL", "state": "Pending", "filepath": "R__b.sql"},
	}}
	p, err = Propose(migrations)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Map.ID, []string{"filepath"}) {
		t.Fatalf("id %v", p.Map.ID)
	}
}
