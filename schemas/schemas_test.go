package schemas

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/evidence"
)

// TestEvidenceSchemaMatchesTheWriter: the published schema names the version Seal writes and the enumerations it
// enforces, so the two cannot drift.
func TestEvidenceSchemaMatchesTheWriter(t *testing.T) {
	var s struct {
		Title    string `json:"title"`
		Required []string
		Props    map[string]struct {
			Enum  []any `json:"enum"`
			OneOf []struct {
				Properties map[string]struct {
					Enum  []any `json:"enum"`
					AnyOf []struct {
						Enum    []any  `json:"enum"`
						Pattern string `json:"pattern"`
					} `json:"anyOf"`
				} `json:"properties"`
			} `json:"oneOf"`
		} `json:"properties"`
		Else struct {
			Properties map[string]struct {
				Enum []any `json:"enum"`
			} `json:"properties"`
		} `json:"else"`
	}
	if err := json.Unmarshal(EvidenceV1, &s); err != nil {
		t.Fatal(err)
	}
	if s.Title != evidence.Schema {
		t.Fatalf("schema title %q, writer %q", s.Title, evidence.Schema)
	}
	strs := func(v []any) []string {
		var out []string
		for _, x := range v {
			out = append(out, x.(string))
		}
		return out
	}
	for name, c := range map[string]struct{ got, want []string }{
		"boundary":  {strs(s.Props["boundary"].Enum), evidence.Boundaries},
		"coverage":  {strs(s.Else.Properties["coverage"].Enum), evidence.Coverage},
		"assurance": {strs(s.Props["assurance"].Enum), evidence.Assurance},
		"schema":    {strs(s.Props["schema"].Enum), []string{evidence.Schema, evidence.SchemaV1_1, evidence.SchemaV0}},
		"subject":   {strs(s.Props["subject"].OneOf[1].Properties["kind"].AnyOf[0].Enum), evidence.SubjectKinds},
		// Revision 10: a kind loaded from a pack, by the writer's own pattern.
		"subject pack kind": {[]string{s.Props["subject"].OneOf[1].Properties["kind"].AnyOf[1].Pattern}, []string{strings.TrimSuffix(evidence.PackKindName.String(), `\z`) + "$"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s: schema %v, writer %v", name, c.got, c.want)
		}
	}
}

// TestTheChangeSummaryDeclaresOwnerMissing: the evidence schema declares change.ownerMissing as a property whose only
// allowed value is true (const true); it checks the declaration, not a summary the gate writes.
func TestTheChangeSummaryDeclaresOwnerMissing(t *testing.T) {
	var s struct {
		Props map[string]struct {
			Properties map[string]struct {
				Const *bool `json:"const"`
			} `json:"properties"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(EvidenceV1, &s); err != nil {
		t.Fatal(err)
	}
	p, ok := s.Props["change"].Properties["ownerMissing"]
	if !ok || p.Const == nil || !*p.Const {
		t.Fatalf("change.ownerMissing is not declared const true: %+v", s.Props["change"])
	}
}

// TestTheReadbackObjectIsClosed: neither the readback object of a deploy.readback (revision 17) nor an entry of its list
// declares a member for a value, a digest or free text, and neither takes one that is not declared. The closed lists are
// held to the core's in internal/server (TestTheReadbackListsAreTheSchemas).
func TestTheReadbackObjectIsClosed(t *testing.T) {
	type object struct {
		Additional *bool                      `json:"additionalProperties"`
		Props      map[string]json.RawMessage `json:"properties"`
	}
	var s struct {
		Props struct {
			Readback json.RawMessage `json:"readback"`
		} `json:"properties"`
	}
	var rb object
	var values struct {
		Items object `json:"items"`
	}
	if err := json.Unmarshal(EvidenceV1, &s); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(s.Props.Readback, &rb); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rb.Props["values"], &values); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		o    object
		want []string
	}{
		"readback": {rb, []string{"at", "reason", "status", "truncated", "values"}},
		"entry":    {values.Items, []string{"check", "id", "matched", "pointer", "type"}},
	} {
		if got := slices.Sorted(maps.Keys(c.o.Props)); !slices.Equal(got, c.want) || c.o.Additional == nil || *c.o.Additional {
			t.Errorf("%s: members %v (open: %v), want only %v", name, got, c.o.Additional, c.want)
		}
	}
}
