package server_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/server"
)

// held is the body of a core that waits for its witnesses after a start.
func held(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(server.Ready{Mode: "enforce", Error: "waiting for the ledger's witnesses to answer: w1", Ledger: &ledger.Status{
		Enabled: true, State: ledger.StateWitnessUnavailable, Detail: "the log is not opened", Chain: 3, Witnessed: 3,
		Comparison: &ledger.Comparison{State: ledger.ComparisonUnconfirmed, Unconfirmed: []string{"w1"}}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The /readyz 503 answer is a oneOf: each body the core sends matches exactly one member, so a client that validates the
// answer against the contract accepts it (FS-5). Starting's state is declared as verifying or starting, which keeps a
// chain-suspect body out of it.
func TestReadyz503BodiesMatchOneMember(t *testing.T) {
	raw, err := os.ReadFile("../../contract/clearance-core.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema json.RawMessage `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
		Components struct {
			Schemas json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	answer := doc.Paths["/readyz"]["get"].Responses["503"].Content["application/json"].Schema
	if len(answer) == 0 {
		t.Fatal("no 503 schema on GET /readyz")
	}
	root := `{"$defs":` + string(doc.Components.Schemas) + `,` + strings.TrimPrefix(strings.TrimSpace(string(answer)), "{")
	root = strings.ReplaceAll(root, "#/components/schemas/", "#/$defs/")
	rv, err := jsonschema.UnmarshalJSON(strings.NewReader(root))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("https://example.invalid/readyz-503", rv); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("https://example.invalid/readyz-503")
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"state":"chain-suspect","seq":4,"reason":"hash mismatch"}`,
		`{"state":"verifying","verified":10,"of":20}`,
		`{"state":"starting"}`,
		held(t),
	} {
		inst, err := jsonschema.UnmarshalJSON(strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if err := sch.Validate(inst); err != nil {
			t.Errorf("%s does not match the 503 answer: %v", body, err)
		}
	}
	inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(`{"state":"something-else"}`))
	if sch.Validate(inst) == nil {
		t.Error("the 503 answer accepted a state the core never sends")
	}
}
