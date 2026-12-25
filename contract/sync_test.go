package contract_test

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/jfillman/clearance/contract"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/pkg/syncverify"
)

const syncURL = "urn:clearance:schema:sync:v1"

// def compiles one definition of the sync schema.
func def(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(contract.SyncV1))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(syncURL, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(syncURL + "#/$defs/" + name)
	if err != nil {
		t.Fatalf("definition %s: %v", name, err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, raw []byte) error {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return s.Validate(inst)
}

// messages are the definitions that are a request, a response or an error body of a route, and so must have a valid
// and an invalid fixture and be in docs/sync/routes.md.
var messages = []string{"entriesRequest", "entriesResponse", "recordsRequest", "recordsResponse", "checkpointsRequest",
	"checkpointsResponse", "streamState", "streamRegistration", "streamRegistered", "error", "entry", "auditEvent"}

func TestEveryDefinitionCompiles(t *testing.T) {
	var s struct {
		Defs map[string]json.RawMessage `json:"$defs"`
	}
	if err := json.Unmarshal(contract.SyncV1, &s); err != nil {
		t.Fatal(err)
	}
	if len(s.Defs) == 0 {
		t.Fatal("no definitions")
	}
	for name := range s.Defs {
		def(t, name)
	}
	for _, m := range messages {
		if _, ok := s.Defs[m]; !ok {
			t.Errorf("no definition %s", m)
		}
	}
}

type fixture struct {
	Def   string          `json:"def"`
	Valid bool            `json:"valid"`
	Name  string          `json:"name"`
	Doc   json.RawMessage `json:"doc"`
}

// TestFixtures: every fixture is valid or invalid under its definition, as it says, and every message has one of each.
func TestFixtures(t *testing.T) {
	raw, err := os.ReadFile("testdata/sync-fixtures.json")
	if err != nil {
		t.Fatal(err)
	}
	var fs []fixture
	if err := json.Unmarshal(raw, &fs); err != nil {
		t.Fatal(err)
	}
	valid, invalid := map[string]int{}, map[string]int{}
	for _, f := range fs {
		doc := f.Doc
		if bytes.Contains(doc, []byte(`"@501"`)) { // the fixture's marker for a batch one over the limit
			doc = bytes.Replace(doc, []byte(`"@501"`), []byte("["+strings.TrimSuffix(strings.Repeat("{},", 501), ",")+"]"), 1)
		}
		err := validate(t, def(t, f.Def), doc)
		switch {
		case f.Valid && err != nil:
			t.Errorf("%s / %s should validate: %v", f.Def, f.Name, err)
		case !f.Valid && err == nil:
			t.Errorf("%s / %s should be refused", f.Def, f.Name)
		}
		if f.Valid {
			valid[f.Def]++
		} else {
			invalid[f.Def]++
		}
	}
	for _, m := range messages {
		if valid[m] == 0 || invalid[m] == 0 {
			t.Errorf("%s has %d valid and %d invalid fixtures, want both", m, valid[m], invalid[m])
		}
	}
}

// TestTheDocsExamplesValidate: every JSON example in docs/sync/routes.md marked <!-- schema:NAME --> validates under NAME, and
// every message has at least one.
func TestTheDocsExamplesValidate(t *testing.T) {
	raw, err := os.ReadFile("../docs/sync/routes.md")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile("(?s)<!-- schema:([A-Za-z]+) -->\n```json\n(.*?)\n```")
	found := map[string]int{}
	for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
		found[m[1]]++
		if err := validate(t, def(t, m[1]), []byte(m[2])); err != nil {
			t.Errorf("the docs example of %s does not validate: %v\n%s", m[1], err, m[2])
		}
	}
	for _, m := range messages {
		if m != "entry" && found[m] == 0 { // an entry is shown inside an entriesRequest

			t.Errorf("docs/sync/routes.md has no example of %s", m)
		}
	}
}

// TestTheErrorVocabularyIsOne: the schema's codes, the verifier's and the docs' table are the same list, and the two
// per-route subsets are inside it.
func TestTheErrorVocabularyIsOne(t *testing.T) {
	var s struct {
		Defs map[string]struct {
			Enum []string `json:"enum"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(contract.SyncV1, &s); err != nil {
		t.Fatal(err)
	}
	if got := s.Defs["errorCode"].Enum; !slices.Equal(got, syncverify.Codes) {
		t.Errorf("schema codes %v, verifier codes %v", got, syncverify.Codes)
	}
	for _, sub := range []string{"entryErrorCode", "recordErrorCode"} {
		for _, c := range s.Defs[sub].Enum {
			if !slices.Contains(syncverify.Codes, c) {
				t.Errorf("%s: %s is not in the vocabulary", sub, c)
			}
		}
	}
	doc, err := os.ReadFile("../docs/sync/routes.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range syncverify.Codes {
		if !strings.Contains(string(doc), "| `"+c+"` |") {
			t.Errorf("docs/sync/routes.md has no table row for the code %s", c)
		}
	}
}

// TestTheAuditEventIsTheSameInTheTwoSchemas: the entries route's auditEvent and the evidence schema's audit property
// are one shape, so a record the route accepts is a record the chain's schema describes.
func TestTheAuditEventIsTheSameInTheTwoSchemas(t *testing.T) {
	type props struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	var syncDoc struct {
		Defs map[string]props `json:"$defs"`
	}
	if err := json.Unmarshal(contract.SyncV1, &syncDoc); err != nil {
		t.Fatal(err)
	}
	ev, err := os.ReadFile("../schemas/evidence.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var evDoc struct {
		Properties map[string]props `json:"properties"`
	}
	if err := json.Unmarshal(ev, &evDoc); err != nil {
		t.Fatal(err)
	}
	a, b := syncDoc.Defs["auditEvent"], evDoc.Properties[evidence.AuditField]
	keys := func(m map[string]json.RawMessage) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	if !slices.Equal(keys(a.Properties), keys(b.Properties)) {
		t.Errorf("sync auditEvent has %v, the evidence schema's audit has %v", keys(a.Properties), keys(b.Properties))
	}
	slices.Sort(a.Required)
	slices.Sort(b.Required)
	if !slices.Equal(a.Required, b.Required) {
		t.Errorf("required: sync %v, evidence %v", a.Required, b.Required)
	}
}
