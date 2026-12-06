package schemas_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/schemas"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

// The validation scope: where policy files and clearance.yaml files live in the repository.
var formatRoots = []string{"../docs/examples", "../testdata", "../tests"}

// invalidDir holds the known-invalid fixtures; the walk over the roots skips it.
const invalidDir = "invalid"

func compile(t *testing.T, raw []byte) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	var id struct {
		ID string `json:"$id"`
	}
	if err := json.Unmarshal(raw, &id); err != nil || id.ID == "" {
		t.Fatalf("schema has no $id: %v", err)
	}
	if err := c.AddResource(id.ID, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(id.ID)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// jsonValue decodes JSON for the validator.
func jsonValue(t *testing.T, raw []byte) any {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// yamlAsJSON reads a YAML document as the JSON the verifier sends: a mapping key that is an integer (tiers: 3:)
// is the string "3".
func yamlAsJSON(t *testing.T, raw []byte) []byte {
	t.Helper()
	var v any
	if err := yaml.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var norm func(any) any
	norm = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				x[k] = norm(e)
			}
			return x
		case map[any]any:
			out := map[string]any{}
			for k, e := range x {
				out[fmt.Sprint(k)] = norm(e)
			}
			return out
		case []any:
			for i, e := range x {
				x[i] = norm(e)
			}
		}
		return v
	}
	out, err := json.Marshal(norm(v))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// decodeMap decodes a JSON object as the gate's request decoder does, numbers as json.Number.
func decodeMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

type found struct {
	where string
	doc   []byte // JSON
}

// findFormats walks the roots: every JSON file whose apiVersion is clearance.policy/v1, every file named
// clearance.yaml, and the `policy` of every request in a .jsonl corpus (that is a clearance.yaml as sent).
func findFormats(t *testing.T) (bundles, repoPolicies []found) {
	t.Helper()
	for _, root := range formatRoots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == invalidDir {
					return filepath.SkipDir
				}
				return nil
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			switch ext := filepath.Ext(p); {
			case d.Name() == "clearance.yaml" || d.Name() == "clearance.yml":
				repoPolicies = append(repoPolicies, found{p, yamlAsJSON(t, raw)})
			case ext == ".json":
				var head struct {
					APIVersion string `json:"apiVersion"`
				}
				if json.Unmarshal(raw, &head) == nil && head.APIVersion == decide.BundleAPIVersion {
					bundles = append(bundles, found{p, raw})
				}
			case ext == ".jsonl":
				sc := bufio.NewScanner(bytes.NewReader(raw))
				sc.Buffer(nil, 16<<20)
				for n := 1; sc.Scan(); n++ {
					var line struct {
						Request struct {
							Policy json.RawMessage `json:"policy"`
						} `json:"request"`
					}
					if json.Unmarshal(sc.Bytes(), &line) == nil && len(line.Request.Policy) > 0 {
						repoPolicies = append(repoPolicies, found{fmt.Sprintf("%s:%d", p, n), line.Request.Policy})
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return
}

// TestEveryPolicyFileAndClearanceYAMLValidates: each policy bundle and each clearance.yaml in docs/examples,
// testdata and tests is valid against its schema, and the parser that reads it agrees. The counts are logged (and
// reported in the pull request); a count of zero is a failure, so the walk cannot pass by finding nothing.
func TestEveryPolicyFileAndClearanceYAMLValidates(t *testing.T) {
	bundles, repoPolicies := findFormats(t)
	policySchema, yamlSchema := compile(t, schemas.PolicyV1), compile(t, schemas.ClearanceYAMLV1)
	if len(bundles) == 0 || len(repoPolicies) == 0 {
		t.Fatalf("found %d policy files and %d clearance.yaml documents; want some of each", len(bundles), len(repoPolicies))
	}
	for _, f := range bundles {
		if err := policySchema.Validate(jsonValue(t, f.doc)); err != nil {
			t.Errorf("%s: %v", f.where, err)
		}
		if _, err := decide.ParsePolicyBundle(f.doc); err != nil {
			t.Errorf("%s: valid by the schema but the parser refuses it: %v", f.where, err)
		}
	}
	for _, f := range repoPolicies {
		if err := yamlSchema.Validate(jsonValue(t, f.doc)); err != nil {
			t.Errorf("%s: %v", f.where, err)
		}
		rp := decodeMap(t, f.doc)
		if _, err := gate.DefaultPolicy().Tightened(rp); err != nil {
			t.Errorf("%s: valid by the schema but the gate refuses it: %v", f.where, err)
		}
	}
	t.Logf("validated %d policy files and %d clearance.yaml documents", len(bundles), len(repoPolicies))
	for _, f := range append(append([]found{}, bundles...), repoPolicies...) {
		t.Logf("  %s", f.where)
	}
}

// TestKnownInvalidFixturesAreRejectedWithAPath: each known-invalid fixture fails its schema, and the error names the
// failing path.
func TestKnownInvalidFixturesAreRejectedWithAPath(t *testing.T) {
	for _, c := range []struct {
		file, path string
		schema     []byte
		yaml       bool
	}{
		{"../testdata/schemas/invalid/policy-bundle.json", "/tools/0/tier", schemas.PolicyV1, false},
		{"../testdata/schemas/invalid/clearance.yaml", "/approvers/3/outside", schemas.ClearanceYAMLV1, true},
	} {
		raw, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		if c.yaml {
			raw = yamlAsJSON(t, raw)
		}
		err = compile(t, c.schema).Validate(jsonValue(t, raw))
		if err == nil {
			t.Errorf("%s: accepted", c.file)
			continue
		}
		if !strings.Contains(err.Error(), "'"+c.path+"'") {
			t.Errorf("%s: error does not name %s:\n%v", c.file, c.path, err)
		}
		t.Logf("%s: %v", c.file, err)
	}
}

// TestClearanceYAMLSchemaAgreesWithTheGate: for each case the schema accepts exactly what Policy.Tightened accepts.
// Cases are chosen at the edges of each rule, and one where the parser is laxer than the schema on purpose.
func TestClearanceYAMLSchemaAgreesWithTheGate(t *testing.T) {
	s := compile(t, schemas.ClearanceYAMLV1)
	for _, c := range []struct {
		name, doc string
		valid     bool
	}{
		{"empty", `{}`, true},
		{"tier 3 kinds", `{"tiers":{"3":{"kinds":["Foo","g.io/Bar"],"paths":["a/**"],"fields":["x"]}}}`, true},
		{"tier 2 paths", `{"tiers":{"2":{"paths":["a/**"]}}}`, true},
		{"tier 2 kinds is accepted, with no effect", `{"tiers":{"2":{"kinds":["Foo"],"fields":["x"]}}}`, true},
		{"tier 1", `{"tiers":{"1":{"paths":["a"]}}}`, false},
		{"tiers key unknown", `{"tiers":{"3":{"images":["a"]}}}`, false},
		{"empty string in a list", `{"tiers":{"3":{"kinds":[""]}}}`, false},
		{"list not a list", `{"tiers":{"3":{"kinds":"Foo"}}}`, false},
		{"null list", `{"tiers":{"3":{"kinds":null}}}`, false},
		{"null tier spec", `{"tiers":{"3":null}}`, false},
		{"null tiers is no block", `{"tiers":null}`, true},
		{"empty tiers is no block", `{"tiers":{}}`, true},
		{"unknown top-level key", `{"owners":["a"]}`, false},
		{"approvers raised", `{"approvers":{"2":{"owner":2,"outside":1},"3":{"owner":1,"outside":2}}}`, true},
		{"approvers at the baseline", `{"approvers":{"2":{"owner":1,"outside":0},"3":{"owner":1,"outside":1}}}`, true},
		{"tier 2 owner lowered", `{"approvers":{"2":{"owner":0}}}`, false},
		{"tier 3 outside lowered", `{"approvers":{"3":{"outside":0}}}`, false},
		{"approvers role unknown", `{"approvers":{"3":{"inside":1}}}`, false},
		{"approvers tier 1", `{"approvers":{"1":{"owner":1}}}`, false},
		{"approvers not an integer", `{"approvers":{"3":{"owner":"2"}}}`, false},
		{"ttl shortened", `{"ttlDays":1}`, true},
		{"ttl at the baseline", `{"ttlDays":7}`, true},
		{"ttl lengthened", `{"ttlDays":8}`, false},
		{"ttl zero", `{"ttlDays":0}`, false},
		{"ttl a string", `{"ttlDays":"3"}`, false},
		{"ttl a boolean", `{"ttlDays":true}`, false},
		{"outage tightened", `{"outage":{"0":"hold","1":"hold","2":"hold","3":"hold"}}`, true},
		{"outage unchanged", `{"outage":{"1":"allow-and-record"}}`, true},
		{"outage loosened", `{"outage":{"2":"allow-and-record"}}`, false},
		{"outage tier 4", `{"outage":{"4":"hold"}}`, false},
		{"outage value unknown", `{"outage":{"1":"deny"}}`, false},
		{"outage null", `{"outage":null}`, false},
		{"workspaces", `{"workspaces":{"protected":["prod"],"tiers":{"3":{"types":["aws_x"]},"2":{"types":["aws_y"]}}}}`, true},
		{"workspaces unprotected", `{"workspaces":{"unprotected":["prod"]}}`, false},
		{"workspaces tier 1", `{"workspaces":{"tiers":{"1":{"types":["a"]}}}}`, false},
		{"workspaces tier key", `{"workspaces":{"tiers":{"3":{"kinds":["a"]}}}}`, false},
		{"workspaces types not strings", `{"workspaces":{"tiers":{"3":{"types":[1]}}}}`, false},
	} {
		_, gateErr := gate.DefaultPolicy().Tightened(decodeMap(t, []byte(c.doc)))
		schemaErr := s.Validate(jsonValue(t, []byte(c.doc)))
		if (gateErr == nil) != c.valid {
			t.Errorf("%s: the gate says valid=%v (%v), the case says %v", c.name, gateErr == nil, gateErr, c.valid)
		}
		if (schemaErr == nil) != c.valid {
			t.Errorf("%s: the schema says valid=%v (%v), want %v", c.name, schemaErr == nil, schemaErr, c.valid)
		}
	}
}

// TestPolicySchemaAgreesWithTheParser: edits of a valid bundle that the schema and ParsePolicyBundle must judge the
// same way. A check the parser leaves to load (CEL, unique names) is not here.
func TestPolicySchemaAgreesWithTheParser(t *testing.T) {
	s := compile(t, schemas.PolicyV1)
	base, err := os.ReadFile("../docs/examples/policy-bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	doc := func(edit func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(base, &m); err != nil {
			t.Fatal(err)
		}
		edit(m)
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	scope := `{"name":"d","file":"f.yaml","rules":%s,"whole_file":{"rule":"R","hint":"h"},"human":{"rule":"R","hint":"h"},"loosened":{"rule":"R","hint":"h"}%s}`
	for _, c := range []struct {
		name  string
		edit  func(m map[string]any)
		valid bool
	}{
		{"the example", func(m map[string]any) {}, true},
		{"wrong apiVersion", func(m map[string]any) { m["apiVersion"] = "clearance.policy/v2" }, false},
		{"name reserved", func(m map[string]any) { m["name"] = "clearance-core" }, false},
		{"name upper case", func(m map[string]any) { m["name"] = "Example" }, false},
		{"version empty", func(m map[string]any) { m["version"] = "" }, false},
		{"unknown key", func(m map[string]any) { m["owner"] = "x" }, false},
		{"unknown tool key", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["cost"] = 1 }, false},
		{"tool tier 4", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["tier"] = 4 }, false},
		{"tool target missing", func(m map[string]any) { delete(m["tools"].([]any)[0].(map[string]any), "target") }, false},
		{"tool target unknown", func(m map[string]any) { m["tools"].([]any)[0].(map[string]any)["target"] = "middle" }, false},
		{"var type", func(m map[string]any) { m["vars"].([]any)[0].(map[string]any)["type"] = "string" }, false},
		{"var name with a dot", func(m map[string]any) { m["vars"].([]any)[0].(map[string]any)["name"] = "a.b" }, false},
		{"rule without a hint", func(m map[string]any) { delete(m["rules"].([]any)[0].(map[string]any), "hint") }, false},
		{"source without versions", func(m map[string]any) {
			m["sources"] = []any{map[string]any{"name": "s", "version_pointer": "/v", "compatible": []any{}}}
		}, false},
		{"source pointer without a slash", func(m map[string]any) {
			m["sources"] = []any{map[string]any{"name": "s", "version_pointer": "v", "compatible": []any{1}}}
		}, false},
		{"document with inline rules", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"open"}]}`, ""))}
		}, true},
		{"document rules neither inline nor source", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{}`, ""))}
		}, false},
		{"document rules both", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"source":"s","inline":[]}`, ""))}
		}, false},
		{"document rule scope unknown", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"agent"}]}`, ""))}
		}, false},
		{"propose rule without the propose finding", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"propose"}]}`, ""))}
		}, false},
		{"propose rule with the propose finding", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"propose"}]}`, `,"propose":{"rule":"R","hint":"h"}`))}
		}, true},
		{"proposeOn on an open rule", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[{"pattern":"/a","agentScope":"open","proposeOn":["added"]}]}`, ""))}
		}, false},
		{"keyed with protected values and no protected_change", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"keyed":[{"rule":"R","at":"/e","key":"name","attribute":"tier","changed":{"message":"m"},"protected":["flight"]}]`))}
		}, false},
		{"counted condition with both equals and is_not", func(m map[string]any) {
			m["documents"] = []any{json.RawMessage(fmt.Sprintf(scope, `{"inline":[]}`, `,"counted":[{"rule":"R","at":"/p","counters":[{"fewer":{"message":"m"},"when":[{"field":["a"],"equals":1,"is_not":2}]}]}]`))}
		}, false},
	} {
		raw := doc(c.edit)
		schemaErr := s.Validate(jsonValue(t, raw))
		if (schemaErr == nil) != c.valid {
			t.Errorf("%s: the schema says valid=%v (%v), want %v", c.name, schemaErr == nil, schemaErr, c.valid)
		}
		// The loader's verdict: the strict decode and shape checks, then the engine's (tool tier and target, rule
		// fields), with the CEL of the example compiled.
		_, loadErr := decide.ParsePolicyBundle(raw)
		if loadErr == nil {
			var b *decide.Bundle
			if b, loadErr = decide.LoadBundle(raw, nil); loadErr == nil {
				_, loadErr = decide.New(decide.Options{Bundles: []*decide.Bundle{b}})
			}
		}
		if (loadErr == nil) != c.valid {
			t.Errorf("%s: the loader says valid=%v (%v), want %v", c.name, loadErr == nil, loadErr, c.valid)
		}
	}
}
