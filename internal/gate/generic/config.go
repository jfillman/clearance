// Package generic is the generic CLI gate's engine (SDK-8, docs/cli-gate.md): clearance.gate/v1, the configuration
// a gate.yaml holds, and what `clearance gate hold`, `release`, `report` and `run` do with it on the runner: run the
// describe command (or read its input), map its output to a change description in CEL with the kind library
// (internal/kinds/cel), redact and bind, and read the apply's result. It talks to no core: the commands
// (cmd/clearance/gate.go) put the description through sdk/gate.
//
// Values never leave the runner: only what the CEL maps is in the description; the bound output is hashed only after
// redact, and the apply's log is read here and never sent.
package generic

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	gocel "github.com/google/cel-go/cel"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	kcel "github.com/jfillman/clearance/internal/kinds/cel"
	"github.com/jfillman/clearance/internal/kinds/presets"
	"github.com/jfillman/clearance/schemas"
)

// APIVersion is the configuration's apiVersion.
const APIVersion = "clearance.gate/v1"

// BindFact is the fact the gate writes the binding to: {files, output}, digests (bare hex sha256).
const BindFact = "bind"

// MaxConfig bounds a configuration file.
const MaxConfig = 1 << 20

// Config is a clearance.gate/v1 document.
type Config struct {
	APIVersion string    `json:"apiVersion"`
	Provider   string    `json:"provider"`
	Kind       KindRef   `json:"kind"`
	Target     Target    `json:"target"`
	Describe   Describe  `json:"describe"`
	Redact     *Redact   `json:"redact,omitempty"`
	Bind       *Bind     `json:"bind,omitempty"`
	Apply      *Apply    `json:"apply,omitempty"`
	Readback   *Readback `json:"readback,omitempty"`
	Report     *Report   `json:"report,omitempty"`
	ApplyPath  string    `json:"applyPath,omitempty"`
	// Sensitive lists the JSON pointers of fields whose values are secrets (the pack's itemTypes[].values with
	// sensitive: true), for every item type. The gate refuses anything but the literal "present" for one, before
	// anything is sent or kept: it does not rely on the mapping's CEL alone, nor on the core's refusal, which comes
	// after the value's digest has reached it.
	Sensitive []string `json:"sensitive,omitempty"`
}

// KindRef is the subject kind and its version.
type KindRef struct {
	Name    string `json:"name"`
	Version int    `json:"version,omitempty"`
}

// Target is where the change lands.
type Target struct {
	Scope       string `json:"scope,omitempty"`
	Environment string `json:"environment,omitempty"`
	App         string `json:"app,omitempty"`
}

// Describe is how the change is described.
type Describe struct {
	Command []string          `json:"command,omitempty"`
	Input   string            `json:"input,omitempty"`
	Format  string            `json:"format,omitempty"`
	Items   string            `json:"items"`
	Map     ItemMap           `json:"map"`
	Facts   map[string]string `json:"facts,omitempty"`
}

// ItemMap is the CEL of each member of an item, or, with Preset, a mapping preset (SDK-13, internal/kinds/presets)
// that reads a common output shape without CEL.
type ItemMap struct {
	Type   string `json:"type"`
	ID     string `json:"id"`
	Op     string `json:"op"`
	Fields string `json:"fields,omitempty"`
	Attrs  string `json:"attrs,omitempty"`
	Hash   string `json:"hash,omitempty"`
	// Values and Before (SDK-11) are CEL maps of JSON pointer to value: the item's after-values of the fields the
	// kind declares (itemTypes[].values), and, for readback.inventory dryRun, their values before the change. Each
	// value is hashed on the runner (a null entry is an absent field); a sensitive field is mapped to the string
	// "present" (describe.ValuePresent) and never to its value.
	Values string `json:"values,omitempty"`
	Before string `json:"before,omitempty"`
	// Preset is set when the map is {preset: ...}; the CEL members are then empty.
	Preset *presets.Map `json:"-"`
}

// UnmarshalJSON reads either shape, strictly: a map with "preset" is a preset, any other the CEL members.
func (m *ItemMap) UnmarshalJSON(b []byte) error {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(b, &probe); err != nil {
		return err
	}
	strict := func(v any) error {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		return dec.Decode(v)
	}
	if _, ok := probe["preset"]; ok {
		var p presets.Map
		if err := strict(&p); err != nil {
			return err
		}
		*m = ItemMap{Preset: &p}
		return nil
	}
	type cel ItemMap
	var c cel
	if err := strict(&c); err != nil {
		return err
	}
	*m = ItemMap(c)
	return nil
}

// MarshalJSON writes the shape it was read in.
func (m ItemMap) MarshalJSON() ([]byte, error) {
	if m.Preset != nil {
		return json.Marshal(m.Preset)
	}
	type cel ItemMap
	return json.Marshal(cel(m))
}

// Readback is how the target is read back after the apply (SDK-11, experimental): a command (never the apply) or a
// file, read as describe's output is, its items mapped to type, id and values; and where the pre-apply inventory
// comes from.
type Readback struct {
	Command   []string    `json:"command,omitempty"`
	Input     string      `json:"input,omitempty"`
	Format    string      `json:"format,omitempty"`
	Items     string      `json:"items"`
	Map       ReadbackMap `json:"map"`
	Inventory string      `json:"inventory,omitempty"`
}

// ReadbackMap is the CEL of each read item: its type and id, and its fields' current values (pointer to value).
type ReadbackMap struct {
	Type   string `json:"type"`
	ID     string `json:"id"`
	Values string `json:"values,omitempty"`
}

// The inventories: a readback hold runs before registering (the whole target), or the dry run's own current values
// (describe.map.before, the described items only).
const (
	InventoryHold   = "hold"
	InventoryDryRun = "dryRun"
)

// Redact is what of the output is kept before it is hashed.
type Redact struct {
	Keep []string `json:"keep,omitempty"`
}

// Bind is what the change is bound to.
type Bind struct {
	Files  []string `json:"files,omitempty"`
	Output bool     `json:"output,omitempty"`
}

// Apply is what release checks.
type Apply struct {
	Check string `json:"check,omitempty"`
}

// Report is how the apply's result is read.
type Report struct {
	Applied string `json:"applied,omitempty"`
}

// DefaultApplied is report.applied when the configuration sets none.
const DefaultApplied = "exitCode == 0"

// Gate is a loaded configuration: the document, its directory (relative paths and the command's working directory)
// and its compiled CEL.
type Gate struct {
	Config Config
	Dir    string

	items, typ, id, op, fields, attrs, hash gocel.Program
	values, before                          gocel.Program
	facts                                   map[string]gocel.Program
	applied                                 gocel.Program
	rbItems, rbType, rbID, rbValues         gocel.Program
}

// Load reads, validates and compiles a gate.yaml (YAML or JSON).
func Load(path string) (*Gate, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxConfig+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxConfig {
		return nil, fmt.Errorf("%s: a gate configuration is at most %d bytes", path, MaxConfig)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	g, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	g.Dir = filepath.Dir(abs)
	return g, nil
}

// Parse decodes a clearance.gate/v1 document, checks it against schemas/gate.schema.json, decodes it strictly and
// compiles its CEL. Dir is left empty.
func Parse(raw []byte) (*Gate, error) {
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("not YAML or JSON: %w", err)
	}
	doc, err := plain(doc)
	if err != nil {
		return nil, err
	}
	js, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	sch, err := gateSchema()
	if err != nil {
		return nil, err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(js))
	if err != nil {
		return nil, err
	}
	if err := sch.Validate(inst); err != nil {
		return nil, fmt.Errorf("not %s: %v", APIVersion, err)
	}
	dec := json.NewDecoder(bytes.NewReader(js))
	dec.DisallowUnknownFields()
	g := &Gate{}
	if err := dec.Decode(&g.Config); err != nil {
		return nil, fmt.Errorf("not %s: %w", APIVersion, err)
	}
	c := &g.Config
	if c.Kind.Version == 0 {
		c.Kind.Version = 1
	}
	if c.Describe.Format == "" {
		c.Describe.Format = "json"
	}
	if rb := c.Readback; rb != nil {
		if rb.Format == "" {
			rb.Format = "json"
		}
		if rb.Inventory == "" {
			rb.Inventory = InventoryHold
		}
		if rb.Inventory == InventoryDryRun && c.Describe.Map.Before == "" {
			return nil, errors.New("readback.inventory dryRun takes the values before the change from describe.map.before: set it")
		}
	}
	if c.Describe.Map.Before != "" && (c.Readback == nil || c.Readback.Inventory != InventoryDryRun) {
		return nil, errors.New("describe.map.before is read only for readback.inventory dryRun")
	}
	if c.Report == nil || c.Report.Applied == "" {
		c.Report = &Report{Applied: DefaultApplied}
	}
	if err := g.compile(); err != nil {
		return nil, err
	}
	return g, nil
}

var gateSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.GateV1))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	id := schemas.SchemaID("gate", 1)
	if err := c.AddResource(id, doc); err != nil {
		return nil, err
	}
	return c.Compile(id)
})

// plain turns YAML's decoded values into JSON's: string keys only.
func plain(v any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			p, err := plain(e)
			if err != nil {
				return nil, err
			}
			out[k] = p
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("a key is %v: keys are strings", k)
			}
			p, err := plain(e)
			if err != nil {
				return nil, err
			}
			out[ks] = p
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			p, err := plain(e)
			if err != nil {
				return nil, err
			}
			out[i] = p
		}
		return out, nil
	}
	return v, nil
}

// CEL environments: the describe step's (output), the map's (output, entry) and the report's (exitCode, log).
func env(vars ...gocel.EnvOption) (*gocel.Env, error) {
	return gocel.NewEnv(append(vars, kcel.Library())...)
}

func compileIn(e *gocel.Env, where, expr string) (gocel.Program, error) {
	if len(expr) > describeMaxCEL {
		return nil, fmt.Errorf("%s: a CEL expression is at most %d bytes", where, describeMaxCEL)
	}
	ast, iss := e.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, fmt.Errorf("%s: %v", where, iss.Err())
	}
	return kcel.Program(e, ast)
}

// describeMaxCEL is the kind format's bound on one expression (internal/kinds MaxCEL).
const describeMaxCEL = 4096

func (g *Gate) compile() error {
	dyn := gocel.DynType
	outEnv, err := env(gocel.Variable("output", dyn))
	if err != nil {
		return err
	}
	mapEnv, err := env(gocel.Variable("output", dyn), gocel.Variable("entry", dyn))
	if err != nil {
		return err
	}
	repEnv, err := env(gocel.Variable("exitCode", gocel.IntType), gocel.Variable("log", gocel.StringType))
	if err != nil {
		return err
	}
	d := g.Config.Describe
	if g.items, err = compileIn(outEnv, "describe.items", d.Items); err != nil {
		return err
	}
	if d.Map.Preset != nil {
		if err := d.Map.Preset.Validate(); err != nil {
			return fmt.Errorf("describe.map: %v", err)
		}
	}
	for _, m := range []struct {
		where, expr string
		into        *gocel.Program
	}{{"describe.map.type", d.Map.Type, &g.typ}, {"describe.map.id", d.Map.ID, &g.id}, {"describe.map.op", d.Map.Op, &g.op},
		{"describe.map.fields", d.Map.Fields, &g.fields}, {"describe.map.attrs", d.Map.Attrs, &g.attrs},
		{"describe.map.hash", d.Map.Hash, &g.hash}, {"describe.map.values", d.Map.Values, &g.values},
		{"describe.map.before", d.Map.Before, &g.before}} {
		if m.expr == "" {
			continue
		}
		if *m.into, err = compileIn(mapEnv, m.where, m.expr); err != nil {
			return err
		}
	}
	g.facts = map[string]gocel.Program{}
	for name, expr := range d.Facts {
		if name == BindFact {
			return fmt.Errorf("describe.facts.%s is the gate's own fact (bind)", BindFact)
		}
		if g.facts[name], err = compileIn(outEnv, "describe.facts."+name, expr); err != nil {
			return err
		}
	}
	if g.applied, err = compileIn(repEnv, "report.applied", g.Config.Report.Applied); err != nil {
		return err
	}
	if rb := g.Config.Readback; rb != nil {
		if g.rbItems, err = compileIn(outEnv, "readback.items", rb.Items); err != nil {
			return err
		}
		for _, m := range []struct {
			where, expr string
			into        *gocel.Program
		}{{"readback.map.type", rb.Map.Type, &g.rbType}, {"readback.map.id", rb.Map.ID, &g.rbID}, {"readback.map.values", rb.Map.Values, &g.rbValues}} {
			if m.expr == "" {
				continue
			}
			if *m.into, err = compileIn(mapEnv, m.where, m.expr); err != nil {
				return err
			}
		}
	}
	if g.Config.Redact != nil {
		for _, p := range g.Config.Redact.Keep {
			if p != "" && !strings.HasPrefix(p, "/") {
				return fmt.Errorf("redact.keep: %q is not a JSON pointer", p)
			}
		}
	}
	return nil
}
