package main

// SDK-13: rule tables people can read. `kinds fmt` prints a pack's rules back as rows, `kinds explain --table` prints
// a kind's tier table, and `gate init` (experimental) proposes a gate config, a pack with a starter table and one
// fixture per sample from a tool's dry-run output.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/kinds/presets"
)

func init() {
	cli.Register(cli.Command{Name: "kinds fmt", Summary: "beta: print a kind pack with every rule that can be a row written as one (rows compile to the same CEL): <pack.json>", Run: kindsFmt})
	cli.Register(cli.Command{Name: "kinds explain", Summary: "beta: print a kind's tier table, item type, op, tier and why: <pack.json | terraform-plan> --table", Run: kindsExplain})
	cli.Register(cli.Command{Name: "gate init", Summary: "experimental: propose a gate.yaml, a kind pack with a starter table and a fixture per sample from a tool's dry-run output: --tool <name> --sample <file>...", Run: gateInit})
}

// parseInterspersed parses flags that may come before or after the positional arguments.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// readPack reads a pack file and parses every kind in it.
func readPack(path string) ([]*kinds.Compiled, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	docs, err := kinds.PackDocuments(raw)
	if err != nil {
		return nil, err
	}
	var out []*kinds.Compiled
	for _, d := range docs {
		k, err := kinds.Parse(d)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

func writeIndented(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// kindsFmt is `clearance kinds fmt <pack>`: the pack with every rule that a row compiles to written as that row.
func kindsFmt(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kinds fmt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, "usage: clearance kinds fmt <pack.json>") }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	ks, err := readPack(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "kinds fmt: %s: %v\n", fs.Arg(0), err)
		return 1
	}
	out := make([]kinds.Kind, len(ks))
	for i, k := range ks {
		out[i] = k.Format()
	}
	var v any = out
	if len(out) == 1 {
		v = out[0]
	}
	if err := writeIndented(stdout, v); err != nil {
		fmt.Fprintf(stderr, "kinds fmt: %v\n", err)
		return 1
	}
	return 0
}

// kindsExplain is `clearance kinds explain <pack> --table`. For terraform-plan it prints the baseline as
// rows (gate.TerraformRows), which give the tiers of the embedded kind's rules (checked by a property test).
// manifest-tree's tiers are the core's Go, so it has no table.
func kindsExplain(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kinds explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	table := fs.Bool("table", false, "print the tier table (the only output for now)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: clearance kinds explain <pack.json | terraform-plan> --table")
		fs.PrintDefaults()
	}
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 || !*table {
		fs.Usage()
		return 2
	}
	var ks []*kinds.Compiled
	switch pos[0] {
	case kinds.TerraformPlan:
		k, err := gate.TerraformRowsKind(gate.DefaultPolicy())
		if err != nil {
			fmt.Fprintf(stderr, "kinds explain: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "terraform-plan is built in: its tiers are the embedded kind's CEL rules, for the baseline GatePolicy (TFTier3Types, TFTagFields).")
		fmt.Fprintln(stdout, "These rows give the same tiers in a protected workspace (TestTheTerraformRowsAreTheCELAndTheGo).")
		fmt.Fprintln(stdout)
		ks = []*kinds.Compiled{k}
	case kinds.ManifestTree:
		fmt.Fprintln(stderr, "kinds explain: manifest-tree is built in and its tiers are the core's Go, not rules: there is no table (docs/gate.md)")
		return 1
	default:
		ks, err = readPack(pos[0])
		if err != nil {
			fmt.Fprintf(stderr, "kinds explain: %s: %v\n", pos[0], err)
			return 1
		}
	}
	for i, k := range ks {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		if k.Builtin {
			fmt.Fprintf(stdout, "%s version %d is built in: its tiers are the core's Go, not rules\n", k.Name, k.Version)
			continue
		}
		fmt.Fprintf(stdout, "%s version %d\n\n", k.Name, k.Version)
		printTable(stdout, k.Table())
	}
	return 0
}

func printTable(w io.Writer, lines []kinds.TableLine) {
	cell := func(s string) string { return strings.ReplaceAll(s, "|", `\|`) }
	fmt.Fprintln(w, "| Item type | Op | Tier | Why |")
	fmt.Fprintln(w, "|---|---|---|---|")
	for _, l := range lines {
		fmt.Fprintf(w, "| %s | %s | %s | %s |\n", cell(l.Type), cell(l.Op), cell(l.Tier), cell(l.Why))
	}
}

// -- gate init --------------------------------------------------------------------------------------------------------

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

var slugRx = regexp.MustCompile(`[^a-z0-9]+`)

// celMember is a member name CEL selects with a dot.
var celMember = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func slug(s string) string {
	return strings.Trim(slugRx.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// globEscape writes a type so that fnmatch matches it literally.
func globEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '*' || r == '?' || r == '[' {
			b.WriteString("[" + string(r) + "]")
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// gateInit is `clearance gate init --tool <name> --sample <file>...` (experimental). It reads each sample, proposes
// the list and the map (internal/kinds/presets), and writes gate.yaml, pack.json (every item type at tier 2, never
// lower) and fixtures/<sample>.json, refusing to replace a file that exists. The pack and the fixtures pass
// `kinds lint` and `gate test` as written.
func gateInit(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gate init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tool := fs.String("tool", "", "the tool whose dry-run output the samples are (flyway, helm)")
	var samples multiFlag
	fs.Var(&samples, "sample", "a file of the tool's dry-run output, as JSON (repeat for more)")
	name := fs.String("name", "", "the kind's name, reverse-DNS (default com.example.<tool>)")
	dir := fs.String("out", ".", "the directory to write gate.yaml, pack.json and fixtures/ in")
	env := fs.String("environment", "dev", "target.environment: the environment the gate's changes land in")
	scope := fs.String("scope", "example", "target.scope: the database, cluster or account the gate changes")
	app := fs.String("app", "", "target.app: the application the changes belong to (default the tool's name)")
	provider := fs.String("provider", "", "the registered provider the gate reports as (default <tool>-ci)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: clearance gate init --tool <name> --sample <file> [--sample <file>...] [--name <kind>] [--out <dir>]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *tool == "" || len(samples) == 0 || slug(*tool) == "" {
		fs.Usage()
		return 2
	}
	fail := func(f string, a ...any) int {
		fmt.Fprintf(stderr, "gate init: %s\n", fmt.Sprintf(f, a...))
		return 1
	}
	kindName := *name
	if kindName == "" {
		kindName = "com.example." + slug(*tool)
	}
	if *app == "" {
		*app = slug(*tool)
	}
	if *provider == "" {
		*provider = slug(*tool) + "-ci"
	}
	// The samples are read as the gate reads its output: JSON, or YAML (a stream, read as the list of its
	// documents) for a .yaml or .yml file. All samples have the first one's format.
	format := "json"
	if ext := strings.ToLower(filepath.Ext(samples[0])); ext == ".yaml" || ext == ".yml" {
		format = "yaml"
	}
	tgt := describe.Target{Scope: *scope, Environment: *env, App: *app}
	// Read every sample; the first proposes the map, and the others must read with it.
	var prop presets.Proposal
	type sample struct {
		base  string
		items []describe.Item
	}
	var read []sample
	for i, path := range samples {
		raw, err := os.ReadFile(path)
		if err != nil {
			return fail("%v", err)
		}
		v, err := readSample(path, raw, format)
		if err != nil {
			return fail("%v", err)
		}
		if i == 0 {
			if prop, err = presets.Propose(v); err != nil {
				return fail("%s: %v", path, err)
			}
		}
		list, err := prop.List(v)
		if err != nil {
			return fail("%s does not have the shape of %s: %v", path, samples[0], err)
		}
		items, err := prop.Map.Items(list)
		if err != nil {
			return fail("%s: %v", path, err)
		}
		base := slug(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
		for n, stem := i+1, base; slices.ContainsFunc(read, func(s sample) bool { return s.base == base }); n++ {
			base = fmt.Sprintf("%s-%d", stem, n)
		}
		read = append(read, sample{base, items})
	}
	// The starter table: one row per item type, each at tier 2.
	typeSet := map[string]bool{}
	for _, s := range read {
		for _, it := range s.items {
			typeSet[it.Type] = true
		}
	}
	types := make([]string, 0, len(typeSet))
	for t := range typeSet {
		types = append(types, t)
	}
	sort.Strings(types)
	if len(types) == 0 {
		return fail("the samples hold no change: give a sample in which the tool would change something, so the pack knows its item types")
	}
	two := 2
	k := kinds.Kind{APIVersion: kinds.APIVersion, Name: kindName, Version: 1, Root: describe.RootMerkle1, DefaultTier: 2,
		Description: fmt.Sprintf("Proposed by clearance gate init (experimental) from %s output. Every item type starts at tier 2: set the tier each should have, and add the facts the rules need.", *tool)}
	ruleNames := map[string]bool{}
	for _, t := range types {
		k.ItemTypes = append(k.ItemTypes, kinds.ItemType{Type: globEscape(t)})
		full := slug(*tool) + ":" + slug(t)
		rn := full[:min(len(full), 60)]
		for n := 2; ruleNames[rn]; n++ { // the number is within the 60 too
			end := fmt.Sprintf("-%d", n)
			rn = full[:min(len(full), 60-len(end))] + end
		}
		ruleNames[rn] = true
		k.Rows = append(k.Rows, kinds.Row{Name: rn, When: kinds.RowWhen{Type: []string{globEscape(t)}}, Tier: &two,
			Reason: "starter row from gate init: set the tier a " + t + " change should have"})
	}
	// The fixtures: one description per sample, and a fixture test of the tier the starter table gives it.
	fixtures := map[string][]byte{}
	var c *kinds.Compiled
	for pass := 0; pass < 2; pass++ {
		raw, err := json.Marshal(k)
		if err != nil {
			return fail("%v", err)
		}
		if c, err = kinds.Parse(raw); err != nil {
			return fail("the proposed pack does not load: %v", err)
		}
		if pass == 1 {
			break
		}
		for _, s := range read {
			d, err := fixtureDescription(kindName, tgt, *provider, slug(*tool), s.items)
			if err != nil {
				return fail("fixture %s: %v", s.base, err)
			}
			ev, err := c.Evaluate(d)
			if err != nil {
				return fail("fixture %s: %v", s.base, err)
			}
			var dm map[string]any
			b, _ := json.Marshal(d)
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.UseNumber()
			if err := dec.Decode(&dm); err != nil {
				return fail("%v", err)
			}
			tier := ev.Tier
			k.Tests = append(k.Tests, kinds.Test{Name: s.base, Description: dm, Expect: kinds.TestExpect{Tier: &tier, Rules: ev.Rules()}})
			var buf bytes.Buffer
			if err := writeIndented(&buf, dm); err != nil {
				return fail("%v", err)
			}
			fixtures[s.base] = buf.Bytes()
		}
	}
	for _, r := range c.RunTests() {
		if !r.OK() {
			return fail("the proposed pack's fixture %s fails: %s", r.Name, r.Problem)
		}
	}
	var pack bytes.Buffer
	if err := writeIndented(&pack, k); err != nil {
		return fail("%v", err)
	}
	input, err := relativeTo(*dir, samples[0])
	if err != nil {
		return fail("%v", err)
	}
	files := map[string][]byte{"gate.yaml": gateYAML(*tool, *provider, kindName, tgt, input, format, samples, prop), "pack.json": pack.Bytes()}
	for base, b := range fixtures {
		files[filepath.Join("fixtures", base+".json")] = b
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if _, err := os.Stat(filepath.Join(*dir, n)); err == nil {
			return fail("%s exists: gate init never replaces a file", filepath.Join(*dir, n))
		} else if !errors.Is(err, os.ErrNotExist) {
			return fail("%v", err)
		}
	}
	for _, n := range names {
		p := filepath.Join(*dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return fail("%v", err)
		}
		if err := os.WriteFile(p, files[n], 0o644); err != nil {
			return fail("%v", err)
		}
		fmt.Fprintf(stdout, "wrote %s\n", p)
	}
	fmt.Fprintf(stdout, "%d item types, each at tier 2 in pack.json: set the tiers, then run\n", len(types))
	fmt.Fprintf(stdout, "  clearance kinds lint %s\n", filepath.Join(*dir, "pack.json"))
	for _, s := range read {
		fmt.Fprintf(stdout, "  clearance gate test --kind %s --input %s\n", filepath.Join(*dir, "pack.json"), filepath.Join(*dir, "fixtures", s.base+".json"))
	}
	return 0
}

// fixtureDescription is a change description of the kind over the items, with placeholder source and provider.
func fixtureDescription(kind string, target describe.Target, provider, tool string, items []describe.Item) (*describe.Description, error) {
	if items == nil {
		items = []describe.Item{}
	}
	root, err := describe.Merkle1(items, nil)
	if err != nil {
		return nil, err
	}
	d := &describe.Description{
		Subject:     describe.Subject{Kind: kind, Version: 1, RootFn: describe.RootMerkle1, Root: root},
		Target:      target,
		Items:       items,
		Source:      describe.Source{Repo: "example/" + tool, Commit: strings.Repeat("0", 40)},
		DescribedBy: describe.DescribedBy{Provider: provider},
	}
	return d, d.Validate()
}

func yq(s string) string { b, _ := json.Marshal(s); return string(b) }

func yqList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = yq(x)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// readSample reads a sample as the gate reads its output (internal/gate/generic): one JSON document, or a YAML stream
// read as the list of its documents, empty documents left out.
func readSample(path string, raw []byte, format string) (any, error) {
	if format == "yaml" {
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		docs := []any{}
		for {
			var v any
			err := dec.Decode(&v)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("%s is not YAML: %v", path, err)
			}
			if v != nil {
				docs = append(docs, v)
			}
		}
		// Through JSON, so the presets see what the gate's CEL sees: string keys, numbers.
		b, err := json.Marshal(docs)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		raw = b
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		return nil, fmt.Errorf("%s is not one JSON document (gate init reads the tool's JSON output, or YAML in a .yaml file)", path)
	}
	return presets.Normalize(v)
}

// relativeTo is path as the gate config in dir names it: relative to dir, slash-separated (absolute when the two are
// far apart).
func relativeTo(dir, path string) (string, error) {
	ad, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	ap, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	r, err := filepath.Rel(ad, ap)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(filepath.ToSlash(r), "../../../") { // far apart: the absolute path reads better
		return filepath.ToSlash(ap), nil
	}
	return filepath.ToSlash(r), nil
}

// gateYAML is the proposed gate config, clearance.gate/v1 (schemas/gate.schema.json, SDK-8), with the map as a
// preset. It reads the first sample (describe.input), so `clearance gate hold --dry-run` runs on it as written; for
// real use the input is replaced by the tool's dry-run command.
func gateYAML(tool, provider, kind string, tgt describe.Target, input, format string, samples []string, p presets.Proposal) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# Proposed by `clearance gate init` (experimental) from %s. Review every line before use.\n", strings.Join(samples, ", "))
	for _, n := range p.Notes {
		fmt.Fprintf(&b, "# %s.\n", n)
	}
	b.WriteString("# Every item type starts at tier 2 in pack.json: set the tiers there, sign the pack, and have an admin load it.\n")
	b.WriteString("apiVersion: clearance.gate/v1\n")
	fmt.Fprintf(&b, "provider: %s   # the provider registered for this gate (CLEARANCE_PROVIDERS)\n", yq(provider))
	b.WriteString("kind:\n")
	fmt.Fprintf(&b, "  name: %s\n", yq(kind))
	b.WriteString("  version: 1\n")
	b.WriteString("target:\n")
	fmt.Fprintf(&b, "  scope: %s   # the database, cluster or account the gate changes\n", yq(tgt.Scope))
	fmt.Fprintf(&b, "  environment: %s\n", yq(tgt.Environment))
	fmt.Fprintf(&b, "  app: %s\n", yq(tgt.App))
	b.WriteString("describe:\n")
	fmt.Fprintf(&b, "  # The sample, so `clearance gate hold --dry-run` runs on it. For real use replace input with the dry run\n")
	fmt.Fprintf(&b, "  # whose output looks like it: command: [%s, ...]\n", tool)
	fmt.Fprintf(&b, "  input: %s\n", yq(input))
	fmt.Fprintf(&b, "  format: %s\n", format)
	items := "output"
	for _, k := range p.Path {
		if celMember.MatchString(k) && !slices.Contains([]string{"true", "false", "null", "in"}, k) { // CEL takes these four only in brackets
			items += "." + k
		} else {
			items += "[" + yq(k) + "]"
		}
	}
	fmt.Fprintf(&b, "  items: %s\n", yq(items))
	m := p.Map
	parts := []string{"preset: " + m.Preset}
	if len(m.Type) > 0 {
		parts = append(parts, "type: "+yqList(m.Type))
	}
	if len(m.ID) > 0 {
		parts = append(parts, "id: "+yqList(m.ID))
	}
	if m.Action != "" {
		parts = append(parts, "action: "+yq(m.Action))
	}
	if m.Op != "" {
		parts = append(parts, "op: "+m.Op)
	}
	if len(m.Where) > 0 {
		ks := make([]string, 0, len(m.Where))
		for k := range m.Where {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		var ws []string
		for _, k := range ks {
			ws = append(ws, yq(k)+": "+yq(m.Where[k]))
		}
		parts = append(parts, "where: {"+strings.Join(ws, ", ")+"}")
	}
	if m.Before != "" {
		parts = append(parts, "before: "+yq(m.Before))
	}
	if m.After != "" {
		parts = append(parts, "after: "+yq(m.After))
	}
	fmt.Fprintf(&b, "  map: {%s}\n", strings.Join(parts, ", "))
	return []byte(b.String())
}
