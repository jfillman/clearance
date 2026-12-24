package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/opclass"
)

func init() {
	cli.Register(cli.Command{Name: "kinds lint", Summary: "beta: check a subject kind pack offline: its schema, the CEL of every rule, the operational classes it names and its fixture tests; exit 0 only when all pass: <pack.json>...", Run: kindsLint})
	cli.Register(cli.Command{Name: "gate test", Summary: "beta: bind and tier a change description against a kind pack locally, with no core: --kind <pack.json> --input <description.json>", Run: gateTest})
}

// kindsLint is `clearance kinds lint <pack>...`. kinds.Parse checks the schema, compiles every rule's CEL with the
// kind library and checks the classes; the fixture tests are then run. It reads its arguments and nothing else.
func kindsLint(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kinds lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, "usage: clearance kinds lint <pack.json>...") }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return 2
	}
	failed := 0
	for _, path := range fs.Args() {
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(stdout, "FAIL %s: %v\n", path, err)
			failed++
			continue
		}
		docs, err := kinds.PackDocuments(raw)
		if err != nil {
			fmt.Fprintf(stdout, "FAIL %s: %v\n", path, err)
			failed++
			continue
		}
		packFailed := false
		seen := map[string]bool{}
		for _, doc := range docs {
			if !lintKind(stdout, path, doc) {
				packFailed = true
			}
			// The loader (kinds.ParsePack) refuses a pack that lists a name twice, so lint does too.
			if name := kindName(doc); name != "" {
				if seen[name] {
					fmt.Fprintf(stdout, "FAIL %s\n  kind %s is in the pack twice; the core refuses the pack\n", path, name)
					packFailed = true
				}
				seen[name] = true
			}
		}
		if packFailed {
			failed++
		}
	}
	if failed > 0 {
		fmt.Fprintf(stderr, "kinds lint: %d of %d packs failed\n", failed, fs.NArg())
		return 1
	}
	return 0
}

// lintKind checks one kind of a pack and prints what it found; it says whether the kind passed.
func lintKind(stdout io.Writer, path string, raw []byte) bool {
	k, err := kinds.Parse(raw)
	if err != nil {
		fmt.Fprintf(stdout, "FAIL %s\n  schema, CEL and classes: %v\n", path, err)
		return false
	}
	itemRules, changeRules := k.Rules()
	rules := len(itemRules) + len(changeRules) + len(k.Consistency)
	results := k.RunTests()
	bad := 0
	for _, r := range results {
		if !r.OK() {
			bad++
		}
	}
	status := "ok  "
	if bad > 0 {
		status = "FAIL"
	}
	fmt.Fprintf(stdout, "%s %s version %d (%s)\n", status, k.Name, k.Version, path)
	fmt.Fprintf(stdout, "  schema            ok\n")
	rows := ""
	if len(k.Rows) > 0 {
		rows = fmt.Sprintf(", %d of them from rows", len(k.Rows))
	}
	fmt.Fprintf(stdout, "  CEL               ok (%d rules compiled: %d item, %d change, %d consistency%s)\n", rules, len(itemRules), len(changeRules), len(k.Consistency), rows)
	fmt.Fprintf(stdout, "  classes           ok\n")
	for _, name := range classless(k) {
		fmt.Fprintf(stdout, "    warning: rule %s names no class: when no rule that fires on a change names one, the change is recorded as %s\n",
			name, strings.Join(opclass.Fallback(), ", "))
	}
	fmt.Fprintf(stdout, "  fixture tests     %d run, %d passed", len(results), len(results)-bad)
	if k.Builtin {
		fmt.Fprint(stdout, " (a built-in kind: its tiers are the core's code, not rules)")
	}
	fmt.Fprintln(stdout)
	for _, r := range results {
		if !r.OK() {
			fmt.Fprintf(stdout, "    FAIL %s: %s\n", r.Name, r.Problem)
		}
	}
	for _, w := range rowWarnings(k) {
		fmt.Fprintf(stdout, "  warning           %s\n", w)
	}
	return bad == 0
}

// classless are the item rules, change rules and table rows of k that name no operational class. None for a built-in kind: the core
// computes its classes from the objects or resources that changed, never from its rules.
func classless(k *kinds.Compiled) []string {
	if _, builtin := kinds.BuiltinNames[k.Name]; builtin {
		return nil
	}
	var out []string
	for _, r := range k.ItemRules {
		if len(r.Class) == 0 {
			out = append(out, r.Name)
		}
	}
	for _, r := range k.ChangeRules {
		if len(r.Class) == 0 {
			out = append(out, r.Name)
		}
	}
	for _, r := range k.Rows {
		if len(r.Class) == 0 {
			out = append(out, r.Name)
		}
	}
	return out
}

// kindName is the name a kind document gives, or "" when it does not decode (lintKind reports that).
func kindName(doc []byte) string {
	var named struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(doc, &named) != nil {
		return ""
	}
	return named.Name
}

// gateTest is `clearance gate test --kind <pack> --input <description>`: Bind and the kind's rules, in this process.
func gateTest(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gate test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kindFile := fs.String("kind", "", "the kind pack (a clearance.kind/v1 JSON file, or a JSON array of them)")
	input := fs.String("input", "", "the change description (a clearance.change-description/v1 JSON file)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: clearance gate test --kind <pack.json> --input <description.json>")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *kindFile == "" || *input == "" {
		fs.Usage()
		return 2
	}
	fail := func(f string, a ...any) int {
		fmt.Fprintf(stderr, "gate test: %s\n", fmt.Sprintf(f, a...))
		return 1
	}
	raw, err := os.ReadFile(*kindFile)
	if err != nil {
		return fail("%v", err)
	}
	docs, err := kinds.PackDocuments(raw)
	if err != nil {
		return fail("%s: %v", *kindFile, err)
	}
	packDigest := kinds.PackDigest(raw)
	var ks []*kinds.Compiled
	seen := map[string]bool{}
	for _, doc := range docs {
		k, err := kinds.Parse(doc)
		if err != nil {
			return fail("%s: %v", *kindFile, err)
		}
		if seen[k.Name] {
			return fail("%s: kind %s is in the pack twice; the core refuses the pack", *kindFile, k.Name)
		}
		seen[k.Name] = true
		ks = append(ks, k)
	}
	raw, err = os.ReadFile(*input)
	if err != nil {
		return fail("%v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		return fail("%s is not one JSON document", *input)
	}
	d, err := describe.Parse(doc)
	if err != nil {
		return fail("%s is not a change description: %v", *input, err)
	}
	k := ks[0]
	for _, c := range ks {
		if c.Name == d.Subject.Kind {
			k = c
		}
	}
	if len(ks) > 1 || !k.Builtin {
		fmt.Fprintf(stdout, "pack %s (%s)\n", *kindFile, packDigest)
	}
	if err := k.Bind(d); err != nil {
		fmt.Fprintf(stdout, "refused: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "kind %s version %d: the description binds (%d items)\n", k.Name, k.Version, len(d.Items))
	ev, err := k.Evaluate(d)
	switch {
	case errors.Is(err, kinds.ErrBuiltin):
		for _, it := range d.Items {
			fmt.Fprintf(stdout, "  %s %s %s\n", it.Op, it.Type, it.ID)
		}
		fmt.Fprintln(stdout, "tiers are not evaluated here: a built-in kind's tiers are the core's code (POST /v1/clearance-policy/explain gives them)")
		return 0
	case err != nil:
		fmt.Fprintf(stdout, "refused: %v\n", err)
		return 1
	}
	for _, it := range ev.Items {
		fmt.Fprintf(stdout, "  tier %d  %s\n", it.Tier, strings.TrimSpace(it.Type+" "+it.ID))
		for _, f := range it.Firing {
			fmt.Fprintf(stdout, "          fired %s (tier %d)%s\n", f.Rule, f.Tier, firingNote(f))
		}
		if len(it.Firing) == 0 {
			fmt.Fprintf(stdout, "          no rule fired: the kind's default tier\n")
		}
	}
	for _, f := range ev.Change {
		fmt.Fprintf(stdout, "  change rule %s fired (tier %d)%s\n", f.Rule, f.Tier, firingNote(f))
	}
	fmt.Fprintf(stdout, "change tier %d (the rules alone: a repository's overrides and the core's invariants run in the core)\n", ev.Tier)
	return 0
}

func firingNote(f kinds.Firing) string {
	switch {
	case f.Error != "":
		return ": the rule could not be evaluated, so it raises to tier 3: " + f.Error
	case len(f.Class) > 0:
		return ", class " + strings.Join(f.Class, ", ")
	}
	return ""
}

// rowWarnings are what lint says of a kind's rows without failing it. A fieldsUnder row matches only an item whose
// every changed field is under its pointers: the right meaning for a row that lowers a tier, but a row that raises
// above defaultTier then misses an item that changes one of those fields and another (clearance.yaml's
// tiers.N.items.fields, which raises, matches when any field is under).
func rowWarnings(k *kinds.Compiled) []string {
	var out []string
	for _, r := range k.Rows {
		if len(r.When.FieldsUnder) > 0 && r.Tier != nil && *r.Tier > k.DefaultTier {
			out = append(out, fmt.Sprintf("row %s raises to tier %d with fieldsUnder, which matches only an item whose every changed field is under %s; "+
				"an item that also changes another field does not match", r.Name, *r.Tier, strings.Join(r.When.FieldsUnder, ", ")))
		}
	}
	return out
}
