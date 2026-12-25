package generic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	gocel "cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"github.com/bmatcuk/doublestar/v4"
	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/describe"
	kcel "github.com/jfillman/clearance/internal/kinds/cel"
	"github.com/jfillman/clearance/internal/kinds/presets"
)

// MaxOutput bounds the describe step's output.
const MaxOutput = 64 << 20

// Runner runs the describe command: argv in dir, its standard output returned. A variable of the commands so a test
// needs no real tool.
type Runner func(ctx context.Context, dir string, argv []string, stderr io.Writer) ([]byte, error)

// Exec runs argv with no shell. The command must exit 0.
func Exec(ctx context.Context, dir string, argv []string, stderr io.Writer) ([]byte, error) {
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &limited{w: &out, n: MaxOutput}, stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("describe.command %s: %w", argv[0], err)
	}
	return out.Bytes(), nil
}

type limited struct {
	w io.Writer
	n int64
}

func (l *limited) Write(p []byte) (int, error) {
	if int64(len(p)) > l.n {
		return 0, fmt.Errorf("the output is over %d bytes", MaxOutput)
	}
	l.n -= int64(len(p))
	return l.w.Write(p)
}

// Inputs are what a description takes beyond the configuration: the target's overrides, the commit and who
// described it.
type Inputs struct {
	Target      Target // non-empty members override the configuration's
	Repo        string
	Commit      string
	Base        string
	PR          int64
	DescribedBy describe.DescribedBy
}

// Described is a description and what went into it.
type Described struct {
	Description *describe.Description
	// Files are the bound files' digests by path (slash-separated, relative to the configuration's directory).
	Files map[string]string
	// Output is the digest of the redacted output, when bind.output is set.
	Output string
	// Before is the described items' state before the change (describe.map.before), for readback.inventory dryRun;
	// nil otherwise.
	Before Snapshot
}

// Describe runs the describe step and builds the change description: items and facts from the output, the bind
// fact, the merkle/1 root.
func (g *Gate) Describe(ctx context.Context, run Runner, in Inputs, stderr io.Writer) (*Described, error) {
	d0 := g.Config.Describe
	raw, err := g.output(ctx, run, stderr, d0.Command, d0.Input, "describe.input")
	if err != nil {
		return nil, err
	}
	out, err := g.parseOutput(raw, d0.Format)
	if err != nil {
		return nil, err
	}
	items, before, err := g.mapItems(out)
	if err != nil {
		return nil, err
	}
	facts := map[string]any{}
	for name, p := range g.facts {
		v, err := eval(p, map[string]any{"output": out})
		if err != nil {
			return nil, fmt.Errorf("describe.facts.%s: %w", name, err)
		}
		facts[name] = v
	}
	res := &Described{Before: before}
	if b := g.Config.Bind; b != nil {
		bind := map[string]any{}
		if len(b.Files) > 0 {
			res.Files, err = g.FileDigests()
			if err != nil {
				return nil, err
			}
			bind["files"], err = FilesDigest(res.Files)
			if err != nil {
				return nil, err
			}
		}
		if b.Output {
			var keep []string
			if g.Config.Redact != nil {
				keep = g.Config.Redact.Keep
			}
			c, err := canon.Canonical(kcel.Redact(out, keep))
			if err != nil {
				return nil, err
			}
			res.Output = kcel.SHA256(c)
			bind["output"] = res.Output
		}
		if len(bind) > 0 {
			facts[BindFact] = bind
		}
	}
	t := g.Config.Target
	for _, o := range []struct {
		to *string
		v  string
	}{{&t.Scope, in.Target.Scope}, {&t.Environment, in.Target.Environment}, {&t.App, in.Target.App}} {
		if o.v != "" {
			*o.to = o.v
		}
	}
	if t.Scope == "" || t.Environment == "" || t.App == "" {
		return nil, errors.New("target: scope, environment and app are each set, in the configuration or by --scope, --env and --app")
	}
	if in.Repo == "" || in.Commit == "" {
		return nil, errors.New("the repository and commit come from GITHUB_REPOSITORY and GITHUB_SHA, or --repo and --head")
	}
	if len(facts) == 0 {
		facts = nil
	}
	root, err := describe.Merkle1(items, facts)
	if err != nil {
		return nil, err
	}
	d := &describe.Description{
		Subject:     describe.Subject{Kind: g.Config.Kind.Name, Version: g.Config.Kind.Version, RootFn: describe.RootMerkle1, Root: root, Facts: facts},
		Target:      describe.Target{Scope: t.Scope, Environment: strings.ToLower(t.Environment), App: t.App},
		Items:       items,
		Source:      describe.Source{Repo: strings.ToLower(in.Repo), Commit: in.Commit, Base: in.Base, PR: in.PR},
		DescribedBy: in.DescribedBy,
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	res.Description = d
	return res, nil
}

func (g *Gate) output(ctx context.Context, run Runner, stderr io.Writer, command []string, input, where string) ([]byte, error) {
	if len(command) > 0 {
		if run == nil {
			run = Exec
		}
		return run(ctx, g.Dir, command, stderr)
	}
	f, err := os.Open(g.path(input))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxOutput+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxOutput {
		return nil, fmt.Errorf("%s is over %d bytes", where, MaxOutput)
	}
	return raw, nil
}

func (g *Gate) path(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(g.Dir, p)
}

// parseOutput reads the output as JSON (one document) or YAML (a stream: always the list of its documents), numbers
// kept exact.
func (g *Gate) parseOutput(raw []byte, format string) (any, error) {
	if format == "yaml" {
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		var docs []any
		for {
			var v any
			err := dec.Decode(&v)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("the output is not YAML: %w", err)
			}
			if v == nil {
				continue // an empty document between separators
			}
			p, err := plain(v)
			if err != nil {
				return nil, err
			}
			docs = append(docs, p)
		}
		if docs == nil {
			docs = []any{}
		}
		return presets.Normalize(docs)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("the output is not JSON: %w", err)
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("the output is more than one JSON document (format: yaml reads a stream)")
	}
	return presets.Normalize(v)
}

func (g *Gate) mapItems(out any) ([]describe.Item, Snapshot, error) {
	list, err := eval(g.items, map[string]any{"output": out})
	if err != nil {
		return nil, nil, fmt.Errorf("describe.items: %w", err)
	}
	entries, ok := list.([]any)
	if !ok {
		return nil, nil, fmt.Errorf("describe.items is a list, not %T", list)
	}
	if len(entries) > describe.MaxItems {
		return nil, nil, fmt.Errorf("describe.items gives %d items: a description has at most %d", len(entries), describe.MaxItems)
	}
	var before Snapshot
	if g.before != nil {
		before = Snapshot{}
	}
	if p := g.Config.Describe.Map.Preset; p != nil {
		items, err := p.Items(entries)
		if err != nil {
			return nil, nil, fmt.Errorf("describe.map (preset %s): %w", p.Preset, err)
		}
		if items == nil {
			items = []describe.Item{}
		}
		return items, before, nil
	}
	items := make([]describe.Item, 0, len(entries))
	for i, e := range entries {
		vars := map[string]any{"output": out, "entry": e}
		str := func(p gocel.Program, what string) (string, error) {
			v, err := eval(p, vars)
			if err != nil {
				return "", fmt.Errorf("describe.map.%s of entry %d: %w", what, i, err)
			}
			s, ok := v.(string)
			if !ok {
				return "", fmt.Errorf("describe.map.%s of entry %d is a string, not %T", what, i, v)
			}
			return s, nil
		}
		var it describe.Item
		if it.Type, err = str(g.typ, "type"); err != nil {
			return nil, nil, err
		}
		if it.ID, err = str(g.id, "id"); err != nil {
			return nil, nil, err
		}
		if it.Op, err = str(g.op, "op"); err != nil {
			return nil, nil, err
		}
		if g.hash != nil {
			if it.Hash, err = str(g.hash, "hash"); err != nil {
				return nil, nil, err
			}
		}
		if g.fields != nil {
			v, err := eval(g.fields, vars)
			if err != nil {
				return nil, nil, fmt.Errorf("describe.map.fields of entry %d: %w", i, err)
			}
			l, ok := v.([]any)
			if !ok {
				return nil, nil, fmt.Errorf("describe.map.fields of entry %d is a list of strings", i)
			}
			for _, f := range l {
				s, ok := f.(string)
				if !ok {
					return nil, nil, fmt.Errorf("describe.map.fields of entry %d is a list of strings", i)
				}
				it.Fields = append(it.Fields, s)
			}
		}
		if g.attrs != nil {
			v, err := eval(g.attrs, vars)
			if err != nil {
				return nil, nil, fmt.Errorf("describe.map.attrs of entry %d: %w", i, err)
			}
			m, ok := v.(map[string]any)
			if !ok {
				return nil, nil, fmt.Errorf("describe.map.attrs of entry %d is a map, not %T", i, v)
			}
			if len(m) > 0 {
				it.Attrs = m
			}
		}
		if g.values != nil {
			if it.ValueDigests, err = valuesOf(g.values, vars, fmt.Sprintf("describe.map.values of entry %d", i), g.Config.Sensitive); err != nil {
				return nil, nil, err
			}
		}
		if g.before != nil {
			vd, err := valuesOf(g.before, vars, fmt.Sprintf("describe.map.before of entry %d", i), g.Config.Sensitive)
			if err != nil {
				return nil, nil, err
			}
			if vd != nil || it.Op != describe.OpCreate { // an item a create brings has no state before it
				if vd == nil {
					vd = map[string]string{}
				}
				before[ItemKey{it.Type, it.ID}] = vd
			}
		}
		items = append(items, it)
	}
	return items, before, nil
}

// valuesOf evaluates a values map (JSON pointer to value) and hashes it: each value is the sha256 of its canonical
// JSON, the string describe.ValuePresent passes as itself (a sensitive field), a null value is an absent field. nil
// when nothing is left.
func valuesOf(p gocel.Program, vars map[string]any, where string, sensitive []string) (map[string]string, error) {
	v, err := eval(p, vars)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", where, err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is a map of JSON pointer to value, not %T", where, v)
	}
	if len(m) > describe.MaxValueDigests {
		return nil, fmt.Errorf("%s has %d fields: at most %d", where, len(m), describe.MaxValueDigests)
	}
	out := map[string]string{}
	for ptr, x := range m {
		if !strings.HasPrefix(ptr, "/") {
			return nil, fmt.Errorf("%s: %q is not a JSON pointer", where, ptr)
		}
		// The message names the pointers, never the value.
		if m := marked(ptr, sensitive); m != "" && x != nil && x != describe.ValuePresent {
			return nil, fmt.Errorf("%s: %q holds %q, which sensitive marks: map it to %q or null, never to its value; nothing is sent",
				where, ptr, m, describe.ValuePresent)
		}
		switch x {
		case nil:
			continue
		case describe.ValuePresent:
			out[ptr] = describe.ValuePresent
			continue
		}
		c, err := canon.Canonical(x)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", where, ptr, err)
		}
		out[ptr] = canon.SHA256Hex(c)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// marked is the sensitive pointer that the field at ptr is, lies under or contains, or "": a digest of an object
// with a secret in it is a digest of the secret.
func marked(ptr string, sensitive []string) string {
	for _, m := range sensitive {
		if ptr == m || strings.HasPrefix(ptr, m+"/") || strings.HasPrefix(m, ptr+"/") {
			return m
		}
	}
	return ""
}

// CommandError is a readback whose command failed, rather than one whose output could not be read.
type CommandError struct{ Err error }

func (e *CommandError) Error() string { return e.Err.Error() }
func (e *CommandError) Unwrap() error { return e.Err }

// Readback runs the readback step (readback.command or readback.input) and maps its items to a snapshot: each read
// item by key, with its values hashed as describe.map.values hashes after-values. Values never leave the runner;
// only the digests are returned. An error may hold what the target gave: it is for the runner's own log. A command that
// failed is a *CommandError; every other error is output that could not be read.
func (g *Gate) Readback(ctx context.Context, run Runner, stderr io.Writer) (Snapshot, error) {
	rb := g.Config.Readback
	if rb == nil {
		return nil, errors.New("the configuration has no readback")
	}
	raw, err := g.output(ctx, run, stderr, rb.Command, rb.Input, "readback.input")
	if err != nil && len(rb.Command) > 0 {
		err = &CommandError{err}
	}
	if err != nil {
		return nil, fmt.Errorf("readback: %w", err)
	}
	out, err := g.parseOutput(raw, rb.Format)
	if err != nil {
		return nil, fmt.Errorf("readback: %w", err)
	}
	list, err := eval(g.rbItems, map[string]any{"output": out})
	if err != nil {
		return nil, fmt.Errorf("readback.items: %w", err)
	}
	entries, ok := list.([]any)
	if !ok {
		return nil, fmt.Errorf("readback.items is a list, not %T", list)
	}
	if len(entries) > MaxReadbackItems {
		return nil, fmt.Errorf("readback.items gives %d items: at most %d", len(entries), MaxReadbackItems)
	}
	snap := Snapshot{}
	for i, e := range entries {
		vars := map[string]any{"output": out, "entry": e}
		var key [2]string
		for j, p := range []gocel.Program{g.rbType, g.rbID} {
			v, err := eval(p, vars)
			if err != nil {
				return nil, fmt.Errorf("readback.map of entry %d: %w", i, err)
			}
			s, ok := v.(string)
			if !ok || s == "" {
				return nil, fmt.Errorf("readback.map.%s of entry %d is a string", []string{"type", "id"}[j], i)
			}
			key[j] = s
		}
		k := ItemKey{key[0], key[1]}
		if _, dup := snap[k]; dup {
			return nil, fmt.Errorf("readback.items lists %s twice", k)
		}
		vd := map[string]string{}
		if g.rbValues != nil {
			m, err := valuesOf(g.rbValues, vars, fmt.Sprintf("readback.map.values of entry %d", i), g.Config.Sensitive)
			if err != nil {
				return nil, err
			}
			if m != nil {
				vd = m
			}
		}
		snap[k] = vd
	}
	return snap, nil
}

// eval runs a program and gives its result as JSON's values.
func eval(p gocel.Program, vars map[string]any) (any, error) {
	v, _, err := p.Eval(vars)
	if err != nil {
		return nil, err
	}
	return native(v, 0)
}

func native(v ref.Val, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("a value nested deeper than 64")
	}
	switch x := v.(type) {
	case *types.Err:
		return nil, x
	case types.String:
		return string(x), nil
	case types.Bool:
		return bool(x), nil
	case types.Int:
		return int64(x), nil
	case types.Uint:
		return uint64(x), nil
	case types.Double:
		return float64(x), nil
	case types.Null:
		return nil, nil
	case traits.Lister:
		n, _ := x.Size().(types.Int)
		out := make([]any, 0, int(n))
		it := x.Iterator()
		for it.HasNext() == types.True {
			e, err := native(it.Next(), depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
		return out, nil
	case traits.Mapper:
		out := map[string]any{}
		it := x.Iterator()
		for it.HasNext() == types.True {
			k := it.Next()
			ks, ok := k.(types.String)
			if !ok {
				return nil, fmt.Errorf("a map key is %s, not a string", k.Type())
			}
			e, err := native(x.Get(k), depth+1)
			if err != nil {
				return nil, err
			}
			out[string(ks)] = e
		}
		return out, nil
	}
	return nil, fmt.Errorf("a %s is not a JSON value", v.Type())
}

// FileDigests are the bound files' sha256 by path: every glob of bind.files, each matching at least one regular file.
func (g *Gate) FileDigests() (map[string]string, error) {
	out, missing, err := g.BoundFileDigests()
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("bind.files: %s matches no file", missing[0])
	}
	return out, nil
}

// BoundFileDigests are the bound files' sha256 by path, as FileDigests, but a glob of bind.files that matches no file
// is given back in missing rather than as an error: after the apply a bound file may be gone (deleted by the apply or
// by tampering), and the report records that as a mismatch, never as nothing. A glob outside the configuration's
// directory, a bad glob or an unreadable file is still an error.
func (g *Gate) BoundFileDigests() (files map[string]string, missing []string, err error) {
	out := map[string]string{}
	if g.Config.Bind == nil {
		return out, nil, nil
	}
	fsys := os.DirFS(g.Dir)
	for _, pat := range g.Config.Bind.Files {
		if filepath.IsAbs(pat) || strings.HasPrefix(filepath.ToSlash(filepath.Clean(pat)), "../") {
			return nil, nil, fmt.Errorf("bind.files: %s is not under the configuration's directory", pat)
		}
		matches, err := doublestar.Glob(fsys, filepath.ToSlash(pat), doublestar.WithFilesOnly())
		if err != nil {
			return nil, nil, fmt.Errorf("bind.files: %s: %w", pat, err)
		}
		if len(matches) == 0 {
			missing = append(missing, pat)
			continue
		}
		for _, m := range matches {
			b, err := os.ReadFile(filepath.Join(g.Dir, filepath.FromSlash(m)))
			if err != nil {
				return nil, nil, err
			}
			sum := sha256.Sum256(b)
			out[m] = hex.EncodeToString(sum[:])
		}
	}
	return out, missing, nil
}

// FilesDigest is bind.files' digest: sha256 of the canonical JSON of path to digest.
func FilesDigest(files map[string]string) (string, error) {
	m := make(map[string]any, len(files))
	for k, v := range files {
		m[k] = v
	}
	c, err := canon.Canonical(m)
	if err != nil {
		return "", err
	}
	return kcel.SHA256(c), nil
}

// Applied evaluates report.applied over the apply's exit status and log.
func (g *Gate) Applied(exitCode int, log string) (bool, error) {
	v, err := eval(g.applied, map[string]any{"exitCode": int64(exitCode), "log": log})
	if err != nil {
		return false, fmt.Errorf("report.applied: %w", err)
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("report.applied is a boolean, not %T", v)
	}
	return b, nil
}

// Rebound is d with its bound files' digest replaced by files' (the fact bind.files) and its root recomputed: what
// was applied when the files changed after the change was described. d is not changed.
func Rebound(d *describe.Description, files map[string]string) (*describe.Description, error) {
	fd, err := FilesDigest(files)
	if err != nil {
		return nil, err
	}
	out := *d
	out.Subject.Facts = map[string]any{}
	for k, v := range d.Subject.Facts {
		out.Subject.Facts[k] = v
	}
	bind, _ := d.Subject.Facts[BindFact].(map[string]any)
	nb := map[string]any{}
	for k, v := range bind {
		nb[k] = v
	}
	nb["files"] = fd
	out.Subject.Facts[BindFact] = nb
	if out.Subject.Root, err = describe.Merkle1(out.Items, out.Subject.Facts); err != nil {
		return nil, err
	}
	return &out, nil
}

// BoundFiles is the bind.files digest a description carries ("" when none).
func BoundFiles(d *describe.Description) string {
	bind, _ := d.Subject.Facts[BindFact].(map[string]any)
	s, _ := bind["files"].(string)
	return s
}

// Keys is a sorted list of a map's keys.
func Keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
