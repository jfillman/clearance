package deprecation

// The charts call some of their values deprecated: in a comment of values.yaml, which names the item's id, or with
// "deprecated": true in values.schema.json. This file holds those words and the registry to each other. An entry for a
// chart value says so in What: "the <chart> chart's <value>, <value> and <value>".

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	chartEntry = regexp.MustCompile(`^the (clearance[a-z0-9-]*) chart's (.+)$`)
	valueName  = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*`)
	itemID     = regexp.MustCompile(`D-[a-z0-9]+(-[a-z0-9]+)*`)
	yamlKey    = regexp.MustCompile(`^( *)([A-Za-z0-9_-]+):`)
)

// chartEntries returns the registry's chart values: chart, then id, then the values.
func chartEntries() map[string]map[string][]string {
	out := map[string]map[string][]string{}
	for _, it := range Default.All() {
		m := chartEntry.FindStringSubmatch(it.What)
		if m == nil {
			continue
		}
		if out[m[1]] == nil {
			out[m[1]] = map[string][]string{}
		}
		for _, v := range valueName.FindAllString(m[2], -1) {
			if v != "and" && v != "a" && v != "string" {
				out[m[1]][it.ID] = append(out[m[1]][it.ID], v)
			}
		}
	}
	return out
}

// within reports whether the value path is parent or lies under it.
func within(path, parent string) bool { return path == parent || strings.HasPrefix(path, parent+".") }

// names reports whether the comment text names the value itself, not a longer path that holds it.
func names(text, value string) bool {
	return regexp.MustCompile(`(^|[^A-Za-z0-9_.])` + regexp.QuoteMeta(value) + `($|[^A-Za-z0-9_.]|\.($|[^A-Za-z0-9_]))`).MatchString(text)
}

// comment is one comment of a values.yaml that says "deprecated", with the path of the key it stands on.
type comment struct {
	line      int
	text, key string
}

func deprecationComments(values string) []comment {
	var out []comment
	var block []string
	type level struct {
		indent int
		name   string
	}
	var stack []level
	for n, l := range strings.Split(values, "\n") {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "#") {
			block = append(block, strings.TrimSpace(strings.TrimLeft(trimmed, "#")))
			continue
		}
		path := ""
		if m := yamlKey.FindStringSubmatch(l); m != nil {
			for len(stack) > 0 && stack[len(stack)-1].indent >= len(m[1]) {
				stack = stack[:len(stack)-1]
			}
			stack = append(stack, level{len(m[1]), m[2]})
			parts := make([]string, len(stack))
			for i, s := range stack {
				parts[i] = s.name
			}
			path = strings.Join(parts, ".")
		}
		if _, after, ok := strings.Cut(l, " #"); ok {
			block = append(block, strings.TrimSpace(after)) // a comment at the end of the line
		}
		if text := strings.Join(block, " "); strings.Contains(strings.ToLower(text), "deprecat") {
			out = append(out, comment{n + 1, text, path})
		}
		block = nil
	}
	return out
}

// schemaDeprecated returns the paths of the properties marked "deprecated": true.
func schemaDeprecated(node map[string]any, path string, out *[]string) {
	if node["deprecated"] == true {
		*out = append(*out, path)
	}
	props, _ := node["properties"].(map[string]any)
	for name, p := range props {
		if child, ok := p.(map[string]any); ok {
			schemaDeprecated(child, strings.TrimPrefix(path+"."+name, "."), out)
		}
	}
}

func TestChartsAndRegistryAgreeOnDeprecatedValues(t *testing.T) {
	dirs, err := filepath.Glob("../../charts/*")
	if err != nil {
		t.Fatal(err)
	}
	entries := chartEntries()
	seen := map[string]bool{}
	comments, marks := 0, 0
	for _, dir := range dirs {
		chart := filepath.Base(dir)
		seen[chart] = true
		values, err := os.ReadFile(filepath.Join(dir, "values.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "values.schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		var schema map[string]any
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatalf("%s: %v", chart, err)
		}
		var marked []string
		schemaDeprecated(schema, "", &marked)
		if want := strings.Count(string(raw), `"deprecated": true`); len(marked) != want {
			t.Errorf("%s: read %d of the schema's %d deprecation marks", chart, len(marked), want)
		}
		marks += len(marked)

		// Each value the chart calls deprecated has an entry.
		for _, path := range marked {
			found := false
			for _, vs := range entries[chart] {
				for _, v := range vs {
					found = found || within(v, path) || within(path, v)
				}
			}
			if !found {
				t.Errorf("%s: values.schema.json marks %s deprecated, but no entry in items.go names it", chart, path)
			}
		}
		said := map[string]string{} // id -> what its comments name, and the keys they stand on
		keys := map[string][]string{}
		for _, c := range deprecationComments(string(values)) {
			comments++
			ids := itemID.FindAllString(c.text, -1)
			if len(ids) == 0 {
				t.Errorf("%s: values.yaml:%d says \"deprecated\" without the item's id (D-...): %s", chart, c.line, c.text)
			}
			covered := false
			for _, id := range ids {
				vs, ok := entries[chart][id]
				if !ok {
					t.Errorf("%s: values.yaml:%d names %s, which is not a value entry of this chart in items.go", chart, c.line, id)
				}
				said[id] += " " + c.text
				keys[id] = append(keys[id], c.key)
				for _, v := range vs {
					covered = covered || within(c.key, v)
				}
			}
			// A comment that starts with DEPRECATED is about the key under it.
			if strings.HasPrefix(c.text, "DEPRECATED") && !covered {
				t.Errorf("%s: values.yaml:%d calls %s deprecated, but %v does not name it in items.go", chart, c.line, c.key, ids)
			}
		}

		// Each entry's values are still called deprecated.
		for id, vs := range entries[chart] {
			for _, v := range vs {
				called := names(said[id], v)
				for _, k := range keys[id] {
					called = called || k == v
				}
				for _, path := range marked {
					called = called || within(v, path)
				}
				if !called {
					t.Errorf("%s: %s lists %s, which neither values.yaml nor values.schema.json calls deprecated", chart, id, v)
				}
			}
		}
	}
	for chart := range entries {
		if !seen[chart] {
			t.Errorf("items.go names the chart %s, which is not under charts/", chart)
		}
	}
	if len(entries) == 0 || comments == 0 || marks == 0 {
		t.Fatalf("found %d charts with entries, %d comments and %d schema marks: the parser is out of date", len(entries), comments, marks)
	}
}
