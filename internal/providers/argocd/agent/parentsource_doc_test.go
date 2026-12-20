package agent_test

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"text/template"

	"go.yaml.in/yaml/v3"

	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// docExample is the yaml block that follows marker in docs/gate/annotation-parent.md.
func docExample(t *testing.T, doc, marker string) string {
	t.Helper()
	i := strings.Index(doc, "<!-- parent-source example: "+marker+" -->")
	if i < 0 {
		t.Fatalf("docs/gate/annotation-parent.md has no %s example", marker)
	}
	rest := doc[i:]
	start := strings.Index(rest, "```yaml\n")
	if start < 0 {
		t.Fatalf("the %s example has no yaml block", marker)
	}
	rest = rest[start+len("```yaml\n"):]
	end := strings.Index(rest, "\n```")
	if end < 0 {
		t.Fatalf("the %s example's block is not closed", marker)
	}
	return rest[:end]
}

// annotationOf parses a rendered Application and returns its parent-source annotation and spec.source.
func annotationOf(t *testing.T, rendered []byte) (string, json.RawMessage) {
	t.Helper()
	var app struct {
		Metadata struct {
			Annotations map[string]string `yaml:"annotations"`
		} `yaml:"metadata"`
		Spec struct {
			Source map[string]any `yaml:"source"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(rendered, &app); err != nil {
		t.Fatalf("%v\n%s", err, rendered)
	}
	src, err := json.Marshal(app.Spec.Source)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := app.Metadata.Annotations[agent.AnnParentSource]
	if !ok {
		t.Fatalf("no %s annotation in\n%s", agent.AnnParentSource, rendered)
	}
	return v, src
}

// checkValue parses a parent-source value with the agent's own parser, and checks it names exactly the source.
func checkValue(t *testing.T, v string, source json.RawMessage) {
	t.Helper()
	srcs, err := agent.ParseParentSource(v)
	if err != nil {
		t.Fatalf("the agent refuses %s: %v", v, err)
	}
	if len(srcs) != 1 {
		t.Fatalf("want the one source, got %d", len(srcs))
	}
	sameRaw(t, string(srcs[0]), string(source))
}

// TestParentSourceDocExamples (CF-19, done-when 3): the examples in docs/gate/annotation-parent.md pass the agent's own parser. The
// ApplicationSet's templatePatch is rendered as Argo CD's goTemplate would, with the two functions it uses.
func TestParentSourceDocExamples(t *testing.T) {
	raw, err := os.ReadFile("../../../../docs/gate/annotation-parent.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)

	t.Run("app-of-apps", func(t *testing.T) {
		v, src := annotationOf(t, []byte(docExample(t, doc, "app-of-apps")))
		checkValue(t, v, src)
	})

	t.Run("applicationset", func(t *testing.T) {
		var set struct {
			Spec struct {
				GoTemplate bool `yaml:"goTemplate"`
				Generators []struct {
					List struct {
						Elements []map[string]any `yaml:"elements"`
					} `yaml:"list"`
				} `yaml:"generators"`
				PreservedFields struct {
					Annotations []string `yaml:"annotations"`
				} `yaml:"preservedFields"`
				TemplatePatch string `yaml:"templatePatch"`
			} `yaml:"spec"`
		}
		if err := yaml.Unmarshal([]byte(docExample(t, doc, "applicationset")), &set); err != nil {
			t.Fatal(err)
		}
		if !set.Spec.GoTemplate || len(set.Spec.Generators) != 1 || len(set.Spec.Generators[0].List.Elements) == 0 {
			t.Fatalf("the example is not a goTemplate list ApplicationSet: %+v", set.Spec)
		}
		for _, a := range set.Spec.PreservedFields.Annotations {
			if a == agent.AnnParentSource {
				t.Fatal("the example preserves the parent-source annotation: it would never be updated")
			}
		}
		funcs := template.FuncMap{
			"list": func(v ...any) []any { return v },
			"toJson": func(v any) string {
				b, _ := json.Marshal(v)
				return string(b)
			},
			"quote": func(s string) string { return fmt.Sprintf("%q", s) },
		}
		tpl, err := template.New("patch").Funcs(funcs).Option("missingkey=error").Parse(set.Spec.TemplatePatch)
		if err != nil {
			t.Fatal(err)
		}
		for _, el := range set.Spec.Generators[0].List.Elements {
			var out strings.Builder
			if err := tpl.Execute(&out, el); err != nil {
				t.Fatal(err)
			}
			v, src := annotationOf(t, []byte(out.String()))
			checkValue(t, v, src)
		}
	})
}
