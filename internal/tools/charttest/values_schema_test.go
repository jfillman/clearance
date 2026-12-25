// Each chart's values.schema.json names every setting with its type and refuses a name it does not know.
package charttest

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

const repoRoot = "../../.."

var chartNames = []string{"clearance", "clearance-argocd-agent", "clearance-observe-k8s", "clearance-observe-aws", "clearance-witness"}

// notInValues are the names a schema has that the chart's values.yaml does not show, apart from ledger.key's, which
// tools/docs/settings.yaml lists, and what an empty map's entries are called. core.replicas is declared so that the
// template's own refusal, which says why, still answers.
var notInValues = map[string][]string{
	"clearance":              {"enabled", "core.replicas"},
	"clearance-argocd-agent": {"enabled", "gateRule.version", "gateRule.select", "gateRule.exempt"},
	"clearance-observe-k8s":  {"enabled"},
	"clearance-observe-aws":  {"enabled"},
	"clearance-witness":      {"enabled"},
}

// openMaps are the maps with defaults of their own whose keys are still the operator's (an empty default is open anyway).
var openMaps = []string{"resources", "podSelector"}

func readYAML(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := yaml.Unmarshal(b, &out); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return out
}

func readSchema(t *testing.T, chart string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, "charts", chart, "values.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("%s: %v", chart, err)
	}
	return out
}

// describedUnderNull are the settings of tools/docs/settings.yaml that have a `default` of their own: the ones under a
// value that is null in values.yaml.
func describedUnderNull(t *testing.T) []string {
	t.Helper()
	var out []string
	braces := regexp.MustCompile(`\{([^{}]*)\}`)
	var expand func(string)
	expand = func(s string) {
		m := braces.FindStringSubmatchIndex(s)
		if m == nil {
			out = append(out, s)
			return
		}
		for _, alt := range strings.Split(s[m[2]:m[3]], ",") {
			expand(s[:m[0]] + strings.TrimSpace(alt) + s[m[1]:])
		}
	}
	for _, p := range readYAML(t, filepath.Join(repoRoot, "tools/docs/settings.yaml"))["pages"].([]any) {
		for _, s := range p.(obj)["sections"].([]any) {
			for _, e := range s.(obj)["settings"].([]any) {
				if _, ok := e.(obj)["default"]; !ok {
					continue
				}
				names, ok := e.(obj)["set"].([]any)
				if !ok {
					names = []any{e.(obj)["set"]}
				}
				for _, n := range names {
					expand(n.(string))
				}
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("tools/docs/settings.yaml describes no setting under a null value: the reading is broken")
	}
	return out
}

// TestTheSchemasNameExactlyTheSettings fails when a setting is added to values.yaml without a schema entry, when a
// schema keeps a name the chart no longer has, and when a map of the chart's own names is left open.
func TestTheSchemasNameExactlyTheSettings(t *testing.T) {
	for _, chart := range chartNames {
		t.Run(chart, func(t *testing.T) {
			schema := readSchema(t, chart)
			values := readYAML(t, filepath.Join(repoRoot, "charts", chart, "values.yaml"))
			extra := slices.Clone(notInValues[chart])
			if chart == "clearance" {
				extra = append(extra, describedUnderNull(t)...)
			}
			if schema["additionalProperties"] != false {
				t.Error("the top level is open")
			}
			var fromValues func(path string, value any, node map[string]any)
			fromValues = func(path string, value any, node map[string]any) {
				if node["type"] == nil && node["anyOf"] == nil {
					t.Errorf("%s has no type in values.schema.json", path)
				}
				m, isMap := value.(map[string]any)
				name := path[strings.LastIndex(path, ".")+1:]
				if !isMap || len(m) == 0 || slices.Contains(openMaps, name) || path == "global" {
					return
				}
				if node["additionalProperties"] != false {
					t.Errorf("%s: add \"additionalProperties\": false, or a misspelt name under it is ignored", path)
				}
				props, _ := node["properties"].(map[string]any)
				for k, v := range m {
					child, ok := props[k].(map[string]any)
					if !ok {
						t.Errorf("%s.%s is in values.yaml and not in values.schema.json", path, k)
						continue
					}
					fromValues(path+"."+k, v, child)
				}
			}
			props := schema["properties"].(map[string]any)
			for k, v := range values {
				child, ok := props[k].(map[string]any)
				if !ok {
					t.Errorf("%s is in values.yaml and not in values.schema.json", k)
					continue
				}
				fromValues(k, v, child)
			}

			found := map[string]bool{}
			var fromSchema func(prefix string, node map[string]any, value any)
			fromSchema = func(prefix string, node map[string]any, value any) {
				ps, _ := node["properties"].(map[string]any)
				for k, p := range ps {
					path := prefix + k
					v, ok := value.(map[string]any)[k]
					if !ok {
						// An old name of a renamed setting: in the schema only. TestTheNameTableEqualsTheChartsAndTheDocs
						// holds these to the list of renames.
						if p.(map[string]any)["deprecated"] == true {
							continue
						}
						found[path] = true
						if !slices.Contains(extra, path) {
							t.Errorf("%s is in values.schema.json and not in values.yaml", path)
						}
						continue
					}
					if _, isMap := v.(map[string]any); isMap && path != "global" {
						fromSchema(path+".", p.(map[string]any), v)
					} else if v == nil {
						fromSchema(path+".", p.(map[string]any), map[string]any{})
					}
				}
			}
			fromSchema("", schema, values)
			for _, n := range extra {
				if !found[n] {
					t.Errorf("%s: expected in values.schema.json and not in values.yaml, and it is not so", n)
				}
			}
		})
	}
}

// chartHelm renders one chart over its minimal CI values file.
func chartHelm(t *testing.T, chart string, args ...string) (string, error) {
	t.Helper()
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	dir := filepath.Join(repoRoot, "charts", chart)
	base := []string{"template", "t", dir, "--namespace", "clearance", "-f", filepath.Join(dir, "ci", "minimal-values.yaml")}
	out, err := exec.Command(bin, append(base, args...)...).CombinedOutput()
	return string(out), err
}

func TestAnUnknownNameIsRefused(t *testing.T) {
	refused := func(chart, at, name string, args ...string) {
		t.Helper()
		out, err := chartHelm(t, chart, args...)
		want := "at '" + at + "': additional properties '" + name + "' not allowed"
		if err == nil || !strings.Contains(out, want) {
			t.Errorf("%s %v: want %q, got %v\n%.600s", chart, args, want, err, out)
		}
	}
	for _, chart := range chartNames {
		if out, err := chartHelm(t, chart); err != nil {
			t.Fatalf("%s does not render: %v\n%s", chart, err, out)
		}
		refused(chart, "", "mispelledName", "--set", "mispelledName.foo=1")
		refused(chart, "/image", "tga", "--set", "image.tga=v1")
	}
	refused("clearance", "/core", "replicaz", "--set", "core.replicaz=3")
	refused("clearance", "/providers/0", "principal", "--set-json",
		`providers=[{"name":"gateway","version":"1.0.0","principal":["a/b"]}]`)
	refused("clearance", "/api/feedReaders/0", "clusters", "--set-json", `api.feedReaders=[{"principal":"a","clusters":"b"}]`)
	refused("clearance-argocd-agent", "/argocd/additionalApplicationControllers/0", "requiresGrant", "--set-json",
		`argocd.additionalApplicationControllers=[{"serviceAccount":"a/b","requiresGrant":true}]`)
	refused("clearance-observe-k8s", "/watch/resources/0", "namespace", "--set-json",
		`watch.resources=[{"version":"v1","resource":"configmaps","kind":"ConfigMap","namespace":true}]`)
	refused("clearance-observe-aws", "/workspaces/0", "buckets", "--set-json", `workspaces=[{"name":"a","buckets":"b"}]`)
}

// signing.kms and gate.requireVerifiedApplyPath sound like protection and are not built. The chart does not have them,
// so it refuses them by name, with a value or empty.
func TestTheReservedSettingsAreRefused(t *testing.T) {
	for set, want := range map[string]string{
		"signing.kms=awskms:///arn:aws:kms:us-east-1:111122223333:key/k": "at '/signing': additional properties 'kms' not allowed",
		"signing.kms=": "at '/signing': additional properties 'kms' not allowed",
		"gate.requireVerifiedApplyPath[0]=*/prod": "at '/gate': additional properties 'requireVerifiedApplyPath' not allowed",
	} {
		if out, err := chartHelm(t, "clearance", "--set", set); err == nil || !strings.Contains(out, want) {
			t.Errorf("%s: want %q, got %v\n%.600s", set, want, err, out)
		}
	}
}

func TestCoreReplicasKeepsItsOwnRefusal(t *testing.T) {
	out, err := chartHelm(t, "clearance", "--set", "core.replicas=2")
	if err == nil || !strings.Contains(out, "core.replicas is not a setting") {
		t.Errorf("want the template's refusal of core.replicas, got %v\n%s", err, out)
	}
}

// A chart that has this one as a dependency passes its own names under global, and sets enabled for its condition.
func TestAParentChartWithItsOwnGlobalValuesRenders(t *testing.T) {
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	parent := t.TempDir()
	var deps strings.Builder
	deps.WriteString("apiVersion: v2\nname: parent\nversion: 0.1.0\ndependencies:\n")
	values := obj{"global": obj{"teamName": "platform", "parentOnly": obj{"a": 1}}}
	for _, chart := range chartNames {
		if err := os.CopyFS(filepath.Join(parent, "charts", chart), os.DirFS(filepath.Join(repoRoot, "charts", chart))); err != nil {
			t.Fatal(err)
		}
		deps.WriteString("  - {name: " + chart + ", version: 0.0.0-dev, condition: " + chart + ".enabled}\n")
		sub := readYAML(t, filepath.Join(repoRoot, "charts", chart, "ci", "minimal-values.yaml"))
		sub["enabled"] = true
		values[chart] = sub
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(parent, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b, err := yaml.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	write("Chart.yaml", deps.String())
	write("values.yaml", string(b))
	run := func(args ...string) (string, error) {
		out, err := exec.Command(bin, append([]string{"template", "t", parent, "--namespace", "clearance"}, args...)...).CombinedOutput()
		return string(out), err
	}
	out, err := run()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, chart := range chartNames {
		if !strings.Contains(out, "# Source: parent/charts/"+chart+"/") {
			t.Errorf("%s rendered nothing", chart)
		}
	}
	if out, err := run("--set", "clearance.enabled=false"); err != nil || strings.Contains(out, "parent/charts/clearance/") {
		t.Errorf("the condition does not turn the dependency off: %v", err)
	}
	if out, err := run("--set", "clearance.core.replicaz=3"); err == nil || !strings.Contains(out, "at '/core': additional properties 'replicaz' not allowed") {
		t.Errorf("a misspelt name under the dependency's key: %v\n%s", err, out)
	}
}

// valuesFiles are the repository's values files for these charts, beside charts/*/ci.
var valuesFiles = map[string]string{
	"docs/examples/argocd/values/clearance-values.yaml":                                     "clearance",
	"docs/examples/argocd/values/clearance-production-values.yaml":                          "clearance",
	"docs/examples/openshift/clearance-values.yaml":                                         "clearance",
	"docs/examples/openshift/agent-values.yaml":                                             "clearance-argocd-agent",
	"docs/examples/openshift/observe-k8s-values.yaml":                                       "clearance-observe-k8s",
	"tools/chart-install-test/agent-values.yaml":                                            "clearance-argocd-agent",
	"tools/chart-install-test/gate-agent-values.yaml":                                       "clearance-argocd-agent",
	"tools/chart-install-test/gate-core-values.yaml":                                        "clearance",
	"tools/chart-install-test/production/clearance/values/clearance-values.yaml":            "clearance",
	"tools/chart-install-test/production/clearance/values/clearance-production-values.yaml": "clearance",
	"tools/gateway-conformance/values.yaml":                                                 "clearance",
	"tools/selfgate/values.yaml":                                                            "clearance",
	"charts/clearance-argocd-agent/values-openshift-gitops.yaml":                            "clearance-argocd-agent",
}

// notChartValues are the YAML examples in the docs that share a top-level name with a chart's values and are something
// else, by a top-level name each has.
var notChartValues = map[string][]string{
	"docs/gate/subjects.md":                 {"workspaces"},            // the core's subjects, not the AWS collector's workspaces
	"docs/install-argocd-plugin/sidecar.md": {"repoServer", "patches"}, // Argo CD's chart, a kustomization
}

func TestEveryValuesFileAndDocExampleMeetsTheSchema(t *testing.T) {
	schemas, names := map[string]*jsonschema.Schema{}, map[string]map[string]any{}
	for _, chart := range chartNames {
		s, err := jsonschema.NewCompiler().Compile(filepath.Join(repoRoot, "charts", chart, "values.schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		schemas[chart], names[chart] = s, readSchema(t, chart)["properties"].(map[string]any)
	}
	check := func(chart string, doc any) error {
		b, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		v, err := jsonschema.UnmarshalJSON(strings.NewReader(string(b)))
		if err != nil {
			return err
		}
		return schemas[chart].Validate(v)
	}
	files := map[string]string{}
	for f, chart := range valuesFiles {
		files[filepath.Join(repoRoot, f)] = chart
	}
	for _, chart := range chartNames {
		ci, err := filepath.Glob(filepath.Join(repoRoot, "charts", chart, "ci", "*.yaml"))
		if err != nil || len(ci) == 0 {
			t.Fatalf("%s: no CI values files: %v", chart, err)
		}
		for _, f := range ci {
			files[f] = chart
		}
	}
	for f, chart := range files {
		if err := check(chart, readYAML(t, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}

	fence := regexp.MustCompile("(?ms)^([ \t]*)```ya?ml[^\n]*\n(.*?)^[ \t]*```")
	examples := 0
	err := filepath.WalkDir(filepath.Join(repoRoot, "docs"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".md") {
			return err
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(repoRoot, path)
		for _, m := range fence.FindAllStringSubmatch(string(text), -1) {
			body := regexp.MustCompile("(?m)^"+m[1]).ReplaceAllString(m[2], "")
			var doc map[string]any
			// A block that is not one YAML map (a list, several documents, an ellipsis) is no values file.
			if yaml.Unmarshal([]byte(body), &doc) != nil || doc["apiVersion"] != nil || doc["kind"] != nil ||
				slices.ContainsFunc(notChartValues[filepath.ToSlash(rel)], func(n string) bool { return doc[n] != nil }) {
				continue
			}
			var candidates []string
			var refusals []string
			for _, chart := range chartNames {
				for k := range doc {
					if _, ok := names[chart][k]; ok {
						candidates = append(candidates, chart)
						break
					}
				}
			}
			if len(candidates) == 0 {
				continue
			}
			examples++
			for _, chart := range candidates {
				if err := check(chart, doc); err != nil {
					refusals = append(refusals, err.Error())
				}
			}
			if len(refusals) == len(candidates) {
				t.Errorf("%s: no chart's schema accepts this example:\n%s\n%s", rel, body, strings.Join(refusals, "\n"))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if examples < 15 {
		t.Fatalf("found only %d values examples in docs/: the reading is broken", examples)
	}
}
