package charttest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Helm hands a parent chart's whole `global` to every dependency, so each of the five charts renders beside keys that are
// not its own (#663) and still refuses a wrong type for the keys it reads.

// parentOf writes a chart that has the named chart as its only dependency, behind the condition <name>.enabled.
func parentOf(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "parent")
	if err := os.MkdirAll(filepath.Join(dir, "charts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cp", "-R", filepath.Join("../../../charts", name), filepath.Join(dir, "charts", name)).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v\n%s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(dir, "charts", name, "Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var child struct {
		Version string `yaml:"version"`
	}
	if err := yaml.Unmarshal(b, &child); err != nil || child.Version == "" {
		t.Fatalf("%s: no chart version (%v)", name, err)
	}
	chart := fmt.Sprintf("apiVersion: v2\nname: parent\nversion: 1.0.0\ndependencies:\n  - {name: %[1]s, version: %[2]q, condition: %[1]s.enabled}\n", name, child.Version)
	if err := os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte(chart), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// renderParent renders the parent with the dependency's minimal values and the given `global`.
func renderParent(t *testing.T, dir, name, ns string, enabled bool, global obj) (string, error) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../../charts", name, "ci", "minimal-values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	child := obj{}
	if err := yaml.Unmarshal(b, &child); err != nil {
		t.Fatal(err)
	}
	child["enabled"] = enabled
	values, err := yaml.Marshal(obj{name: child, "global": global})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(file, values, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(helmBin(t), "template", "t", dir, "--namespace", ns, "-f", file).CombinedOutput()
	return string(out), err
}

func TestAParentChartsGlobalValues(t *testing.T) {
	for _, c := range allCharts {
		t.Run(c.name, func(t *testing.T) {
			dir := parentOf(t, c.name)

			// Keys of the parent's own, a scalar and a map, beside one the chart reads.
			own := obj{"team": "payments", "ingress": obj{"host": "app.example"}, "imageRegistry": mirror}
			out, err := renderParent(t, dir, c.name, c.namespace, true, own)
			if err != nil {
				t.Fatalf("a parent's own keys under global are refused: %v\n%s", err, out)
			}
			if !strings.Contains(out, mirror+"/jfillman/") {
				t.Errorf("global.imageRegistry does not reach the dependency's images:\n%s", grepLines(out, "image:"))
			}

			out, err = renderParent(t, dir, c.name, c.namespace, false, own)
			if err != nil {
				t.Fatalf("with the condition off: %v\n%s", err, out)
			}
			if strings.Contains(out, "kind:") {
				t.Errorf("the condition is off and the dependency still renders:\n%s", grepLines(out, "kind:"))
			}

			for _, bad := range []struct {
				key   string
				value any
			}{
				{"imageRegistry", 5},
				{"imageRegistry", "https://mirror.example"},
				{"imagePullSecrets", "regcred"},
				{"imagePullSecrets", []any{obj{"nme": "regcred"}}},
			} {
				out, err := renderParent(t, dir, c.name, c.namespace, true, obj{"team": "payments", bad.key: bad.value})
				if err == nil || !strings.Contains(out, "/global/"+bad.key) {
					t.Errorf("global.%s=%v: want a refusal that names the key, got %v\n%.400s", bad.key, bad.value, err, out)
				}
			}
		})
	}
}
