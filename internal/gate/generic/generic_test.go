package generic

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gocel "cel.dev/cel-go/cel"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/kinds"
)

const commit = "0123456789abcdef0123456789abcdef01234567"

func in() Inputs {
	return Inputs{Repo: "Example/App", Commit: commit, PR: 4, DescribedBy: describe.DescribedBy{Provider: "flyway-ci", Version: "test"}}
}

// sample is a runner that answers the describe command with a file, whatever the command.
func sample(path string) Runner {
	return func(_ context.Context, _ string, _ []string, _ io.Writer) ([]byte, error) { return os.ReadFile(path) }
}

// copyExample copies examples/gates/<name> to a temporary directory, so a test can edit its bound files.
func copyExample(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("..", "..", "..", "examples", "gates", name)
	dst := t.TempDir()
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if info.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func load(t *testing.T, dir string) *Gate {
	t.Helper()
	g, err := Load(filepath.Join(dir, "gate.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// bindsTo checks a description against the example's own pack: it binds and its rules tier it.
func bindsTo(t *testing.T, dir string, d *describe.Description) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "pack.json"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := kinds.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := k.Evaluate(d)
	if err != nil {
		t.Fatalf("the example's pack refuses the description: %v", err)
	}
	return ev.Tier
}

func TestTheFlywayExampleDescribesPendingMigrationsAndBindsThem(t *testing.T) {
	dir := copyExample(t, "flyway")
	g := load(t, dir)
	run := sample(filepath.Join(dir, "flyway-info.sample.json"))
	res, err := g.Describe(context.Background(), run, in(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	d := res.Description
	if len(d.Items) != 2 || d.Items[0].Type != "versioned" || d.Items[0].ID != "1" || d.Items[0].Op != "create" ||
		d.Items[1].Type != "repeatable" || d.Items[1].ID != "accounts view" || d.Items[1].Op != "update" {
		t.Fatalf("items %+v", d.Items)
	}
	if _, err := d.VerifyRoot(); err != nil {
		t.Fatal(err)
	}
	if d.Source.Repo != "example/app" || d.Target.Scope != "db-main" || d.Target.App != "billing" || d.Subject.Kind != "com.example.flyway-migration" {
		t.Fatalf("%+v %+v %+v", d.Source, d.Target, d.Subject)
	}
	bind, _ := d.Subject.Facts[BindFact].(map[string]any)
	if len(res.Files) != 2 || bind["files"] == "" || bind["output"] != res.Output || res.Output == "" {
		t.Fatalf("bind %v files %v", bind, res.Files)
	}
	if tier := bindsTo(t, dir, d); tier != 2 {
		t.Fatalf("tier %d, want 2 (a versioned migration)", tier)
	}

	// The same inputs describe the same change.
	again, err := g.Describe(context.Background(), run, in(), io.Discard)
	if err != nil || again.Description.Subject.Root != d.Subject.Root {
		t.Fatalf("not deterministic: %v", err)
	}

	// An edited bound file is another binding, so another root.
	if err := os.WriteFile(filepath.Join(dir, "migrations", "V1__create_accounts.sql"), []byte("DROP TABLE accounts;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	edited, err := g.Describe(context.Background(), run, in(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if edited.Description.Subject.Root == d.Subject.Root || BoundFiles(edited.Description) == BoundFiles(d) {
		t.Fatal("an edited bound file did not change the binding")
	}
	// Rebound recomputes the root of d with the new files: the edited description's.
	rb, err := Rebound(d, edited.Files)
	if err != nil || rb.Subject.Root != edited.Description.Subject.Root || d.Subject.Root == rb.Subject.Root {
		t.Fatalf("rebound %v", err)
	}
}

// Values never leave the runner: a secret in the dry-run output is neither in the description nor in what is hashed
// (a different secret binds the same), and only what the map names is sent.
func TestASecretInTheOutputIsNotDescribedOrBound(t *testing.T) {
	dir := copyExample(t, "flyway")
	g := load(t, dir)
	raw, _ := os.ReadFile(filepath.Join(dir, "flyway-info.sample.json"))
	withSecret := func(secret string) Runner {
		out := strings.Replace(string(raw), "example-only", secret, 1)
		return func(context.Context, string, []string, io.Writer) ([]byte, error) { return []byte(out), nil }
	}
	a, err := g.Describe(context.Background(), withSecret("s3cr3t-seed-0001"), in(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	b, err := g.Describe(context.Background(), withSecret("another-seed-0002"), in(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	js, _ := json.Marshal(a.Description)
	if strings.Contains(string(js), "s3cr3t-seed-0001") || strings.Contains(string(js), "jdbc:") {
		t.Fatalf("the description carries the connection: %s", js)
	}
	if a.Output != b.Output || a.Description.Subject.Root != b.Description.Subject.Root {
		t.Fatal("the redacted output still depends on the redacted secret")
	}
}

func TestTheHelmExampleReadsAYAMLStream(t *testing.T) {
	dir := copyExample(t, "helm")
	g := load(t, dir)
	res, err := g.Describe(context.Background(), sample(filepath.Join(dir, "helm-template.sample.yaml")), in(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	d := res.Description
	if len(d.Items) != 2 || d.Items[0].Type != "ConfigMap" || d.Items[0].ID != "web/web-config" || d.Items[1].Type != "Deployment" {
		t.Fatalf("items %+v", d.Items)
	}
	if _, ok := d.Subject.Facts[BindFact].(map[string]any)["output"]; ok || len(res.Files) != 5 {
		t.Fatalf("bind %v, files %v", d.Subject.Facts, Keys(res.Files))
	}
	if tier := bindsTo(t, dir, d); tier != 2 {
		t.Fatalf("tier %d, want 2 (a Deployment)", tier)
	}
}

// A mapping expression cut off at its cost limit describes nothing: the gate has no change to send, so nothing is granted.
func TestAMappingOverItsCostLimitDescribesNothing(t *testing.T) {
	dir := copyExample(t, "helm")
	g := load(t, dir)
	env, err := gocel.NewEnv()
	if err != nil {
		t.Fatal(err)
	}
	ast, iss := env.Compile("[1, 2, 3].map(x, x + 1)")
	if iss.Err() != nil {
		t.Fatal(iss.Err())
	}
	if g.items, err = env.Program(ast, gocel.CostLimit(1)); err != nil {
		t.Fatal(err)
	}
	res, err := g.Describe(context.Background(), sample(filepath.Join(dir, "helm-template.sample.yaml")), in(), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "cost limit exceeded") || res != nil {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestTheConfigurationIsStrict(t *testing.T) {
	base := `apiVersion: clearance.gate/v1
provider: x-ci
kind: {name: com.example.x}
target: {scope: s, environment: e, app: a}
describe:
  input: out.json
  items: output.items
  map: {type: "'t'", id: entry.id, op: "'create'"}
`
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"an unknown member":         base + "extra: 1\n",
		"a fact named bind":         strings.Replace(base, "  items:", "  facts: {bind: \"'x'\"}\n  items:", 1),
		"CEL that does not compile": strings.Replace(base, "output.items", "output.items +", 1),
		"readback (not built)":      base + "readback: {}\n",
		"command and input":         strings.Replace(base, "  input: out.json\n", "  input: out.json\n  command: [x]\n", 1),
		"an apply check not rebind": base + "apply: {check: none}\n",
		"another apiVersion":        strings.Replace(base, "clearance.gate/v1", "clearance.gate/v2", 1),
		"an unknown applyPath":      base + "applyPath: hope\n",
	} {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBindFilesMustMatchAndStayInside(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "out.json"), []byte(`{"items": [{"id": "a"}]}`), 0o644)
	cfg := func(files string) *Gate {
		g, err := Parse([]byte(`apiVersion: clearance.gate/v1
provider: x-ci
kind: {name: com.example.x}
target: {scope: s, environment: e, app: a}
describe: {input: out.json, items: output.items, map: {type: "'t'", id: entry.id, op: "'create'"}}
bind: {files: [` + files + `]}
`))
		if err != nil {
			t.Fatal(err)
		}
		g.Dir = dir
		return g
	}
	for _, files := range []string{`"missing/*.sql"`, `"../x"`} {
		if _, err := cfg(files).Describe(context.Background(), nil, in(), io.Discard); err == nil {
			t.Errorf("bind.files %s: accepted", files)
		}
	}
	if _, err := cfg(`"out.json"`).Describe(context.Background(), nil, in(), io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestReportApplied(t *testing.T) {
	g := load(t, copyExample(t, "flyway"))
	for _, c := range []struct {
		code int
		want bool
	}{{0, true}, {1, false}} {
		if got, err := g.Applied(c.code, ""); err != nil || got != c.want {
			t.Errorf("exit %d: %v %v", c.code, got, err)
		}
	}
	g.Config.Report.Applied = "exitCode == 0 && !log.contains('ERROR')"
	if err := g.compile(); err != nil {
		t.Fatal(err)
	}
	if got, _ := g.Applied(0, "ERROR: migration 2 failed"); got {
		t.Fatal("a log naming an error is applied")
	}
}
