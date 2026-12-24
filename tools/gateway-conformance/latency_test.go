// Command main tests the parts of the gateway conformance test that need no cluster: how the client judges the core's p99,
// and what the scheduled run reports. It is a main package, with no command in it, so that nothing can import it.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestJudgeLatency(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is not on PATH")
	}
	for _, c := range []struct {
		p99, strict string
		want        string // passes, warns
	}{
		{"5.7", "False", "True False"},
		{"50.0", "False", "True False"},
		{"50.1", "False", "True True"},
		{"250.0", "False", "True True"},
		{"250.1", "False", "False False"},
		{"49.9", "True", "True False"},
		{"50.0", "True", "False False"},
		{"100.7", "True", "False False"},
	} {
		cmd := exec.Command("python3", "-c", "import sys, client\n"+
			"ok, _, warning = client.judge_latency(float(sys.argv[1]), sys.argv[2] == 'True')\n"+
			"print(ok, warning is not None)", c.p99, c.strict)
		cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if got := strings.TrimSpace(string(out)); got != c.want {
			t.Errorf("p99 %s, strict %s: passes, warns = %s, want %s", c.p99, c.strict, got, c.want)
		}
	}
}

// report runs report.sh with a gh that logs its arguments and lists open as the open issue.
func report(t *testing.T, p99, open string) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	gh := "#!/bin/sh\necho \"$@\" >> \"$GH_LOG\"\n[ \"$1 $2\" != \"issue list\" ] || echo \"$GH_OPEN\"\n"
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(gh), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "report.sh")
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"GH_LOG="+log, "GH_OPEN="+open, "RUN_URL=https://example.test/run/1", "CORE_P99_MS="+p99)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReport(t *testing.T) {
	for _, c := range []struct{ p99, open, want, text string }{
		{"100.7", "", "issue create --title", "p99 was 100.7 ms; the target is under 50 ms"},
		{"100.7", "42", "issue comment 42", "p99 was 100.7 ms"},
		{"50.0", "", "issue create", "the target is under 50 ms"},
		{"5.7", "", "issue create", "within the 50 ms target: another check"},
		{"", "42", "issue comment 42", "failed before it measured"},
	} {
		got := report(t, c.p99, c.open)
		for _, want := range []string{c.want, c.text, "https://example.test/run/1"} {
			if !strings.Contains(got, want) {
				t.Errorf("p99 %q, open %q: no %q in\n%s", c.p99, c.open, want, got)
			}
		}
		if c.open != "" && strings.Contains(got, "issue create") {
			t.Errorf("a second issue with %s open:\n%s", c.open, got)
		}
	}
}
