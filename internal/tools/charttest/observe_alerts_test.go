package charttest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const observeRule = "clearance-observe-k8s"

func observeAlertArgs(extra ...string) []string {
	return append([]string{"--set", "metricsListen=:9102", "--set", "alerts.enabled=true", "--set", "alerts.exceptionSurge.enabled=true"}, extra...)
}

// SC-6: with the alert values unset the chart renders what it did before: no PrometheusRule, and nothing else changed by
// alerts.enabled alone (it only checks metricsListen).
func TestObserveAlertsOffByDefault(t *testing.T) {
	text, err := helmObserve(t)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "monitoring.coreos.com") || strings.Contains(text, "PrometheusRule") {
		t.Error("a Prometheus Operator object rendered with the alert values unset")
	}
	base, err := helmObserve(t, "--set", "metricsListen=:9102")
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"explicit false":           {"--set", "metricsListen=:9102", "--set", "alerts.enabled=false", "--set", "alerts.exceptionSurge.enabled=false"},
		"alerts without the surge": {"--set", "metricsListen=:9102", "--set", "alerts.enabled=true"},
	} {
		got, err := helmObserve(t, args...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, got)
		}
		if got != base {
			t.Errorf("%s: the render differs from the one with the alert values unset", name)
		}
	}
}

func TestObserveExceptionSurgeRenders(t *testing.T) {
	rule := find(renderObserve(t, observeAlertArgs("--set", "alerts.labels.release=prom")...), "PrometheusRule", observeRule)
	if rule == nil {
		t.Fatal("no PrometheusRule")
	}
	if get(rule, "metadata", "labels", "release") != "prom" {
		t.Errorf("alerts.labels missing: %v", get(rule, "metadata", "labels"))
	}
	rules := get(rule, "spec", "groups", 0, "rules").([]any)
	if len(rules) != 1 {
		t.Fatalf("%d rules, want 1", len(rules))
	}
	r := rules[0]
	if get(r, "alert") != "ClearanceObserveExceptionSurge" || get(r, "labels", "severity") != "warning" || get(r, "for") != "30m" {
		t.Errorf("the rule: %v", r)
	}
	expr := get(r, "expr").(string)
	sel := `clearance_observe_exceptions_total{namespace="clearance-system"}`
	// The same grouping on both sides: they match one to one.
	if strings.Count(expr, "sum by (exception, actor) (increase("+sel) != 2 {
		t.Errorf("sum by (exception, actor) on both sides: %s", expr)
	}
	for _, want := range []string{"[1h])) > 50) > 10 * ", "[7d])) / 168"} {
		if !strings.Contains(expr, want) {
			t.Errorf("no %q in %s", want, expr)
		}
	}
	for _, want := range []string{"$labels.actor", "clearance_observe_exceptions_total[1h]", "observe-k8s-runbook.md, section 8"} {
		if !strings.Contains(get(r, "annotations", "summary").(string)+get(r, "annotations", "description").(string), want) {
			t.Errorf("the annotations lack %q", want)
		}
	}
	if !strings.Contains(get(r, "annotations", "summary").(string), "$labels.actor") {
		t.Errorf("the summary names the actor: %v", get(r, "annotations", "summary"))
	}
	expr = get(find(renderObserve(t, observeAlertArgs("--set-json", "alerts.exceptionSurge.factor=2.5", "--set", "alerts.exceptionSurge.minPerHour=200")...),
		"PrometheusRule", observeRule), "spec", "groups", 0, "rules", 0, "expr").(string)
	if !strings.Contains(expr, "[1h])) > 200) > 2.5 * ") {
		t.Errorf("the thresholds are not the values': %s", expr)
	}
}

func TestObserveAlertsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no listener":           {[]string{"--set", "alerts.enabled=true", "--set", "alerts.exceptionSurge.enabled=true"}, "alerts.enabled needs metricsListen"},
		"no listener, no surge": {[]string{"--set", "alerts.enabled=true"}, "alerts.enabled needs metricsListen"},
		"surge without alerts":  {[]string{"--set", "metricsListen=:9102", "--set", "alerts.exceptionSurge.enabled=true"}, "needs alerts.enabled"},
		"factor 0":              {observeAlertArgs("--set", "alerts.exceptionSurge.factor=0"), "factor"},
		"factor 168":            {observeAlertArgs("--set", "alerts.exceptionSurge.factor=168"), "factor"},
		"negative floor":        {observeAlertArgs("--set", "alerts.exceptionSurge.minPerHour=-1"), "minPerHour"},
		"unknown surge key":     {observeAlertArgs("--set", "alerts.exceptionSurge.minPerDay=1"), "minPerDay"},
		"unknown alerts key":    {observeAlertArgs("--set", "alerts.other=1"), "other"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := helmObserve(t, tc.args...)
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("%v %q; want a refusal mentioning %q", err, out, tc.want)
			}
		})
	}
}

// The rule through promtool's unit tests. Skipped without promtool; CI installs it (.github/workflows/chart.yaml).
func TestObserveExceptionSurgePromtool(t *testing.T) {
	bin, err := exec.LookPath("promtool")
	if err != nil {
		t.Skip("promtool is not on PATH")
	}
	rule := find(renderObserve(t, observeAlertArgs()...), "PrometheusRule", observeRule)
	if rule == nil {
		t.Fatal("no PrometheusRule")
	}
	b, err := yaml.Marshal(get(rule, "spec"))
	if err != nil {
		t.Fatal(err)
	}
	tests, err := os.ReadFile("testdata/observe-alerts-surge-promtool.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, content := range map[string][]byte{"rules.yaml": b, "tests.yaml": tests} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(bin, "test", "rules", "tests.yaml")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("promtool test rules: %v\n%s", err, out)
	}
}
