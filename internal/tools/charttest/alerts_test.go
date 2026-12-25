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

var alertsOn = []string{"-f", "" /* set below */, "--set", "core.alerts.enabled=true", "--set", "core.metricsListen=:9090"}

func alertArgs(extra ...string) []string {
	a := append([]string{}, alertsOn...)
	a[1] = valuesFile("full-values.yaml")
	return append(a, extra...)
}

// FS-8: the alerts are off by default, and on they render a PodMonitor and a PrometheusRule for the core.
func TestCoreAlertsOffByDefault(t *testing.T) {
	for _, o := range render(t, "-f", valuesFile("full-values.yaml")) {
		if k := o["kind"]; k == "PrometheusRule" || k == "PodMonitor" {
			t.Errorf("%v rendered with core.alerts.enabled unset", k)
		}
	}
}

func TestCoreAlertsRender(t *testing.T) {
	objs := render(t, alertArgs("--set", "core.alerts.labels.release=prom")...)
	rule, pm := find(objs, "PrometheusRule", "t-clearance-core"), find(objs, "PodMonitor", "t-clearance-core")
	if rule == nil || pm == nil {
		t.Fatalf("PrometheusRule and PodMonitor: %v", kinds(objs))
	}
	for _, o := range []obj{rule, pm} {
		if get(o, "metadata", "labels", "release") != "prom" {
			t.Errorf("core.alerts.labels missing on %v", get(o, "kind"))
		}
	}
	if get(pm, "spec", "podMetricsEndpoints", 0, "port") != "metrics" || get(pm, "spec", "selector", "matchLabels", "app.kubernetes.io/component") != "core" {
		t.Errorf("the PodMonitor scrapes the core's metrics port: %v", get(pm, "spec"))
	}
	var names []string
	for _, r := range get(rule, "spec", "groups", 0, "rules").([]any) {
		names = append(names, get(r, "alert").(string))
		if get(r, "alert") == "ClearanceChainVerificationStale" && !strings.HasSuffix(get(r, "expr").(string), "> 180000") {
			t.Errorf("verifiedStaleAfter 50h is 180000 s: %v", get(r, "expr"))
		}
	}
	if strings.Join(names, ",") != "ClearanceChainSuspect,ClearanceChainVerificationStale" {
		t.Errorf("alerts %v", names)
	}
	// One unit in other forms.
	m := render(t, alertArgs("--set", "core.alerts.verifiedStaleAfter=3000m")...)
	for _, r := range get(find(m, "PrometheusRule", "t-clearance-core"), "spec", "groups", 0, "rules").([]any) {
		if get(r, "alert") == "ClearanceChainVerificationStale" && !strings.HasSuffix(get(r, "expr").(string), "> 180000") {
			t.Errorf("3000m is 180000 s: %v", get(r, "expr"))
		}
	}
}

// The ledger's group (clearance-ledger) is part of the same opt-in PrometheusRule: absent with core.alerts.enabled unset,
// present beside the chain group with it on, with ClearanceLedgerStalled twice (critical with tier 3 wait, warning without)
// and ClearanceLedgerCheckpointFailing, each selecting only this release's series.
func TestCoreLedgerAlertsRenderOnlyWithAlertsOn(t *testing.T) {
	for _, o := range render(t, "-f", valuesFile("full-values.yaml"), "--set", "core.metricsListen=:9090") {
		if o["kind"] == "PrometheusRule" {
			t.Fatalf("a PrometheusRule rendered with core.alerts.enabled unset: %v", get(o, "metadata", "name"))
		}
	}
	rule := find(render(t, alertArgs()...), "PrometheusRule", "t-clearance-core")
	if rule == nil {
		t.Fatal("no PrometheusRule with core.alerts.enabled")
	}
	groups := get(rule, "spec", "groups").([]any)
	if len(groups) != 3 || get(groups[0], "name") != "clearance-chain" || get(groups[1], "name") != "clearance-ledger" || get(groups[2], "name") != "clearance-grants" {
		t.Fatalf("groups %v", groups)
	}
	near := get(groups[2], "rules", 0)
	if e := fmt.Sprint(get(near, "expr")); get(near, "alert") != "ClearanceGrantFeedNearLimit" || get(near, "labels", "severity") != "warning" ||
		strings.Count(e, `{namespace="clearance", app_kubernetes_io_instance="t"}`) != 2 || !strings.Contains(e, "0.8 * clearance_grant_feed_max_entries") {
		t.Errorf("the feed limit's rule: %v", near)
	}
	var got []string
	for _, r := range get(groups[1], "rules").([]any) {
		got = append(got, fmt.Sprintf("%v/%v/%v", get(r, "alert"), get(r, "labels", "severity"), get(r, "for")))
		expr := get(r, "expr").(string)
		if !strings.Contains(expr, `namespace="clearance", app_kubernetes_io_instance="t"`) {
			t.Errorf("%v does not select this release's series: %s", get(r, "alert"), expr)
		}
	}
	want := "ClearanceLedgerStalled/critical/15m,ClearanceLedgerStalled/warning/15m,ClearanceLedgerCheckpointFailing/warning/10m"
	if strings.Join(got, ",") != want {
		t.Errorf("ledger alerts %v, want %s", got, want)
	}
}

func TestCoreAlertsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no listener":          {[]string{"-f", valuesFile("full-values.yaml"), "--set", "core.alerts.enabled=true"}, "core.alerts.enabled needs core.metricsListen"},
		"stale equals":         {alertArgs("--set", "core.verifyInterval=50h", "--set", "core.alerts.verifiedStaleAfter=50h"), "core.alerts.verifiedStaleAfter"},
		"stale below":          {alertArgs("--set", "core.alerts.verifiedStaleAfter=20h"), "must be longer than core.verifyInterval"},
		"stale unit in mins":   {alertArgs("--set", "core.alerts.verifiedStaleAfter=1440m"), "must be longer than core.verifyInterval"},
		"stale two units":      {alertArgs("--set", "core.alerts.verifiedStaleAfter=50h30m"), "not a duration of one unit"},
		"stale zero":           {alertArgs("--set", "core.alerts.verifiedStaleAfter=0h"), "must be above zero"},
		"interval in extraEnv": {alertArgs("--set", "core.extraEnv[0].name=CLEARANCE_VERIFY_INTERVAL", "--set", "core.extraEnv[0].value=72h"), "not CLEARANCE_VERIFY_INTERVAL in core.extraEnv"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := helm(t, tc.args...)
			if err == nil {
				t.Fatalf("rendered; want a refusal mentioning %q", tc.want)
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("refused with %q; want %q", out, tc.want)
			}
		})
	}
}

// The exception surge alert is its own opt-in inside the opt-in: no group without it, its thresholds from the values, and
// refused without core.alerts.enabled or with a threshold that could never be met.
func TestCoreExceptionSurgeAlert(t *testing.T) {
	on := []string{"--set", "core.alerts.exceptionSurge.enabled=true"}
	surge := func(args ...string) any {
		rule := find(render(t, alertArgs(args...)...), "PrometheusRule", "t-clearance-core")
		for _, g := range get(rule, "spec", "groups").([]any) {
			if get(g, "name") == "clearance-ingest" {
				return get(g, "rules", 0)
			}
		}
		return nil
	}
	if r := surge(); r != nil {
		t.Fatalf("rendered with exceptionSurge.enabled unset: %v", r)
	}
	r := surge(on...)
	if r == nil || get(r, "alert") != "ClearanceExceptionSurge" || get(r, "labels", "severity") != "warning" || get(r, "for") != "30m" {
		t.Fatalf("the surge rule: %v", r)
	}
	expr := get(r, "expr").(string)
	for _, want := range []string{"[1h])) > 50)", "> 10 * ", "[7d])) / 168", `{namespace="clearance", app_kubernetes_io_instance="t", kind="deploy.exception"}`} {
		if !strings.Contains(expr, want) {
			t.Errorf("no %q in %s", want, expr)
		}
	}
	expr = get(surge(append(on, "--set-json", "core.alerts.exceptionSurge.factor=2.5", "--set", "core.alerts.exceptionSurge.minPerHour=200")...), "expr").(string)
	if !strings.Contains(expr, "[1h])) > 200)") || !strings.Contains(expr, "> 2.5 * ") {
		t.Errorf("the thresholds are not the values': %s", expr)
	}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"alerts off":  {append([]string{"-f", valuesFile("full-values.yaml"), "--set", "core.metricsListen=:9090"}, on...), "needs core.alerts.enabled"},
		"factor 0":    {alertArgs(append(on, "--set", "core.alerts.exceptionSurge.factor=0")...), "factor"},
		"factor 168":  {alertArgs(append(on, "--set", "core.alerts.exceptionSurge.factor=168")...), "factor"},
		"unknown key": {alertArgs(append(on, "--set", "core.alerts.exceptionSurge.minPerDay=1")...), "minPerDay"},
	} {
		if out, err := helm(t, tc.args...); err == nil || !strings.Contains(out, tc.want) {
			t.Errorf("%s: %v %q; want a refusal mentioning %q", name, err, out, tc.want)
		}
	}
}

// The surge rule through promtool, against seven days of history.
func TestCoreExceptionSurgePromtool(t *testing.T) {
	promtoolTest(t, "testdata/core-alerts-surge-promtool.yaml", "--set", "core.alerts.exceptionSurge.enabled=true")
}

// The rendered rules, run through promtool's rule unit tests: each alert fires and does not fire. Skipped without promtool.
func TestCoreAlertRulesPromtool(t *testing.T) {
	promtoolTest(t, "testdata/core-alerts-promtool.yaml")
}

func promtoolTest(t *testing.T, testsFile string, args ...string) {
	t.Helper()
	bin, err := exec.LookPath("promtool")
	if err != nil {
		t.Skip("promtool is not on PATH")
	}
	rule := find(render(t, alertArgs(args...)...), "PrometheusRule", "t-clearance-core")
	if rule == nil {
		t.Fatal("no PrometheusRule")
	}
	b, err := yaml.Marshal(get(rule, "spec"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rules.yaml"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	tests, err := os.ReadFile(testsFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tests.yaml"), tests, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "test", "rules", "tests.yaml")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("promtool test rules: %v\n%s", err, out)
	}
}
