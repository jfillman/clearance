package charttest

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const observeRule = "clearance-observe-k8s"

func observeAlertArgs(extra ...string) []string {
	return append([]string{"--set", "metricsListen=:9102", "--set", "alerts.enabled=true", "--set", "alerts.exceptionSurge.enabled=true"}, extra...)
}

// SC-6: with the alert values unset, or set to false, the chart renders what it did before: no PodMonitor and no PrometheusRule.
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
	got, err := helmObserve(t, "--set", "metricsListen=:9102", "--set", "alerts.enabled=false", "--set", "alerts.exceptionSurge.enabled=false", "--set", "alerts.auditDetail.enabled=false")
	if err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	if got != base {
		t.Error("explicit false renders differently from the values unset")
	}
}

// alerts.enabled alone renders the PodMonitor, for this collector's pods and its metrics port, and no rule; with the surge also
// on, the PrometheusRule too. alerts.labels are on both.
func TestObservePodMonitor(t *testing.T) {
	objs := renderObserve(t, "--set", "metricsListen=:9102", "--set", "alerts.enabled=true", "--set", "alerts.labels.release=prom")
	pm := find(objs, "PodMonitor", observeRule)
	if pm == nil {
		t.Fatalf("no PodMonitor: %v", kinds(objs))
	}
	if find(objs, "PrometheusRule", observeRule) != nil {
		t.Error("a PrometheusRule rendered without alerts.exceptionSurge.enabled")
	}
	if get(pm, "spec", "podMetricsEndpoints", 0, "port") != "metrics" || get(pm, "spec", "podMetricsEndpoints", 0, "interval") != "30s" ||
		get(pm, "spec", "podMetricsEndpoints", 0, "path") != "/metrics" {
		t.Errorf("the endpoint: %v", get(pm, "spec", "podMetricsEndpoints"))
	}
	if get(pm, "spec", "podTargetLabels", 0) != "app.kubernetes.io/instance" ||
		get(pm, "spec", "selector", "matchLabels", "app.kubernetes.io/name") != "clearance-observe-k8s" ||
		get(pm, "spec", "selector", "matchLabels", "app.kubernetes.io/instance") != "t" {
		t.Errorf("the PodMonitor selects only this collector's pods: %v", get(pm, "spec"))
	}
	// The selector matches the pods' labels, and the container port is named metrics.
	d := find(objs, "Deployment", observeRule)
	if d == nil {
		t.Fatalf("no Deployment: %v", kinds(objs))
	}
	labels := get(d, "spec", "template", "metadata", "labels").(obj)
	for k, v := range get(pm, "spec", "selector", "matchLabels").(obj) {
		if labels[k] != v {
			t.Errorf("the pods lack %s=%v: %v", k, v, labels)
		}
	}
	named := false
	for _, p := range get(container(t, d), "ports").([]any) {
		named = named || get(p, "name") == "metrics"
	}
	if !named {
		t.Error("the container declares no port named metrics")
	}
	if get(pm, "metadata", "labels", "release") != "prom" {
		t.Errorf("alerts.labels missing on the PodMonitor: %v", get(pm, "metadata", "labels"))
	}
	both := renderObserve(t, observeAlertArgs("--set", "alerts.labels.release=prom")...)
	if find(both, "PodMonitor", observeRule) == nil || get(find(both, "PrometheusRule", observeRule), "metadata", "labels", "release") != "prom" {
		t.Errorf("with both on: the PodMonitor and the labelled PrometheusRule: %v", kinds(both))
	}
	// Nothing renders for a surge alone: it is refused (TestObserveAlertsRefused).
}

// With the policy on and no metricsFrom the scrape is blocked: the render does not fail and the NOTES say so.
func TestObserveAlertsNetworkPolicyNote(t *testing.T) {
	notes, err := os.ReadFile(observeChartDir + "/templates/NOTES.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(notes), "networkPolicy.metricsFrom is empty") {
		t.Error("NOTES.txt does not warn about a blocked scrape")
	}
	if _, err := helmObserve(t, "--set", "metricsListen=:9102", "--set", "alerts.enabled=true", "--set", "networkPolicy.enabled=true",
		"--set", "networkPolicy.controlPlaneCIDRs={10.0.0.0/24}", "--set", "networkPolicy.apiServerCIDRs={10.0.0.1/32}",
		"--set", "networkPolicy.clearanceCIDRs={192.0.2.10/32}"); err != nil {
		t.Errorf("the render fails: %v", err)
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
	sel := `clearance_observe_exceptions_total{namespace="clearance-system", app_kubernetes_io_instance="t"}`
	// The same grouping on both sides: they match one to one.
	if strings.Count(expr, "sum by (namespace, app_kubernetes_io_instance, exception, actor) (increase("+sel) != 2 {
		t.Errorf("the same sum by, with the collector's labels, on both sides: %s", expr)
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
		"detail without alerts": {[]string{"--set", "metricsListen=:9102", "--set", "alerts.auditDetail.enabled=true"}, "alerts.auditDetail.enabled needs alerts.enabled"},
		"detail, no listener":   {[]string{"--set", "alerts.enabled=true", "--set", "alerts.auditDetail.enabled=true"}, "alerts.enabled needs metricsListen"},
		"unknown detail key":    {observeAlertArgs("--set", "alerts.auditDetail.for=1h"), "for"},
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

func detailAlertArgs(extra ...string) []string {
	return append([]string{"--set", "metricsListen=:9102", "--set", "alerts.enabled=true", "--set", "alerts.auditDetail.enabled=true"}, extra...)
}

// Each alert renders alone and beside the other, in the one group; alerts.labels are on the rule whichever is on.
func TestObserveAlertsEachAloneAndBoth(t *testing.T) {
	const surge, missing = "ClearanceObserveExceptionSurge", "ClearanceObserveAuditDetailMissing"
	for _, c := range []struct {
		args []string
		want []string
	}{
		{observeAlertArgs(), []string{surge}},
		{detailAlertArgs(), []string{missing}},
		{observeAlertArgs("--set", "alerts.auditDetail.enabled=true"), []string{surge, missing}},
	} {
		rule := find(renderObserve(t, append(c.args, "--set", "alerts.labels.release=prom")...), "PrometheusRule", observeRule)
		if rule == nil {
			t.Fatalf("%v: no PrometheusRule", c.want)
		}
		groups := get(rule, "spec", "groups").([]any)
		var got []string
		for _, r := range get(groups[0], "rules").([]any) {
			got = append(got, get(r, "alert").(string))
		}
		if len(groups) != 1 || get(groups[0], "name") != "clearance-observe" || !slices.Equal(got, c.want) || get(rule, "metadata", "labels", "release") != "prom" {
			t.Errorf("%v: %d groups, alerts %v, labels %v", c.want, len(groups), got, get(rule, "metadata", "labels"))
		}
	}
	if rule := find(renderObserve(t, "--set", "metricsListen=:9102", "--set", "alerts.enabled=true"), "PrometheusRule", observeRule); rule != nil {
		t.Error("a PrometheusRule with neither alert on")
	}
}

func TestObserveAuditDetailRenders(t *testing.T) {
	r := get(find(renderObserve(t, detailAlertArgs()...), "PrometheusRule", observeRule), "spec", "groups", 0, "rules", 0)
	if get(r, "for") != "15m" || get(r, "labels", "severity") != "warning" {
		t.Errorf("the rule: %v", r)
	}
	want := `max by (namespace, app_kubernetes_io_instance, object_namespace) (last_over_time(clearance_observe_audit_detail_missing{namespace="clearance-system", app_kubernetes_io_instance="t"}[5m])) == 1`
	if get(r, "expr") != want {
		t.Errorf("expr %v, want %s", get(r, "expr"), want)
	}
	if !strings.Contains(get(r, "annotations", "summary").(string), "{{ $labels.object_namespace }}") {
		t.Errorf("the summary names the namespace: %v", get(r, "annotations", "summary"))
	}
	for _, want := range []string{"what changed is not", "observe-k8s-runbook.md, section 7"} {
		if !strings.Contains(get(r, "annotations", "description").(string), want) {
			t.Errorf("the description lacks %q", want)
		}
	}
	runbook, err := os.ReadFile("../../../docs/observe-k8s-runbook.md")
	if err != nil || !strings.Contains(string(runbook), "\n## 7. Changing the policy later\n") {
		t.Errorf("the runbook has no such section 7: %v", err)
	}
}

// The rules through promtool's unit tests. Skipped without promtool; CI installs it (.github/workflows/chart.yaml).
func TestObserveExceptionSurgePromtool(t *testing.T) {
	observePromtool(t, observeAlertArgs(), "testdata/observe-alerts-surge-promtool.yaml")
}

func TestObserveAuditDetailPromtool(t *testing.T) {
	observePromtool(t, detailAlertArgs(), "testdata/observe-alerts-detail-promtool.yaml")
}

func observePromtool(t *testing.T, args []string, cases string) {
	t.Helper()
	bin, err := exec.LookPath("promtool")
	if err != nil {
		t.Skip("promtool is not on PATH")
	}
	rule := find(renderObserve(t, args...), "PrometheusRule", observeRule)
	if rule == nil {
		t.Fatal("no PrometheusRule")
	}
	b, err := yaml.Marshal(get(rule, "spec"))
	if err != nil {
		t.Fatal(err)
	}
	tests, err := os.ReadFile(cases)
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
