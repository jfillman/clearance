package charttest

import (
	"fmt"
	"strings"
	"testing"
)

// The api's opt-in /metrics listener: nothing rendered when unset; the port but no rule when set without peers; the rule
// for that port only, from the named peers, when peers are named.
func TestAPIMetricsPortAndNetworkPolicy(t *testing.T) {
	testMetricsPortAndNetworkPolicy(t, "api", "clearance-api", "CLEARANCE_API_METRICS_LISTEN")
}

// The core's opt-in /metrics listener (FS-7), the same shape as the api's.
func TestCoreMetricsPortAndNetworkPolicy(t *testing.T) {
	testMetricsPortAndNetworkPolicy(t, "core", "clearance-core", "CLEARANCE_METRICS_LISTEN")
}

func testMetricsPortAndNetworkPolicy(t *testing.T, comp, name, envName string) {
	t.Helper()
	ports := func(objs []obj) (names []string) {
		l, _ := get(container(t, find(objs, "Deployment", "t-"+name)), "ports").([]any)
		for _, p := range l {
			names = append(names, get(p, "name").(string))
		}
		return
	}
	rules := func(objs []obj) []any {
		np := find(objs, "NetworkPolicy", "t-"+name)
		if np == nil {
			t.Fatal("no NetworkPolicy for", comp)
		}
		l, _ := get(np, "spec", "ingress").([]any)
		return l
	}
	base := []string{"-f", valuesFile("full-values.yaml")}

	off := render(t, base...)
	if strings.Join(ports(off), ",") != "http" {
		t.Errorf("unset: ports %v", ports(off))
	}
	if e := env(container(t, find(off, "Deployment", "t-"+name))); e[envName] != "" {
		t.Errorf("unset: %q", e[envName])
	}
	for _, r := range rules(off) {
		for _, p := range get(r, "ports").([]any) {
			if get(p, "port") != 8080 {
				t.Errorf("unset: ingress on %v", get(p, "port"))
			}
		}
	}

	noPeers := render(t, append(base, "--set", comp+".metricsListen=:9102")...)
	if strings.Join(ports(noPeers), ",") != "http,metrics" {
		t.Errorf("set: ports %v", ports(noPeers))
	}
	if got, want := len(rules(noPeers)), len(rules(off)); got != want {
		t.Errorf("set without peers: %d ingress rules, want the same %d (nothing new admitted)", got, want)
	}

	peers := render(t, append(base, "--set", comp+".metricsListen=:9102",
		"--set", "networkPolicy."+comp+".metricsFrom[0].namespaceSelector.matchLabels.kubernetes\\.io/metadata\\.name=monitoring")...)
	if got, want := len(rules(peers)), len(rules(off))+1; got != want {
		t.Fatalf("set with peers: %d ingress rules, want %d", got, want)
	}
	var found int
	for _, r := range rules(peers) {
		for _, p := range get(r, "ports").([]any) {
			if get(p, "port") == 9102 {
				found++
				if n := len(get(r, "ports").([]any)); n != 1 {
					t.Errorf("the metrics rule opens %d ports", n)
				}
				if ns := get(r, "from", 0, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name"); ns != "monitoring" {
					t.Errorf("the metrics rule admits %v", get(r, "from"))
				}
			}
		}
	}
	if found != 1 {
		t.Errorf("%d rules for 9102, want 1", found)
	}
}

// coreMetricsEnv is the variables the core gets from full-values.yaml with core.metricsListen set, for the coverage test
// (full-values.yaml leaves the listener off so the default render stays the last release's).
func coreMetricsEnv(t *testing.T) map[string]bool {
	t.Helper()
	objs := render(t, "-f", valuesFile("full-values.yaml"), "--set", "core.metricsListen=:9102")
	e := env(container(t, find(objs, "Deployment", "t-clearance-core")))
	if e["CLEARANCE_METRICS_LISTEN"] != ":9102" {
		t.Errorf("core metrics env %q", e["CLEARANCE_METRICS_LISTEN"])
	}
	out := map[string]bool{}
	for k := range e {
		out[k] = true
	}
	return out
}

// A metricsListen whose port is not a number (a named port such as ":http" passes the binary's address check) or is out of
// range fails the render: it could be declared neither as a containerPort nor as the NetworkPolicy port.
func TestMetricsListenWithoutANumericPortIsRefused(t *testing.T) {
	for _, comp := range []string{"core", "api"} {
		for _, v := range []string{":http", "0.0.0.0:", ":0", ":70000", "9102"} {
			t.Run(comp+" "+v, func(t *testing.T) {
				out, err := helm(t, "-f", valuesFile("full-values.yaml"), "--set-string", comp+".metricsListen="+v)
				if err == nil {
					t.Fatalf("rendered; want a refusal")
				}
				// The values schema refuses a non-numeric port (its message names /core/metricsListen); the template
				// refuses an out-of-range one (core.metricsListen).
				if !strings.Contains(out, comp+".metricsListen") && !strings.Contains(out, "/"+comp+"/metricsListen") {
					t.Fatalf("refused with %q; want it to name %s.metricsListen", out, comp)
				}
			})
		}
	}
	objs := render(t, "-f", valuesFile("full-values.yaml"), "--set", "core.metricsListen=127.0.0.1:02000")
	for _, p := range get(container(t, find(objs, "Deployment", "t-clearance-core")), "ports").([]any) {
		if get(p, "name") == "metrics" && get(p, "containerPort") != 2000 {
			t.Errorf("containerPort %v, want 2000 (decimal)", get(p, "containerPort"))
		}
	}
}

// The observe-k8s chart's opt-in /metrics listener: no argument, port or rule when unset; the port but no rule without
// peers; a rule for that port only, from the named peers, with them.
func TestObserveK8sMetricsPortAndNetworkPolicy(t *testing.T) {
	const name = "clearance-observe-k8s"
	look := func(args ...string) (flags, ports string, rules []any) {
		objs := renderObserve(t, args...)
		c := container(t, find(objs, "Deployment", name))
		for _, a := range toStrings(get(c, "args")) {
			if strings.HasPrefix(a, "--metrics") {
				flags += a + " "
			}
		}
		for _, p := range get(c, "ports").([]any) {
			ports += fmt.Sprintf("%v:%v ", get(p, "name"), get(p, "containerPort"))
		}
		return flags, ports, get(find(objs, "NetworkPolicy", name), "spec", "ingress").([]any)
	}
	peer := []string{"--set", "networkPolicy.metricsFrom[0].namespaceSelector.matchLabels.team=monitoring"}
	if flags, ports, rules := look(peer...); flags != "" || ports != "audit:8443 health:8080 " || len(rules) != 1 {
		t.Errorf("unset: %q %q %v", flags, ports, rules)
	}
	set := []string{"--set", "metricsListen=:9102"}
	if flags, ports, rules := look(set...); flags != "--metrics-listen=:9102 --metrics-label-limit=20 " || ports != "audit:8443 health:8080 metrics:9102 " || len(rules) != 1 {
		t.Errorf("set without peers: %q %q %v", flags, ports, rules)
	}
	flags, _, rules := look(append(append(set, peer...), "--set", "metrics.labelLimit=5")...)
	if !strings.Contains(flags, "--metrics-label-limit=5 ") || len(rules) != 2 {
		t.Fatalf("set with peers: %q %v", flags, rules)
	}
	if ps := get(rules[1], "ports").([]any); len(ps) != 1 || get(ps[0], "port") != 9102 ||
		get(rules[1], "from", 0, "namespaceSelector", "matchLabels", "team") != "monitoring" || len(get(rules[1], "from").([]any)) != 1 {
		t.Errorf("the metrics rule: %v", rules[1])
	}
	for _, bad := range []string{"metricsListen=:http", "metricsListen=9102", "metricsListen=:0", "metricsListen=:70000", "metricsListen=:8080", "metricsListen=:8443"} {
		if out, err := helmObserve(t, "--set-string", bad); err == nil || !strings.Contains(out, "metricsListen") {
			t.Errorf("%s: %v %q; want a refusal naming metricsListen", bad, err, out)
		}
	}
	for _, bad := range []string{"0", "101"} {
		if out, err := helmObserve(t, "--set", "metrics.labelLimit="+bad); err == nil || !strings.Contains(out, "labelLimit") {
			t.Errorf("labelLimit %s: %v %q; want a refusal", bad, err, out)
		}
	}
}
