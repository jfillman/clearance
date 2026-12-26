package charttest

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// clearance-extauthz (GW-3): off unless enabled; on, a hardened stateless Deployment with a projected token, registered
// at the core as a foreign-profile provider limited to its subjects, with ingress only from the gateway.
func TestExtauthzIsOffByDefault(t *testing.T) {
	objs := render(t, "-f", valuesFile("minimal-values.yaml"))
	for _, o := range objs {
		if strings.Contains(get(o, "metadata", "name").(string), "extauthz") {
			t.Errorf("minimal values render %v/%v", o["kind"], get(o, "metadata", "name"))
		}
	}
	// and nothing of it reaches the core's configuration or its network policy
	for k, v := range env(container(t, find(objs, "Deployment", "t-clearance-core"))) {
		if strings.Contains(v, "extauthz") || strings.Contains(v, "foreign") {
			t.Errorf("core: %s=%s names the adapter with it off", k, v)
		}
	}
	if np := find(objs, "NetworkPolicy", "t-clearance-core"); np != nil && strings.Contains(extJSON(np), "extauthz") {
		t.Errorf("the core's policy names the adapter with it off")
	}
}

func extJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestExtauthzRendersHardenedWithItsTokenProjected(t *testing.T) {
	objs := render(t, "-f", valuesFile("extauthz-values.yaml"))
	assertHardened(t, objs)
	for _, want := range []string{"Deployment/t-clearance-extauthz", "Service/t-clearance-extauthz", "ServiceAccount/t-clearance-extauthz", "NetworkPolicy/t-clearance-extauthz"} {
		if !slices.Contains(kinds(objs), want) {
			t.Errorf("not rendered: %s", want)
		}
	}
	d := find(objs, "Deployment", "t-clearance-extauthz")
	if get(d, "spec", "replicas") != float64(2) && get(d, "spec", "replicas") != 2 {
		t.Errorf("replicas %v", get(d, "spec", "replicas"))
	}
	if get(d, "spec", "template", "spec", "automountServiceAccountToken") != false {
		t.Errorf("the API token is mounted")
	}
	c := container(t, d)
	if c["image"] != "ghcr.io/jfillman/clearance-extauthz:v0.0.0-dev" {
		t.Errorf("image %v", c["image"])
	}
	e := env(c)
	for k, want := range map[string]string{"CLEARANCE_URL": "http://t-clearance-core.clearance.svc:8080", "CLEARANCE_EXTAUTHZ_LISTEN": ":9191",
		"CLEARANCE_EXTAUTHZ_SA_TOKEN_FILE": "/var/run/secrets/tokens/clearance", "CLEARANCE_EXTAUTHZ_TIMEOUT": "2s",
		"CLEARANCE_EXTAUTHZ_TLS_CERT_FILE": "/etc/clearance-extauthz/tls/tls.crt", "CLEARANCE_EXTAUTHZ_TLS_KEY_FILE": "/etc/clearance-extauthz/tls/tls.key",
		"CLEARANCE_EXTAUTHZ_CLIENT_CA_FILE": "/etc/clearance-extauthz/client-ca/ca.crt"} {
		if e[k] != want {
			t.Errorf("%s = %q, want %q", k, e[k], want)
		}
	}
	for k, v := range e {
		if (strings.Contains(k, "TOKEN") || strings.Contains(k, "KEY")) && !strings.HasPrefix(v, "/") {
			t.Errorf("%s=%s is not a mounted file", k, v)
		}
	}
	// the token is projected for the core's audience
	var aud any
	for _, v := range get(d, "spec", "template", "spec", "volumes").([]any) {
		if get(v, "name") == "clearance-token" {
			aud = get(v, "projected", "sources", 0, "serviceAccountToken", "audience")
		}
	}
	if aud == nil || aud == "" {
		t.Errorf("no projected token audience")
	}
}

func TestExtauthzWithoutTLSIsPlainH2C(t *testing.T) {
	objs := render(t, "-f", valuesFile("extauthz-values.yaml"), "--set", "extauthz.tls.existingSecret=", "--set", "extauthz.tls.clientCAConfigMap=")
	e := env(container(t, find(objs, "Deployment", "t-clearance-extauthz")))
	for k := range e {
		if strings.Contains(k, "TLS") || strings.Contains(k, "CLIENT_CA") {
			t.Errorf("%s set without TLS", k)
		}
	}
	if got := get(find(objs, "Service", "t-clearance-extauthz"), "spec", "ports", 0, "appProtocol"); got != "kubernetes.io/h2c" {
		t.Errorf("appProtocol %v", got)
	}
}

func TestExtauthzIsAForeignProviderLimitedToItsSubjects(t *testing.T) {
	objs := render(t, "-f", valuesFile("extauthz-values.yaml"))
	var ps []map[string]any
	if err := json.Unmarshal([]byte(env(container(t, find(objs, "Deployment", "t-clearance-core")))["CLEARANCE_PROVIDERS"]), &ps); err != nil || len(ps) != 1 {
		t.Fatalf("providers: %v %v", err, ps)
	}
	p := ps[0]
	subjects, _ := p["subjects"].([]any)
	if p["name"] != "clearance-extauthz" || p["profile"] != "foreign" || len(subjects) != 1 || subjects[0] != "spiffe://example.org/ns/agents/sa/*" ||
		len(p["principals"].([]any)) != 1 || p["principals"].([]any)[0] != "clearance/t-clearance-extauthz" {
		t.Errorf("provider %v", p)
	}
	// not a delegate, not an observation reader, not an api notifier
	for _, n := range []string{"t-clearance-core", "t-clearance-api"} {
		if d := find(objs, "Deployment", n); d != nil {
			for k, v := range env(container(t, d)) {
				if k != "CLEARANCE_PROVIDERS" && strings.Contains(v, "extauthz") {
					t.Errorf("%s: %s=%s", n, k, v)
				}
			}
		}
	}
}

func TestExtauthzRefusesWithoutSubjects(t *testing.T) {
	out, err := helm(t, "-f", valuesFile("extauthz-values.yaml"), "--set-json", "extauthz.subjects=[]")
	if err == nil || !strings.Contains(out+err.Error(), "extauthz.subjects") {
		t.Errorf("want a refusal naming extauthz.subjects; got %v %q", err, out)
	}
	out, err = helm(t, "-f", valuesFile("extauthz-values.yaml"), "--set", "extauthz.tls.existingSecret=")
	if err == nil || !strings.Contains(out+err.Error(), "clientCAConfigMap") {
		t.Errorf("want a refusal of a client CA without a listener certificate; got %v %q", err, out)
	}
}

func TestExtauthzMaxCallsInFlight(t *testing.T) {
	const name = "CLEARANCE_EXTAUTHZ_MAX_CALLS"
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "16"},
		{[]string{"--set", "extauthz.maxCallsInFlight=1"}, "1"},
		{[]string{"--set", "extauthz.maxCallsInFlight=10000"}, "10000"},
	} {
		objs := render(t, append([]string{"-f", valuesFile("extauthz-values.yaml")}, tc.args...)...)
		if got := env(container(t, find(objs, "Deployment", "t-clearance-extauthz")))[name]; got != tc.want {
			t.Errorf("%v: %s = %q, want %q", tc.args, name, got, tc.want)
		}
	}
	for _, bad := range []string{"0", "-1", "10001", "many"} {
		out, err := helm(t, "-f", valuesFile("extauthz-values.yaml"), "--set", "extauthz.maxCallsInFlight="+bad)
		if err == nil || !strings.Contains(out+err.Error(), "extauthz.maxCallsInFlight") {
			t.Errorf("%s: want a refusal naming extauthz.maxCallsInFlight; got %v %q", bad, err, out)
		}
	}
}

func TestExtauthzNetworkPolicy(t *testing.T) {
	objs := render(t, "-f", valuesFile("extauthz-values.yaml"))
	np := find(objs, "NetworkPolicy", "t-clearance-extauthz")
	in, _ := get(np, "spec", "ingress").([]any)
	if len(in) != 1 || get(in[0], "from", 0, "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != "gateway-system" ||
		fmt.Sprint(get(in[0], "ports", 0, "port")) != "9191" {
		t.Errorf("ingress %v", in)
	}
	var core bool
	for _, r := range get(np, "spec", "egress").([]any) {
		for _, p := range get(r, "to").([]any) {
			c := get(p, "podSelector", "matchLabels", "app.kubernetes.io/component")
			core = core || c == "core"
			if c == "api" || get(p, "podSelector", "matchLabels", "cnpg.io/cluster") != nil || get(p, "ipBlock", "cidr") == "0.0.0.0/0" {
				t.Errorf("egress reaches %v", p)
			}
		}
	}
	if !core {
		t.Error("no egress to the core")
	}
	// the core takes its calls; the api does not
	if !strings.Contains(extJSON(find(objs, "NetworkPolicy", "t-clearance-core")), "extauthz") {
		t.Error("the core's policy does not admit the adapter")
	}
	if p := find(objs, "NetworkPolicy", "t-clearance-api"); p != nil && strings.Contains(extJSON(p), "extauthz") {
		t.Error("the api's policy admits the adapter")
	}
	// with no gateway named, nothing may reach the adapter
	closed := find(render(t, "-f", valuesFile("extauthz-values.yaml"), "--set-json", "networkPolicy.extauthz.from=[]"), "NetworkPolicy", "t-clearance-extauthz")
	if in, _ := get(closed, "spec", "ingress").([]any); len(in) != 0 {
		t.Errorf("ingress with no gateway named: %v", in)
	}
}

func TestExtauthzWithHTTPSCoreNeedsItsCA(t *testing.T) {
	args := []string{"-f", valuesFile("extauthz-values.yaml"), "--set", "tls.enabled=true", "--set", "tls.plainHttp=false"}
	if out, err := helm(t, args...); err == nil || !strings.Contains(out+err.Error(), "extauthz.tls.caConfigMap") {
		t.Errorf("want a refusal naming extauthz.tls.caConfigMap; got %v %q", err, out)
	}
}
