package charttest

import (
	"slices"
	"strings"
	"testing"
)

// clearance-otel (OC-2): off unless enabled; on, one hardened pod with a volume and a projected token, whose account is
// added to the api's record readers, not to its auditors.

const otelPrincipal = "clearance/t-clearance-otel"

// apiList is one of the api's principal lists.
func apiList(t *testing.T, objs []obj, name string) []string {
	t.Helper()
	v := env(container(t, find(objs, "Deployment", "t-clearance-api")))[name]
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// Off renders nothing of it and the same bytes as with no otelExport values at all, whatever else is set under it.
func TestOtelExportOffRendersNothing(t *testing.T) {
	base := []string{"-f", valuesFile("minimal-values.yaml")}
	set := append(base[:len(base):len(base)], "--set", "otelExport.enabled=false",
		"--set", "otelExport.endpoint=http://collector.example.com:4318", "--set", "otelExport.headersSecret=h",
		"--set", "otelExport.caConfigMap=ca")
	plain, err := helm(t, base...)
	if err != nil {
		t.Fatalf("%v\n%s", err, plain)
	}
	off, err := helm(t, set...)
	if err != nil {
		t.Fatalf("%v\n%s", err, off)
	}
	if plain != off {
		t.Errorf("otelExport values changed the render with it off (%d bytes, was %d)", len(off), len(plain))
	}
	if strings.Contains(plain, "otel-") || strings.Contains(plain, "-otel") || strings.Contains(plain, "OTEL_") {
		t.Errorf("the default render names the exporter")
	}
}

func TestOtelExportRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no endpoint":             {[]string{"--set", "otelExport.endpoint="}, "otelExport.endpoint is required"},
		"no api":                  {[]string{"--set", "api.enabled=false"}, "needs api.enabled"},
		"a bare host":             {[]string{"--set", "otelExport.endpoint=collector:4318"}, "endpoint"},
		"a credential in the URL": {[]string{"--set", "otelExport.endpoint=http://user:pw@collector:4318"}, "endpoint"},
		"a query":                 {[]string{"--set", "otelExport.endpoint=http://collector:4318?key=k"}, "endpoint"},
		"an unknown key":          {[]string{"--set", "otelExport.replicas=2"}, "replicas"},
		"an https-only api":       {[]string{"--set", "tls.enabled=true", "--set", "tls.plainHttp=false", "--set", "tls.certManager.enabled=true", "--set", "web.enabled=false"}, "otelExport"},
	} {
		out, err := helm(t, append([]string{"-f", valuesFile("otel-values.yaml")}, c.args...)...)
		if err == nil || !strings.Contains(out+err.Error(), c.want) {
			t.Errorf("%s: want a refusal holding %q; got %v %q", name, c.want, err, out)
		}
	}
}

// On adds exactly one record reader, beside whichever the values name, and no auditor.
func TestOtelExportAddsOneRecordReader(t *testing.T) {
	for _, set := range []struct{ auditors, readers string }{
		{`[]`, `[]`},
		{`["ns/audit","user:a@example.com"]`, `["ns/copier","ns/archive-*"]`},
	} {
		args := []string{"-f", valuesFile("otel-values.yaml"), "--set-json", "api.auditors=" + set.auditors,
			"--set-json", "api.recordReaders=" + set.readers}
		off := render(t, append(args[:len(args):len(args)], "--set", "otelExport.enabled=false")...)
		on := render(t, args...)
		if got, want := apiList(t, on, "CLEARANCE_API_RECORD_READERS"),
			append(apiList(t, off, "CLEARANCE_API_RECORD_READERS"), otelPrincipal); !slices.Equal(got, want) {
			t.Errorf("record readers %s: %v, want %v", set.readers, got, want)
		}
		got, want := apiList(t, on, "CLEARANCE_API_AUDITORS"), apiList(t, off, "CLEARANCE_API_AUDITORS")
		if !slices.Equal(got, want) || slices.Contains(got, otelPrincipal) {
			t.Errorf("auditors %s: %v, want %v", set.auditors, got, want)
		}
	}
}

func TestOtelExportRendersHardened(t *testing.T) {
	objs := render(t, "-f", valuesFile("otel-values.yaml"))
	assertHardened(t, objs)
	for _, want := range []string{"Deployment/t-clearance-otel", "ServiceAccount/t-clearance-otel",
		"NetworkPolicy/t-clearance-otel", "PersistentVolumeClaim/t-clearance-otel"} {
		if !slices.Contains(kinds(objs), want) {
			t.Errorf("not rendered: %s", want)
		}
	}
	if slices.Contains(kinds(objs), "Service/t-clearance-otel") {
		t.Errorf("the exporter listens on nothing and has no Service")
	}
	d := find(objs, "Deployment", "t-clearance-otel")
	if get(d, "spec", "replicas") != 1 || get(d, "spec", "strategy", "type") != "Recreate" {
		t.Errorf("replicas %v, strategy %v", get(d, "spec", "replicas"), get(d, "spec", "strategy", "type"))
	}
	if get(d, "spec", "template", "spec", "automountServiceAccountToken") != false {
		t.Errorf("the API token is mounted")
	}
	c := container(t, d)
	if c["image"] != "ghcr.io/jfillman/clearance-otel:v0.0.0-dev" {
		t.Errorf("image %v", c["image"])
	}
	e := env(c)
	for k, want := range map[string]string{
		"CLEARANCE_API_URL":              "http://t-clearance-api.clearance.svc:8080",
		"OTEL_EXPORTER_OTLP_ENDPOINT":    "https://otel-collector.observability.svc:4318",
		"OTEL_EXPORTER_OTLP_HEADERS":     "secret:clearance-otel-headers/headers",
		"OTEL_EXPORTER_OTLP_CERTIFICATE": "/etc/clearance-otel/otlp-ca/ca.crt",
		"CLEARANCE_OTEL_SA_TOKEN_FILE":   "/var/run/secrets/tokens/clearance",
		"CLEARANCE_OTEL_POSITION_FILE":   "/var/lib/clearance-otel/position",
	} {
		if e[k] != want {
			t.Errorf("%s = %q, want %q", k, e[k], want)
		}
	}
	if !strings.Contains(extJSON(find(objs, "NetworkPolicy", "t-clearance-api")), `"otel"`) {
		t.Errorf("the api's policy does not admit the exporter")
	}
	if strings.Contains(extJSON(find(objs, "NetworkPolicy", "t-clearance-core")), `"otel"`) {
		t.Errorf("the core's policy admits the exporter, which never calls the core")
	}
	for port, args := range map[string][]string{
		"4318": nil,
		"443":  {"--set", "otelExport.endpoint=https://otel.example.com/otlp"},
		"80":   {"--set", "otelExport.endpoint=http://otel.example.com"},
	} {
		np := find(render(t, append([]string{"-f", valuesFile("otel-values.yaml")}, args...)...), "NetworkPolicy", "t-clearance-otel")
		if got := extJSON(get(np, "spec", "egress", 2)); got != `{"ports":[{"port":`+port+`,"protocol":"TCP"}]}` {
			t.Errorf("egress to the receiver: %s, want port %s", got, port)
		}
	}
}
