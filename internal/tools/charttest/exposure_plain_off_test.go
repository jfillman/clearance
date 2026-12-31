package charttest

import (
	"fmt"
	"strings"
	"testing"
)

// With tls.plainHttp false the core and the api lose their plain port, so whatever sends plain http to them is refused. The web
// UI and clearance-slack serve plain http all the same, so they can be exposed in every way.
func TestExposureWithPlainHTTPOff(t *testing.T) {
	web := webTLSArgs("--set", "tls.plainHttp=false", "--set", "web.tls.caConfigMap=ca")
	slack := []string{"-f", valuesFile("slack-values.yaml"), "--set", "tls.enabled=true", "--set", "tls.plainHttp=false",
		"--set", "slack.tls.caConfigMap=ca", "--set", "httpRoutes.slack.enabled=false"}
	ways := map[string]func(c string) []string{
		"Route": func(c string) []string { return []string{"--set", "openshiftRoutes." + c + ".enabled=true"} },
		"Ingress": func(c string) []string {
			return []string{"--set", "ingress." + c + ".enabled=true", "--set", "ingress." + c + ".host=h.example"}
		},
		"HTTPRoute": func(c string) []string {
			return []string{"--set", "httpRoutes." + c + ".enabled=true", "--set", "httpRoutes." + c + ".parentRefs[0].name=gw"}
		},
	}
	for kind, set := range ways {
		for _, c := range []string{"web", "slack", "core", "api"} {
			t.Run(kind+" "+c, func(t *testing.T) {
				base := web
				if c == "slack" {
					base = slack
				}
				args := append(append([]string{}, base...), set(c)...)
				if c == "core" || c == "api" {
					if out, err := helm(t, args...); err == nil || !strings.Contains(out, "tls.plainHttp false is not supported with") {
						t.Fatalf("want a refusal; got err=%v", err)
					}
					return
				}
				objs := render(t, args...)
				o := find(objs, kind, "t-clearance-"+c)
				if o == nil {
					t.Fatalf("no %s for %s", kind, c)
				}
				port := ""
				for _, p := range get(find(objs, "Service", "t-clearance-"+c), "spec", "ports").([]any) {
					if p.(map[string]any)["name"] == "http" {
						port = fmt.Sprint(p.(map[string]any)["port"])
					}
				}
				want := map[string]string{"Route": "http", "Ingress": "http", "HTTPRoute": port}[kind]
				got := get(o, map[string][]any{
					"Route":     {"spec", "port", "targetPort"},
					"Ingress":   {"spec", "rules", 0, "http", "paths", 0, "backend", "service", "port", "name"},
					"HTTPRoute": {"spec", "rules", 0, "backendRefs", 0, "port"},
				}[kind]...)
				if port == "" || fmt.Sprint(got) != want {
					t.Errorf("the backend is %v, not the plain port %q", got, want)
				}
			})
		}
	}
}
