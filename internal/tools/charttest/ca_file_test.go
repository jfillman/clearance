package charttest

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The optional CA file (tls.caConfigMap, slack.tls.caConfigMap) for the three charts that had none: with it empty
// (the default) nothing renders, and the render is the one main's chart made (the golden files were rendered by main's
// charts before the values existed). The comparison is of decoded documents; both sides are non-empty.
type caChart struct {
	name, golden, prefix string // the golden file, and the value prefix of the CA settings
	helm                 func(t *testing.T, args ...string) (string, error)
	deployment           string
}

func caCharts() []caChart {
	return []caChart{
		{"observe-k8s", "testdata/observe-k8s-main.golden.yaml", "tls", helmObserve, "Deployment/<nil>/clearance-observe-k8s"},
		{"observe-aws", "testdata/observe-aws-main.golden.yaml", "tls", func(t *testing.T, a ...string) (string, error) {
			return observeHelm(t, append([]string{"-f", "../../../charts/clearance-observe-aws/ci/minimal-values.yaml"}, a...)...)
		}, "Deployment/<nil>/clearance-observe-aws"},
		{"slack", "testdata/slack-main.golden.yaml", "slack.tls", func(t *testing.T, a ...string) (string, error) {
			return helm(t, append([]string{"-f", valuesFile("slack-values.yaml")}, a...)...)
		}, "Deployment/<nil>/t-clearance-slack"},
	}
}

func TestDefaultRendersAreUnchangedByTheCAFileValues(t *testing.T) {
	for _, c := range caCharts() {
		t.Run(c.name, func(t *testing.T) {
			golden, err := os.ReadFile(c.golden)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.helm(t)
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			want, have := decodeDocs(t, string(golden)), withoutDomainSetting(decodeDocs(t, got))
			if c.name == "observe-k8s" {
				dropDetailFlag(t, have, "app-gate-api-prod,argocd-apps")
			}
			if len(want) < 4 || len(have) < 4 || want[c.deployment] == nil || have[c.deployment] == nil {
				t.Fatalf("a render is empty or not the chart's: golden %d documents, got %d (%s)", len(want), len(have), c.deployment)
			}
			for k, w := range want {
				if h, ok := have[k]; !ok {
					t.Errorf("%s is in main's render and not in the default one", k)
				} else if !reflect.DeepEqual(w, h) {
					t.Errorf("%s differs from main's", k)
				}
			}
			for k := range have {
				if _, ok := want[k]; !ok {
					t.Errorf("%s is in the default render and not in main's", k)
				}
			}
			// An empty value is the same as unset.
			off, err := c.helm(t, "--set", c.prefix+".caConfigMap=")
			offDocs := withoutDomainSetting(decodeDocs(t, off))
			if err == nil && c.name == "observe-k8s" {
				dropDetailFlag(t, offDocs, "app-gate-api-prod,argocd-apps")
			}
			if err != nil || !reflect.DeepEqual(offDocs, have) {
				t.Fatalf("an empty caConfigMap renders differently from the default: %v", err)
			}
		})
	}
}

func TestTheCAFileRendersAsEnvMountAndVolume(t *testing.T) {
	for _, c := range caCharts() {
		for _, key := range []string{"", "root.pem", "1234"} {
			t.Run(c.name+"/"+key, func(t *testing.T) {
				args := []string{"--set", c.prefix + ".caConfigMap=private-ca"}
				file := "ca.crt"
				if key != "" {
					args, file = append(args, "--set-string", c.prefix+".caKey="+key), key
				}
				text, err := c.helm(t, args...)
				if err != nil {
					t.Fatalf("%v\n%s", err, text)
				}
				d := decodeDocs(t, text)[c.deployment]
				if d == nil {
					t.Fatalf("no %s", c.deployment)
				}
				ctr, _ := get(d, "spec", "template", "spec", "containers", 0).(obj)
				if env(ctr)["CLEARANCE_CA_FILE"] != "/etc/clearance-ca/"+file {
					t.Errorf("CLEARANCE_CA_FILE = %q", env(ctr)["CLEARANCE_CA_FILE"])
				}
				var mounted bool
				for _, m := range ctr["volumeMounts"].([]any) {
					if mm := m.(obj); mm["name"] == "clearance-ca" {
						mounted = mm["mountPath"] == "/etc/clearance-ca" && mm["readOnly"] == true
					}
				}
				if !mounted {
					t.Error("no read-only mount of clearance-ca at /etc/clearance-ca")
				}
				var vol obj
				for _, v := range get(d, "spec", "template", "spec", "volumes").([]any) {
					if vv := v.(obj); vv["name"] == "clearance-ca" {
						vol = vv
					}
				}
				if vol == nil || get(vol, "configMap", "name") != "private-ca" || get(vol, "configMap", "items", 0, "key") != file || get(vol, "configMap", "items", 0, "path") != file {
					t.Errorf("volume = %v", vol)
				}
			})
		}
	}
}

// helm upgrade --reuse-values from a release made before these values existed leaves the map out altogether (a null value
// deletes the chart's default), and an empty key with a ConfigMap set is the default key. Neither may fail the render.
func TestAMissingOrEmptyCAMapStillRenders(t *testing.T) {
	for _, c := range caCharts() {
		t.Run(c.name, func(t *testing.T) {
			golden, err := os.ReadFile(c.golden)
			if err != nil {
				t.Fatal(err)
			}
			text, err := c.helm(t, "--set", c.prefix+"=null")
			if err != nil {
				t.Fatalf("the map missing: %v\n%s", err, text)
			}
			want, have := decodeDocs(t, string(golden)), withoutDomainSetting(decodeDocs(t, text))
			if c.name == "observe-k8s" {
				dropDetailFlag(t, have, "app-gate-api-prod,argocd-apps")
			}
			if want[c.deployment] == nil || !reflect.DeepEqual(want[c.deployment], have[c.deployment]) {
				t.Error("with the map missing the Deployment differs from main's")
			}
			text, err = c.helm(t, "--set", c.prefix+".caConfigMap=private-ca", "--set-string", c.prefix+".caKey=")
			if err != nil {
				// The observe charts' schemas refuse an empty key at install; any other error, and any Slack error, fails.
				if c.name == "slack" || !strings.Contains(text+err.Error(), "/tls/caKey") || !strings.Contains(text+err.Error(), "minLength") {
					t.Fatalf("an empty key: %v\n%s", err, text)
				}
				return
			}
			d := decodeDocs(t, text)[c.deployment]
			ctr, _ := get(d, "spec", "template", "spec", "containers", 0).(obj)
			if env(ctr)["CLEARANCE_CA_FILE"] != "/etc/clearance-ca/ca.crt" {
				t.Errorf("an empty key: CLEARANCE_CA_FILE = %q", env(ctr)["CLEARANCE_CA_FILE"])
			}
			for _, v := range get(d, "spec", "template", "spec", "volumes").([]any) {
				if vv := v.(obj); vv["name"] == "clearance-ca" && (get(vv, "configMap", "items", 0, "key") != "ca.crt" || get(vv, "configMap", "items", 0, "path") != "ca.crt") {
					t.Errorf("an empty key: volume = %v", vv)
				}
			}
		})
	}
}

// CF-15: with plain http off, the chart's Slack deployment reaches the core and the api over https and trusts the CA; without
// the CA ConfigMap the chart refuses; the web UI and grc keep their refusal; the api's core URL is the same in both modes.
func TestSlackReachesTheCoreOverHTTPSWhenPlainHTTPIsOff(t *testing.T) {
	slackArgs := []string{"-f", valuesFile("slack-values.yaml"), "--set", "tls.enabled=true", "--set", "tls.plainHttp=false", "--set", "httpRoutes.slack.enabled=false"}
	out, err := helm(t, append(append([]string{}, slackArgs...), "--set", "slack.tls.caConfigMap=private-ca")...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	objs := decodeDocs(t, out)
	d := objs["Deployment/<nil>/t-clearance-slack"]
	if d == nil {
		t.Fatal("no slack Deployment")
	}
	e := env(container(t, d))
	if e["CLEARANCE_URL"] != "https://t-clearance-core.clearance.svc:8443" || e["CLEARANCE_API_URL"] != "https://t-clearance-api.clearance.svc:8443" {
		t.Errorf("urls = %q, %q", e["CLEARANCE_URL"], e["CLEARANCE_API_URL"])
	}
	if e["CLEARANCE_CA_FILE"] != "/etc/clearance-ca/ca.crt" {
		t.Errorf("CLEARANCE_CA_FILE = %q", e["CLEARANCE_CA_FILE"])
	}

	if out, err := helm(t, slackArgs...); err == nil || !strings.Contains(out, "slack.tls.caConfigMap") {
		t.Errorf("want a refusal naming slack.tls.caConfigMap without the CA; got err=%v %q", err, out)
	}
	// grc keeps its refusal (web has its own CA setting since CF-40: see TestWebReachesTheCoreOverHTTPSWhenPlainHTTPIsOff).
	args := append(append([]string{}, slackArgs...), "--set", "slack.tls.caConfigMap=private-ca", "--set", "grc.enabled=true", "-f", valuesFile("grc-values.yaml"))
	if out, err := helm(t, args...); err == nil || !strings.Contains(out, "tls.plainHttp false is not supported with grc") {
		t.Errorf("grc: want the existing refusal; got err=%v %q", err, out)
	}
}

func TestSlackKeepsPlainURLsWhilePlainHTTPIsOn(t *testing.T) {
	out, err := helm(t, "-f", valuesFile("slack-values.yaml"), "--set", "tls.enabled=true")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	e := env(container(t, decodeDocs(t, out)["Deployment/<nil>/t-clearance-slack"]))
	if e["CLEARANCE_URL"] != "http://t-clearance-core.clearance.svc:8080" || e["CLEARANCE_API_URL"] != "http://t-clearance-api.clearance.svc:8080" {
		t.Errorf("urls = %q, %q", e["CLEARANCE_URL"], e["CLEARANCE_API_URL"])
	}
}

func TestTheAPIsCoreURLIsTheSameInBothModes(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"plain on":  {[]string{"--set", "tls.enabled=true"}, "http://t-clearance-core.clearance.svc:8080"},
		"plain off": {[]string{"--set", "tls.enabled=true", "--set", "tls.plainHttp=false", "--set", "web.enabled=false", "--set", "grc.enabled=false", "--set", "slack.enabled=false", "--set", "httpRoutes.core.enabled=false", "--set", "httpRoutes.api.enabled=false", "--set", "httpRoutes.web.enabled=false", "--set", "httpRoutes.slack.enabled=false"}, "https://t-clearance-core.clearance.svc:8443"},
		"tls off":   {nil, "http://t-clearance-core.clearance.svc:8080"},
	} {
		t.Run(name, func(t *testing.T) {
			objs := render(t, append([]string{"-f", valuesFile("full-values.yaml")}, tc.args...)...)
			if v := env(container(t, find(objs, "Deployment", "t-clearance-api")))["CLEARANCE_CORE_URL"]; v != tc.want {
				t.Errorf("CLEARANCE_CORE_URL = %q, want %q", v, tc.want)
			}
		})
	}
}

// The slack NetworkPolicy lets the pod reach the core and the api on the port its URLs use.
func TestSlackEgressAllowsThePortItsURLsUse(t *testing.T) {
	ports := func(args ...string) []any {
		out, err := helm(t, append([]string{"-f", valuesFile("slack-values.yaml"), "--set", "tls.enabled=true", "--set", "httpRoutes.slack.enabled=false"}, args...)...)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		np := decodeDocs(t, out)["NetworkPolicy/<nil>/t-clearance-slack"]
		if np == nil {
			t.Fatal("no slack NetworkPolicy")
		}
		for _, r := range get(np, "spec", "egress").([]any) {
			for _, p := range func() []any { l, _ := get(r, "to").([]any); return l }() {
				if get(p, "podSelector", "matchLabels", "app.kubernetes.io/component") == "core" {
					var got []any
					for _, pp := range get(r, "ports").([]any) {
						got = append(got, get(pp, "port"))
					}
					return got
				}
			}
		}
		t.Fatal("no egress rule to the core")
		return nil
	}
	if got := ports("--set", "tls.plainHttp=false", "--set", "slack.tls.caConfigMap=private-ca"); len(got) != 1 || fmt.Sprint(got[0]) != "8443" {
		t.Errorf("plain http off: ports = %v, want [8443]", got)
	}
	if got := ports(); len(got) != 1 || fmt.Sprint(got[0]) != "8080" {
		t.Errorf("plain http on: ports = %v, want [8080]", got)
	}
}

// slack.extraVolumes and slack.extraVolumeMounts (CF-22): empty (the default) renders the Deployment byte for byte as the
// chart rendered it without the values; one volume and one mount appear after the chart's own.
func TestSlackExtraVolumesAndMounts(t *testing.T) {
	base := func(args ...string) string {
		out, err := helm(t, append([]string{"-f", valuesFile("slack-values.yaml")}, args...)...)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}
	deploy := func(text string) obj {
		d := decodeDocs(t, text)["Deployment/<nil>/t-clearance-slack"]
		if d == nil {
			t.Fatal("no slack Deployment")
		}
		return d
	}
	def := base()
	golden, err := os.ReadFile("testdata/slack-main.golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if want := decodeDocs(t, string(golden))["Deployment/<nil>/t-clearance-slack"]; want == nil || !reflect.DeepEqual(want, deploy(def)) {
		t.Error("the default Deployment differs from main's")
	}
	if empty := base("--set-json", "slack.extraVolumes=[]", "--set-json", "slack.extraVolumeMounts=[]"); empty != def {
		t.Error("empty lists render differently from the default, byte for byte")
	}
	withBoth := base("--set-json", `slack.extraVolumes=[{"name":"extra-ca","configMap":{"name":"extra-ca"}}]`,
		"--set-json", `slack.extraVolumeMounts=[{"name":"extra-ca","mountPath":"/etc/extra-ca","readOnly":true}]`)
	d := deploy(withBoth)
	ctr, _ := get(d, "spec", "template", "spec", "containers", 0).(obj)
	mounts, _ := ctr["volumeMounts"].([]any)
	vols, _ := get(d, "spec", "template", "spec", "volumes").([]any)
	baseD := deploy(def)
	baseCtr, _ := get(baseD, "spec", "template", "spec", "containers", 0).(obj)
	baseMounts, _ := baseCtr["volumeMounts"].([]any)
	baseVols, _ := get(baseD, "spec", "template", "spec", "volumes").([]any)
	if len(mounts) != len(baseMounts)+1 || len(vols) != len(baseVols)+1 || len(baseMounts) == 0 || len(baseVols) == 0 {
		t.Fatalf("mounts %d (was %d), volumes %d (was %d)", len(mounts), len(baseMounts), len(vols), len(baseVols))
	}
	if !reflect.DeepEqual(mounts[:len(baseMounts)], baseMounts) || !reflect.DeepEqual(vols[:len(baseVols)], baseVols) {
		t.Error("the chart's own volumes and mounts changed")
	}
	if m, _ := mounts[len(mounts)-1].(obj); m["name"] != "extra-ca" || m["mountPath"] != "/etc/extra-ca" || m["readOnly"] != true {
		t.Errorf("last mount = %v", mounts[len(mounts)-1])
	}
	if v, _ := vols[len(vols)-1].(obj); v["name"] != "extra-ca" || get(v, "configMap", "name") != "extra-ca" {
		t.Errorf("last volume = %v", vols[len(vols)-1])
	}
}

// CF-40: with plain http off, the chart's web UI reaches the core and the api over https and trusts the CA; without the CA
// ConfigMap the chart refuses, naming the value; with plain http on, the URLs and the render are what they were.
func webTLSArgs(extra ...string) []string {
	return append([]string{"-f", valuesFile("full-values.yaml"), "--set", "tls.enabled=true", "--set", "web.enabled=true",
		"--set", "web.publicURL=https://c", "--set", "web.issuer=https://i", "--set", "web.clientSecret.existingSecret=s",
		"--set", "httpRoutes.core.enabled=false", "--set", "httpRoutes.api.enabled=false", "--set", "httpRoutes.web.enabled=false",
		"--set", "httpRoutes.slack.enabled=false", "--set", "slack.enabled=false", "--set", "grc.enabled=false"}, extra...)
}

func TestWebReachesTheCoreOverHTTPSWhenPlainHTTPIsOff(t *testing.T) {
	for _, key := range []string{"", "root.pem"} {
		file := "ca.crt"
		args := webTLSArgs("--set", "tls.plainHttp=false", "--set", "web.tls.caConfigMap=private-ca")
		if key != "" {
			args, file = append(args, "--set-string", "web.tls.caKey="+key), key
		}
		out, err := helm(t, args...)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		objs := decodeDocs(t, out)
		d := objs["Deployment/<nil>/t-clearance-web"]
		if d == nil {
			t.Fatal("no web Deployment")
		}
		ctr := container(t, d)
		e := env(ctr)
		if e["CLEARANCE_WEB_CORE_URL"] != "https://t-clearance-core.clearance.svc:8443" || e["CLEARANCE_WEB_API_URL"] != "https://t-clearance-api.clearance.svc:8443" {
			t.Errorf("urls = %q, %q", e["CLEARANCE_WEB_CORE_URL"], e["CLEARANCE_WEB_API_URL"])
		}
		if e["CLEARANCE_CA_FILE"] != "/etc/clearance-ca/"+file {
			t.Errorf("CLEARANCE_CA_FILE = %q", e["CLEARANCE_CA_FILE"])
		}
		var mounted bool
		for _, m := range ctr["volumeMounts"].([]any) {
			if mm := m.(obj); mm["name"] == "clearance-ca" {
				mounted = mm["mountPath"] == "/etc/clearance-ca" && mm["readOnly"] == true
			}
		}
		if !mounted {
			t.Error("no read-only mount of clearance-ca at /etc/clearance-ca")
		}
		var vol obj
		for _, v := range get(d, "spec", "template", "spec", "volumes").([]any) {
			if vv := v.(obj); vv["name"] == "clearance-ca" {
				vol = vv
			}
		}
		if vol == nil || get(vol, "configMap", "name") != "private-ca" || get(vol, "configMap", "items", 0, "key") != file || get(vol, "configMap", "items", 0, "path") != file {
			t.Errorf("volume = %v", vol)
		}
		// The NetworkPolicy lets the pod reach the core and the api on the https port.
		np := objs["NetworkPolicy/<nil>/t-clearance-web"]
		if np == nil {
			t.Fatal("no web NetworkPolicy")
		}
		var ports []any
		for _, r := range get(np, "spec", "egress").([]any) {
			l, _ := get(r, "to").([]any)
			for _, p := range l {
				if get(p, "podSelector", "matchLabels", "app.kubernetes.io/component") == "core" {
					for _, pp := range get(r, "ports").([]any) {
						ports = append(ports, get(pp, "port"))
					}
				}
			}
		}
		if len(ports) != 1 || fmt.Sprint(ports[0]) != "8443" {
			t.Errorf("egress ports to the core = %v, want [8443]", ports)
		}
	}

	out, err := helm(t, webTLSArgs("--set", "tls.plainHttp=false")...)
	if err == nil || !strings.Contains(out, "web.tls.caConfigMap") {
		t.Errorf("want a refusal naming web.tls.caConfigMap without the CA; got err=%v %q", err, out)
	}
	// An empty value is the same as unset.
	if out, err := helm(t, webTLSArgs("--set", "tls.plainHttp=false", "--set", "web.tls.caConfigMap=")...); err == nil || !strings.Contains(out, "web.tls.caConfigMap") {
		t.Errorf("an empty caConfigMap: got err=%v %q", err, out)
	}
	// grc keeps its refusal.
	if out, err := helm(t, webTLSArgs("--set", "tls.plainHttp=false", "--set", "web.tls.caConfigMap=private-ca", "--set", "grc.enabled=true", "-f", valuesFile("grc-values.yaml"))...); err == nil || !strings.Contains(out, "tls.plainHttp false is not supported with grc") {
		t.Errorf("grc: want the existing refusal; got err=%v %q", err, out)
	}
	// A release made before the value existed (helm upgrade --reuse-values leaves the map out) still renders with plain http on.
	if out, err := helm(t, webTLSArgs("--set", "web.tls=null")...); err != nil {
		t.Errorf("the map missing: %v\n%s", err, out)
	}
}

// With plain http on, the web UI's render has no CA and plain URLs, with or without the new values set to their defaults.
func TestWebKeepsPlainURLsAndNoCAWhilePlainHTTPIsOn(t *testing.T) {
	out, err := helm(t, webTLSArgs()...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	e := env(container(t, decodeDocs(t, out)["Deployment/<nil>/t-clearance-web"]))
	if e["CLEARANCE_WEB_CORE_URL"] != "http://t-clearance-core.clearance.svc:8080" || e["CLEARANCE_WEB_API_URL"] != "http://t-clearance-api.clearance.svc:8080" {
		t.Errorf("urls = %q, %q", e["CLEARANCE_WEB_CORE_URL"], e["CLEARANCE_WEB_API_URL"])
	}
	if v, ok := e["CLEARANCE_CA_FILE"]; ok {
		t.Errorf("CLEARANCE_CA_FILE = %q with no CA set", v)
	}
	// An explicit web.apiURL and web.coreURL still win.
	out, err = helm(t, webTLSArgs("--set", "web.apiURL=https://a.example", "--set", "web.coreURL=https://c.example")...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	e = env(container(t, decodeDocs(t, out)["Deployment/<nil>/t-clearance-web"]))
	if e["CLEARANCE_WEB_API_URL"] != "https://a.example" || e["CLEARANCE_WEB_CORE_URL"] != "https://c.example" {
		t.Errorf("explicit urls = %q, %q", e["CLEARANCE_WEB_API_URL"], e["CLEARANCE_WEB_CORE_URL"])
	}
}
