package charttest

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// OpenShift and KServe support (OS-1): podSecurity.ids=platform renders no fixed ID in any of the five charts, and nothing
// else in the pod security posture changes. The default (fixed) render is checked against main by the PR's byte diff.

var allCharts = []struct{ name, namespace string }{
	{"clearance", "clearance"},
	{"clearance-argocd-agent", "clearance-system"},
	{"clearance-observe-k8s", "clearance-system"},
	{"clearance-observe-aws", "clearance-system"},
	{"clearance-witness", "clearance-system"},
}

func helmChart(t *testing.T, chart, ns string, args ...string) (string, error) {
	t.Helper()
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	var out, errb bytes.Buffer
	cmd := exec.Command(bin, withLegacyDomain(append([]string{"template", "t", filepath.Join("../../../charts", chart), "--namespace", ns}, args...))...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return errb.String(), err
	}
	return out.String(), nil
}

func decodeAll(t *testing.T, text string) []obj {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(text))
	var out []obj
	for {
		var o obj
		err := dec.Decode(&o)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("decoding the render: %v", err)
		}
		if o != nil {
			out = append(out, o)
		}
	}
}

// walk calls fn for every map key (with its value) anywhere in the document.
func walk(v any, path string, fn func(path, key string, val any)) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			fn(path, k, val)
			walk(val, path+"."+k, fn)
		}
	case []any:
		for i, val := range x {
			walk(val, path+"[]", fn)
			_ = i
		}
	}
}

func TestPlatformIDsRenderNoFixedIDOrPrivilege(t *testing.T) {
	podSpecs := 0
	for _, c := range allCharts {
		files, err := filepath.Glob(filepath.Join("../../../charts", c.name, "ci", "*-values.yaml"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no ci values files", c.name)
		}
		for _, f := range files {
			text, err := helmChart(t, c.name, c.namespace, "-f", f, "--set", "podSecurity.ids=platform")
			if err != nil {
				t.Errorf("%s %s: %v\n%s", c.name, filepath.Base(f), err, text)
				continue
			}
			for _, o := range decodeAll(t, text) {
				id := o["kind"].(string) + "/" + get(o, "metadata", "name").(string)
				walk(o, id, func(path, key string, val any) {
					switch key {
					case "runAsUser", "runAsGroup", "fsGroup", "supplementalGroups", "hostPath", "hostNetwork", "hostPID", "hostIPC", "hostPort":
						t.Errorf("%s %s: %s sets %s", c.name, filepath.Base(f), path, key)
					case "privileged":
						if val == true {
							t.Errorf("%s %s: %s is privileged", c.name, filepath.Base(f), path)
						}
					case "capabilities":
						if m, ok := val.(map[string]any); ok && m["add"] != nil {
							t.Errorf("%s %s: %s adds capabilities %v", c.name, filepath.Base(f), path, m["add"])
						}
					case "allowPrivilegeEscalation":
						if val != false {
							t.Errorf("%s %s: %s allows privilege escalation", c.name, filepath.Base(f), path)
						}
					}
				})
				// Everything else stays: every pod runs non-root, with the default seccomp profile, and every container
				// drops ALL capabilities with a read-only root.
				kind := o["kind"].(string)
				if kind != "Deployment" && kind != "Pod" && kind != "StatefulSet" && kind != "Job" && kind != "CronJob" {
					continue
				}
				spec := get(o, "spec", "template", "spec")
				if kind == "Pod" {
					spec = get(o, "spec")
				}
				if kind == "CronJob" {
					spec = get(o, "spec", "jobTemplate", "spec", "template", "spec")
				}
				podSpecs++
				if get(spec, "securityContext", "runAsNonRoot") != true || get(spec, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
					t.Errorf("%s %s: %s pod context lost runAsNonRoot or seccomp RuntimeDefault", c.name, filepath.Base(f), id)
				}
				for _, ct := range get(spec, "containers").([]any) {
					sc := get(ct, "securityContext")
					caps, _ := get(sc, "capabilities", "drop").([]any)
					if get(sc, "readOnlyRootFilesystem") != true || len(caps) != 1 || caps[0] != "ALL" {
						t.Errorf("%s %s: %s container %v lost read-only root or drop ALL", c.name, filepath.Base(f), id, get(ct, "name"))
					}
				}
			}
		}
	}
	if podSpecs < 30 {
		t.Fatalf("checked %d pod specs: the test is vacuous", podSpecs)
	}
}

// The default and fixed renders still pin 65532, so the platform test above is not passing on a chart that never set an ID.
func TestFixedIDsAreTheDefault(t *testing.T) {
	for _, c := range allCharts {
		f := filepath.Join("../../../charts", c.name, "ci", "minimal-values.yaml")
		def, err := helmChart(t, c.name, c.namespace, "-f", f)
		if err != nil {
			t.Fatalf("%s: %v\n%s", c.name, err, def)
		}
		fixed, err := helmChart(t, c.name, c.namespace, "-f", f, "--set", "podSecurity.ids=fixed")
		if err != nil || fixed != def {
			t.Errorf("%s: podSecurity.ids=fixed differs from the default (%v)", c.name, err)
		}
		if !strings.Contains(def, "runAsUser: 65532") {
			t.Errorf("%s: the default render has no runAsUser 65532", c.name)
		}
		if out, err := helmChart(t, c.name, c.namespace, "-f", f, "--set", "podSecurity.ids=bogus"); err == nil || !strings.Contains(out, "podSecurity") {
			t.Errorf("%s: podSecurity.ids=bogus was not refused: %v %s", c.name, err, out)
		}
	}
}

func TestRoutesAndIngressesAreOffByDefault(t *testing.T) {
	for _, vf := range []string{"minimal-values.yaml", "full-values.yaml", "verify-values.yaml"} {
		objs := render(t, "-f", valuesFile(vf))
		for _, k := range kinds(objs) {
			if strings.HasPrefix(k, "Route/") || strings.HasPrefix(k, "Ingress/") {
				t.Errorf("%s renders %s by default", vf, k)
			}
		}
	}
}

func TestRouteAndIngressRender(t *testing.T) {
	objs := render(t, "-f", valuesFile("minimal-values.yaml"),
		"--set", "openshiftRoutes.core.enabled=true", "--set", "openshiftRoutes.core.host=clearance.apps.example.test",
		"--set", "ingress.core.enabled=true", "--set", "ingress.core.host=clearance.example.test", "--set", "ingress.core.className=nginx", "--set", "ingress.core.tls.secretName=clearance-tls")
	r := find(objs, "Route", "t-clearance-core")
	if r == nil {
		t.Fatalf("no Route (have %v)", kinds(objs))
	}
	if get(r, "apiVersion") != "route.openshift.io/v1" || get(r, "spec", "host") != "clearance.apps.example.test" ||
		get(r, "spec", "tls", "termination") != "edge" || get(r, "spec", "tls", "insecureEdgeTerminationPolicy") != "Redirect" ||
		get(r, "spec", "to", "name") != "t-clearance-core" || get(r, "spec", "port", "targetPort") != "http" {
		t.Errorf("the Route is %v", r)
	}
	i := find(objs, "Ingress", "t-clearance-core")
	if i == nil {
		t.Fatalf("no Ingress (have %v)", kinds(objs))
	}
	if get(i, "apiVersion") != "networking.k8s.io/v1" || get(i, "spec", "ingressClassName") != "nginx" || get(i, "spec", "rules", 0, "host") != "clearance.example.test" ||
		get(i, "spec", "tls", 0, "secretName") != "clearance-tls" {
		t.Errorf("the Ingress is %v", i)
	}
	if find(objs, "HTTPRoute", "t-clearance-core") != nil {
		t.Error("an HTTPRoute rendered though httpRoutes.core is off: parentRefs must be required only when the HTTPRoute is on")
	}
	// the HTTPRoute alone still needs its parentRefs
	if out, err := helm(t, "-f", valuesFile("minimal-values.yaml"), "--set", "httpRoutes.core.enabled=true"); err == nil || !strings.Contains(out, "parentRefs is required") {
		t.Errorf("httpRoutes.core without parentRefs was not refused: %v %s", err, out)
	}
}

func TestRouteRefusals(t *testing.T) {
	base := []string{"-f", valuesFile("minimal-values.yaml"), "--set", "openshiftRoutes.core.enabled=true"}
	for name, c := range map[string]struct {
		set  []string
		want string
	}{
		"bad termination":  {[]string{"--set", "openshiftRoutes.core.tls.termination=passthrough"}, "termination"},
		"reencrypt no tls": {[]string{"--set", "openshiftRoutes.core.tls.termination=reencrypt"}, "needs tls.enabled"},
	} {
		out, err := helm(t, append(slices.Clone(base), c.set...)...)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: not refused with %q: %v %s", name, c.want, err, out)
		}
	}
}

func TestVerifyPageHasThreeExposureChoices(t *testing.T) {
	v := valuesFile("verify-values.yaml")
	// Route only: no parentRefs or hostnames needed, no HTTPRoute.
	objs := render(t, "-f", v, "--set", "verifyPage.httpRoute.enabled=false", "--set", "verifyPage.httpRoute.parentRefs=null", "--set", "verifyPage.httpRoute.hostnames=null",
		"--set", "verifyPage.openshiftRoute.enabled=true", "--set", "verifyPage.openshiftRoute.host=verify.apps.example.test")
	if find(objs, "HTTPRoute", "t-clearance-verify") != nil {
		t.Error("the HTTPRoute rendered with verifyPage.httpRoute.enabled=false")
	}
	r := find(objs, "Route", "t-clearance-verify")
	if r == nil || get(r, "spec", "path") != "/s/" || get(r, "spec", "port", "targetPort") != "verify" || get(r, "spec", "to", "name") != "t-clearance-core-verify" {
		t.Errorf("the verify Route is %v", r)
	}
	objs = render(t, "-f", v, "--set", "verifyPage.httpRoute.enabled=false", "--set", "verifyPage.ingress.enabled=true", "--set", "verifyPage.ingress.host=verify.example.test")
	if i := find(objs, "Ingress", "t-clearance-verify"); i == nil || get(i, "spec", "rules", 0, "http", "paths", 0, "path") != "/s/" {
		t.Errorf("the verify Ingress is %v", i)
	}
	// The default still renders the HTTPRoute.
	if find(render(t, "-f", v), "HTTPRoute", "t-clearance-verify") == nil {
		t.Error("the verify HTTPRoute is not rendered by default")
	}
	for name, c := range map[string]struct {
		set  []string
		want string
	}{
		"nothing exposes it":   {[]string{"--set", "verifyPage.httpRoute.enabled=false"}, "nothing would expose the page"},
		"route without host":   {[]string{"--set", "verifyPage.httpRoute.enabled=false", "--set", "verifyPage.openshiftRoute.enabled=true"}, "verifyPage.openshiftRoute.host is required"},
		"ingress without host": {[]string{"--set", "verifyPage.httpRoute.enabled=false", "--set", "verifyPage.ingress.enabled=true"}, "verifyPage.ingress.host is required"},
	} {
		out, err := helm(t, append([]string{"-f", v}, c.set...)...)
		if err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s: not refused with %q: %v %s", name, c.want, err, out)
		}
	}
}
