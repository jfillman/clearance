package charttest

import (
	"fmt"
	"strings"
	"testing"
)

// oidc.caConfigMap mounts the identity provider's CA in every container that gets the setting, and in the four that call the
// provider; beside the CA of the core and the api, not in its place.
func TestOIDCCAIsMountedWhereTheIssuerIsCalled(t *testing.T) {
	args := webTLSArgs("--set", "oidc.issuer=https://i", "--set", "oidc.audience=a", "--set", "oidc.allowedUsers[0]=*@x",
		"--set", "web.tls.caConfigMap=core-ca", "--set", "oidc.caConfigMap=idp-ca", "--set", "oidc.caKey=root.pem")
	objs := render(t, args...)
	slack := render(t, "-f", valuesFile("slack-values.yaml"), "--set", "oidc.caConfigMap=idp-ca", "--set", "oidc.caKey=root.pem")
	seen := map[string]bool{}
	for _, o := range append(objs, slack...) {
		if o["kind"] != "Deployment" {
			continue
		}
		c := container(t, o)
		file, mounted := env(c)["CLEARANCE_OIDC_CA_FILE"], strings.Contains(fmt.Sprint(c["volumeMounts"]), "clearance-oidc-ca")
		volumes := fmt.Sprint(get(o, "spec", "template", "spec", "volumes"))
		if (file != "") != mounted || mounted != strings.Contains(volumes, "clearance-oidc-ca") {
			t.Errorf("%v: file %q, mounted %v, volumes %s", get(o, "metadata", "name"), file, mounted, volumes)
		}
		if file == "" {
			continue
		}
		seen[fmt.Sprint(get(o, "metadata", "labels", "app.kubernetes.io/component"))] = true
		if file != "/etc/clearance-oidc-ca/root.pem" || !strings.Contains(volumes, "idp-ca") {
			t.Errorf("%v: %q %s", get(o, "metadata", "name"), file, volumes)
		}
	}
	for _, c := range []string{"core", "api", "web", "slack"} {
		if !seen[c] {
			t.Errorf("%s calls the issuer and does not get its CA", c)
		}
	}
	if e := env(container(t, find(objs, "Deployment", "t-clearance-web"))); e["CLEARANCE_CA_FILE"] != "/etc/clearance-ca/ca.crt" {
		t.Errorf("the web UI's CA of the core and the api: %q", e["CLEARANCE_CA_FILE"])
	}
	if out, err := helm(t, webTLSArgs("--set", "oidc.issuer=", "--set", "oidc.audience=", "--set", "oidc.caConfigMap=idp-ca")...); err == nil || !strings.Contains(out, "oidc.caConfigMap needs oidc.issuer") {
		t.Errorf("want a refusal without an issuer; got err=%v", err)
	}
}

// oidcCAEnv is the variable a Deployment gets with an identity provider behind a private CA, which the coverage tests look for.
func oidcCAEnv(t *testing.T, deployment string) map[string]bool {
	t.Helper()
	objs := render(t, "-f", valuesFile("full-values.yaml"), "--set", "oidc.caConfigMap=idp-ca")
	return map[string]bool{"CLEARANCE_OIDC_CA_FILE": env(container(t, find(objs, "Deployment", deployment)))["CLEARANCE_OIDC_CA_FILE"] != ""}
}
