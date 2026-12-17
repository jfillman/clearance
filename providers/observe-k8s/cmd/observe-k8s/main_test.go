package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/observe/pipeline"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/vocab"
)

// `policy render` output passes `policy check`; a policy that records a Secret body fails it, with a non-nil error (the
// exit status the build and the operator rely on).
func TestPolicyRenderThenCheck(t *testing.T) {
	var out bytes.Buffer
	if err := policy([]string{"render", "--namespaces", "shop,payments"}, &out); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	if err := os.WriteFile(good, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var res bytes.Buffer
	if err := policy([]string{"check", good}, &res); err != nil || !strings.Contains(res.String(), "never records a Secret body") {
		t.Fatalf("%v %s", err, res.String())
	}
	bad := filepath.Join(dir, "bad.yaml")
	os.WriteFile(bad, []byte("apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n  - level: RequestResponse\n"), 0o600)
	res.Reset()
	if err := policy([]string{"check", bad}, &res); err == nil || !strings.Contains(res.String(), "FAIL") {
		t.Fatalf("a policy that records everything passed: %v %s", err, res.String())
	}
	if err := policy([]string{"render", "--namespaces", "bad name"}, &out); err == nil {
		t.Fatal("a bad namespace was rendered")
	}
}

// `policy check --namespaces` fails on a namespace the policy records without its content and names it; a list that names
// nothing, or a flag after the file (which would not be read), is an error and not a pass.
func TestPolicyCheckNamespaces(t *testing.T) {
	var out bytes.Buffer
	if err := policy([]string{"render", "--namespaces", "shop,argocd"}, &out); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(file, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args    []string
		ok      bool
		printed string
	}{
		{[]string{"--namespaces", "shop,argocd", file}, true, "ok: " + file + " records writes with their content in: shop, argocd\n"},
		{[]string{"--namespaces", "shop,payments,argocd", file}, false, "FAIL: writes in namespace payments are recorded without their content (below Request)\n"},
		{[]string{"--namespaces", "", file}, false, ""},
		{[]string{file, "--namespaces", "payments"}, false, ""},
	} {
		var res bytes.Buffer
		err := policy(append([]string{"check"}, c.args...), &res)
		if (err == nil) != c.ok || !strings.Contains(res.String(), c.printed) {
			t.Errorf("%v: %v\n%s", c.args, err, res.String())
		}
		if c.printed != "" && !c.ok && (!strings.Contains(err.Error(), "payments") || strings.Contains(res.String(), "namespace shop")) {
			t.Errorf("%v: only payments is missing: %v\n%s", c.args, err, res.String())
		}
	}
}

// `normalize` turns a recorded export into what `clearance observe replay` reads, and the result runs.
func TestNormalizeProducesReplayInput(t *testing.T) {
	var out bytes.Buffer
	if err := normalize([]string{"--source", "eks", "--scope", "prod-1", "../../../../internal/providers/observe-k8s/readers/testdata/eks.jsonl"}, &out); err != nil {
		t.Fatal(err)
	}
	rs, err := pipeline.Default()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := pipeline.Replay(&out, pipeline.New(rs, nil, vocab.Default()))
	if err != nil || len(rep.Assessments) != 3 {
		t.Fatalf("%v %v", err, rep)
	}
	if err := normalize([]string{"--source", "nope", "x"}, &out); err == nil {
		t.Fatal("an unknown source")
	}
}

func TestParseWatches(t *testing.T) {
	ws, err := parseWatches("v1/configmaps=ConfigMap;rbac.authorization.k8s.io/v1/clusterroles=ClusterRole,cluster;")
	if err != nil || len(ws) != 2 || ws[1].Namespaced {
		t.Fatalf("%+v %v", ws, err)
	}
	if _, err := parseWatches("v1/secrets=Secret"); err == nil {
		t.Fatal("watching Secrets must be refused")
	}
}

// OS-10: the Applications' namespace is the application controller's, read from the rule set the chart generates from
// argocd.applicationControllerServiceAccount; nothing but upstream Argo CD's own default is spelled here.
func TestArgoNamespaceIsTheControllersFromTheRuleSet(t *testing.T) {
	for name, c := range map[string]struct {
		subjects []string
		want     string
	}{
		"upstream":        {[]string{"system:serviceaccount:argocd:argocd-application-controller"}, "argocd"},
		"another":         {[]string{"system:serviceaccount:openshift-gitops:openshift-gitops-argocd-application-controller"}, "openshift-gitops"},
		"first that fits": {[]string{"oidc:someone", "system:serviceaccount:argo-two:ctl"}, "argo-two"},
		"none":            {nil, defaultArgoNamespace},
		"malformed":       {[]string{"system:serviceaccount:only-ns", "system:serviceaccount::x"}, defaultArgoNamespace},
	} {
		if got := argoNamespace(c.subjects); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestArgoNamespaceOfTheDefaultRuleSet(t *testing.T) {
	rs, err := pipeline.Default()
	if err != nil {
		t.Fatal(err)
	}
	if got := argoNamespace(rs.ArgoControllerSubjects()); got != "argocd" {
		t.Errorf("%q", got)
	}
}

// --grant-api defaults to the legacy group the chart's productDomain-less render passes, with no CLEARANCE_GRANT_API set.
func TestGrantAPIDefaultIsTheLegacyGroup(t *testing.T) {
	if got := agent.DefaultGrantAPI.Group + "/" + agent.DefaultGrantAPI.Version; got != "clearance.hangar.io/v1" {
		t.Errorf("default grant api %q", got)
	}
}
