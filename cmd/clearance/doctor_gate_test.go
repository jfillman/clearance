package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/applypath"
)

type doctorRules struct{ rules map[string][]applypath.Rule }

func (d doctorRules) ProtectionRules(_ context.Context, repo, env string) ([]applypath.Rule, bool, error) {
	rs, ok := d.rules[repo+"@"+env]
	return rs, ok, nil
}

type doctorTrust map[string]string

func (d doctorTrust) TrustPolicy(_ context.Context, role string) (string, error) {
	if doc, ok := d[role]; ok {
		return doc, nil
	}
	return "", errors.New("NoSuchEntity")
}

const doctorProdTrust = `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
 "Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:example-org/deploy:environment:prod"}}}]}`

// doctorConfig is the Helm example's gate.yaml with applyPath set to path.
func doctorConfig(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "gates", "helm", "gate.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(raw), "applyPath: none", "applyPath: "+path, 1)
	if path == "" {
		s = strings.Replace(string(raw), "applyPath: none\n", "", 1)
	}
	p := filepath.Join(t.TempDir(), "gate.yaml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runDoctorGate(t *testing.T, deps doctorGateDeps, args ...string) (int, string) {
	t.Helper()
	if deps.env == nil {
		deps.env = func(string) string { return "" }
	}
	var o, e bytes.Buffer
	code := doctorGateWith(context.Background(), args, deps, &o, &e)
	return code, o.String() + e.String()
}

func TestDoctorGateApplyPath(t *testing.T) {
	rules := func() (applypath.RuleLister, string, error) {
		return doctorRules{rules: map[string][]applypath.Rule{
			"example-org/deploy@prod":    {{AppID: "4242", Enabled: true}},
			"example-org/deploy@staging": {},
		}}, "4242", nil
	}
	trust := func(context.Context, string) (applypath.TrustReader, error) {
		return doctorTrust{
			"arn:aws:iam::111122223333:role/deploy-prod": doctorProdTrust,
			"arn:aws:iam::111122223333:role/deploy-any":  strings.Replace(doctorProdTrust, "environment:prod", "ref:refs/heads/main", 1),
		}, nil
	}
	deps := doctorGateDeps{rules: rules, trust: trust}
	for _, c := range []struct {
		name, path string
		args       []string
		code       int
		want       string
	}{
		// Done when 1, from the operator's side: the environment has Clearance's rule.
		{"github-environment verified", "github-environment", []string{"--repo", "example-org/deploy", "--environment", "prod"}, 0,
			"github-environment example-org/deploy@prod: verified"},
		{"github-environment failed", "github-environment", []string{"--repo", "example-org/deploy", "--environment", "staging"}, 1,
			"github-environment example-org/deploy@staging: failed"},
		{"github-environment without an environment", "github-environment", []string{"--repo", "example-org/deploy"}, 0, ": claimed"},
		{"role-trust verified", "role-trust", []string{"--repo", "example-org/deploy", "--environment", "prod",
			"--role", "arn:aws:iam::111122223333:role/deploy-prod"}, 0, "arn:aws:iam::111122223333:role/deploy-prod: verified"},
		// Done when 3 (D-11 a): the role's trust does not name the environment.
		{"role-trust failed", "role-trust", []string{"--repo", "example-org/deploy", "--environment", "prod",
			"--role", "arn:aws:iam::111122223333:role/deploy-any"}, 1, "arn:aws:iam::111122223333:role/deploy-any: failed"},
		{"role-trust without a role", "role-trust", []string{"--repo", "example-org/deploy", "--environment", "prod"}, 0, "role-trust example-org/deploy@prod: claimed"},
		{"admission", "admission", nil, 0, "admission: claimed"},
		{"none", "none", nil, 0, "no apply path"},
		{"undeclared", "", nil, 0, "applyPath is not declared"},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, out := runDoctorGate(t, deps, append([]string{"--config", doctorConfig(t, c.path)}, c.args...)...)
			if code != c.code || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d (want %d)\n%s", code, c.code, out)
			}
		})
	}
	// No App configured: claimed, never verified.
	code, out := runDoctorGate(t, doctorGateDeps{}, "--config", doctorConfig(t, "github-environment"),
		"--repo", "example-org/deploy", "--environment", "prod")
	if code != 0 || !strings.Contains(out, ": claimed (no GitHub App") {
		t.Fatalf("no App: exit %d\n%s", code, out)
	}
	if code, _ := runDoctorGate(t, deps); code != 2 {
		t.Fatalf("no --config: exit %d", code)
	}
}
