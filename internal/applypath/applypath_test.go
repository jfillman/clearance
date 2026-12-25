package applypath

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
)

type fakeRules struct {
	rules []Rule
	found bool
	err   error
	asked []string
}

func (f *fakeRules) ProtectionRules(_ context.Context, repo, env string) ([]Rule, bool, error) {
	f.asked = append(f.asked, repo+"@"+env)
	return f.rules, f.found, f.err
}

func TestApplyPathEnvironmentRule(t *testing.T) {
	ctx := context.Background()
	ours := Rule{AppID: "101", AppSlug: "clearance", Enabled: true}
	other := Rule{AppID: "7", AppSlug: "someone-else", Enabled: true}
	for _, c := range []struct {
		name   string
		l      RuleLister
		appID  string
		env    string
		status string
	}{
		{"the App's enabled rule", &fakeRules{rules: []Rule{other, ours}, found: true}, "101", "prod", Verified},
		{"only another App's rule", &fakeRules{rules: []Rule{other}, found: true}, "101", "prod", Failed},
		{"no rules", &fakeRules{found: true}, "101", "prod", Failed},
		{"the rule is disabled", &fakeRules{rules: []Rule{{AppID: "101", Enabled: false}}, found: true}, "101", "prod", Failed},
		{"no such environment", &fakeRules{found: false}, "101", "prod", Failed},
		{"GitHub errs", &fakeRules{err: errors.New("502")}, "101", "prod", Claimed},
		{"no App", nil, "", "prod", Claimed},
		{"no environment in the token", &fakeRules{rules: []Rule{ours}, found: true}, "101", "", Failed},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := EnvironmentRule(ctx, c.l, c.appID, "example-org/deploy", c.env)
			if r.Status != c.status || r.Declared != GitHubEnvironment || r.Detail == "" {
				t.Fatalf("got %+v, want status %s", r, c.status)
			}
		})
	}
}

const trustOK = `{"Version":"2012-10-17","Statement":[{"Sid":"GitHubProd","Effect":"Allow",
 "Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
 "Action":"sts:AssumeRoleWithWebIdentity",
 "Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com",
   "token.actions.githubusercontent.com:sub":"repo:example-org/deploy:environment:prod"}}}]}`

// beside is trustOK with a second Allow statement after the pinned one.
func beside(fields string) string {
	return strings.TrimSuffix(trustOK, "]}") + `,{"Effect":"Allow",` + fields + `}]}`
}

func TestApplyPathTrustNamesEnvironment(t *testing.T) {
	for _, c := range []struct {
		name, policy string
		status       string
		why          string
	}{
		{"pinned to the environment", trustOK, Verified, ""},
		{"URL-encoded as GetRole returns it", url.QueryEscape(trustOK), Verified, ""},
		{"any ref of the repository", strings.Replace(trustOK, `"StringEquals"`, `"StringLike"`, 1) + "",
			Verified, ""}, // StringLike with no wildcard is still exact
		{"a wildcard sub", strings.Replace(strings.Replace(trustOK, `"StringEquals"`, `"StringLike"`, 1),
			"environment:prod", "*", 1), Failed, "admits sub"},
		{"a branch, not the environment", strings.Replace(trustOK, "environment:prod", "ref:refs/heads/main", 1), Failed, "admits sub"},
		{"another environment", strings.Replace(trustOK, "environment:prod", "environment:staging", 1), Failed, "admits sub"},
		{"two subs, one outside", strings.Replace(trustOK, `"repo:example-org/deploy:environment:prod"`,
			`["repo:example-org/deploy:environment:prod","repo:example-org/deploy:pull_request"]`, 1), Failed, "admits sub"},
		{"no sub condition", strings.Replace(trustOK, `,
   "token.actions.githubusercontent.com:sub":"repo:example-org/deploy:environment:prod"`, "", 1), Failed, "any GitHub workflow"},
		{"the sub in another case", strings.Replace(trustOK, "example-org/deploy", "Example-Org/deploy", 1), Failed, "admits sub"},
		{"a wildcard action, pinned", strings.Replace(trustOK, `"sts:AssumeRoleWithWebIdentity"`, `"sts:Assume*"`, 1), Verified, ""},
		{"beside it, a wildcard action with no sub", beside(`"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWith*"`), Failed, "any GitHub workflow"},
		{"beside it, a one-character wildcard", beside(`"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":["sts:TagSession","sts:AssumeRoleWithWebIdentit?"]`), Failed, "any GitHub workflow"},
		{"beside it, a NotAction", beside(`"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"NotAction":"sts:TagSession"`), Failed, "any GitHub workflow"},
		{"beside it, any principal", beside(`"Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"`), Failed, "wildcard principal"},
		{"beside it, any AWS principal", beside(`"Principal":{"AWS":"*"},"Action":"sts:AssumeRole"`), Failed, "wildcard principal"},
		{"beside it, any provider", beside(`"Principal":{"Federated":["*"]},"Action":"*"`), Failed, "wildcard principal"},
		{"beside it, a NotPrincipal", beside(`"NotPrincipal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"`), Failed, "wildcard principal"},
		{"beside it, a wildcard principal that may only tag", beside(`"Principal":"*","Action":"sts:TagSession"`), Verified, ""},
		{"beside it, a named account", beside(`"Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"`), Claimed, "arn:aws:iam::111122223333:root"},
		{"beside it, a named role", beside(`"Principal":{"AWS":"arn:aws:iam::111122223333:role/break-glass"},"Action":"sts:AssumeRole"`), Claimed, "arn:aws:iam::111122223333:role/break-glass"},
		{"beside it, a second OIDC provider", beside(`"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/oidc.example.com"},"Action":"sts:AssumeRoleWithWebIdentity"`), Claimed, "oidc-provider/oidc.example.com"},
		{"beside it, several: each is named once", beside(`"Principal":{"AWS":["arn:aws:iam::111122223333:role/b","arn:aws:iam::111122223333:role/a","arn:aws:iam::111122223333:role/b"],"Service":"ec2.amazonaws.com"},"Action":"sts:*"`),
			Claimed, "also names arn:aws:iam::111122223333:role/a, arn:aws:iam::111122223333:role/b, ec2.amazonaws.com, which"},
		{"beside it, a named role that may only tag", beside(`"Principal":{"AWS":"arn:aws:iam::111122223333:role/tagger"},"Action":"sts:TagSession"`), Verified, ""},
		{"beside it, a Deny that names a role", strings.Replace(beside(`"Principal":{"AWS":"arn:aws:iam::111122223333:role/old"},"Action":"sts:AssumeRole"`), `{"Effect":"Allow","Principal":{"AWS"`, `{"Effect":"Deny","Principal":{"AWS"`, 1), Verified, ""},
		{"a named account beside a sub that is not the environment", strings.Replace(beside(`"Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"`), "environment:prod", "pull_request", 1), Failed, "admits sub"},
		{"no GitHub statement", `{"Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}}`,
			Failed, "no statement"},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, why, err := TrustNamesEnvironment(c.policy, "example-org/deploy", "prod")
			if err != nil {
				t.Fatal(err)
			}
			if status != c.status || (c.why != "" && !strings.Contains(why, c.why)) {
				t.Fatalf("%s %q, want %s ~%q", status, why, c.status, c.why)
			}
		})
	}
	// The repository is written as GitHub writes it: a mixed-case one is not lowered.
	mixed := strings.Replace(trustOK, "example-org/deploy", "Example-Org/Deploy", 1)
	if status, why, err := TrustNamesEnvironment(mixed, "Example-Org/Deploy", "prod"); err != nil || status != Verified {
		t.Fatal(status, why, err)
	}
	if _, _, err := TrustNamesEnvironment("not json", "example-org/deploy", "prod"); err == nil {
		t.Fatal("a policy that does not parse is an error")
	}
}
