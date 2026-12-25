// Package applypath is the apply path a gate declares (SDK-10, D-8, docs/cli-gate.md "The apply path") and the
// checks that show it: what forces every apply through the gate. A gate is only as strong as that path; a gate.yaml
// says which one it relies on with `applyPath:`, and Clearance shows whether it could see it hold.
//
// The core runs EnvironmentRule at registration on what it established itself (the caller's verified workflow
// token and its own GitHub App), so a record's status is never the gate's word about itself; `clearance doctor gate`
// runs the same checks, and TrustNamesEnvironment, on the operator's side. Both reach GitHub and AWS through the
// small interfaces here, so the checks are the same code and the tests use fakes.
package applypath

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// The values a gate may declare (schemas/gate.schema.json applyPath).
const (
	GitHubEnvironment = "github-environment" // a GitHub environment with Clearance's deployment protection rule
	RoleTrust         = "role-trust"         // an apply role whose trust names that environment
	Admission         = "admission"          // the target's admission control
	None              = "none"               // nothing forces applies through the gate
)

// Declared are the declarable values, in the schema's order.
var Declared = []string{GitHubEnvironment, RoleTrust, Admission, None}

// Valid says whether v is a declarable value.
func Valid(v string) bool { return slices.Contains(Declared, v) }

// Statuses of a check.
const (
	Verified = "verified" // Clearance saw the path hold
	Claimed  = "claimed"  // declared, and Clearance could not look
	Failed   = "failed"   // Clearance looked and the path does not hold
	NoPath   = "none"     // the gate declared none
)

// Result is one apply path as Clearance found it: what was declared, its status and why. Environment is the GitHub
// environment the check read, when it read one.
type Result struct {
	Declared    string `json:"declared"`
	Status      string `json:"status"`
	Environment string `json:"environment,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// Rule is one custom deployment protection rule on a GitHub environment, as GitHub lists it.
type Rule struct {
	AppID   string // the rule's App's id
	AppSlug string
	Enabled bool
}

// RuleLister reads an environment's custom deployment protection rules (the GitHub App, internal/githubapp).
// found is false when GitHub says the repository or the environment does not exist (or the App cannot see it).
type RuleLister interface {
	ProtectionRules(ctx context.Context, repo, environment string) (rules []Rule, found bool, err error)
}

// EnvironmentRule checks the github-environment path: environment, in repo, has an enabled protection rule of the
// App appID. A lister that cannot answer (nil, or an error) leaves the path claimed; an answer without the rule fails it.
func EnvironmentRule(ctx context.Context, l RuleLister, appID, repo, environment string) Result {
	r := Result{Declared: GitHubEnvironment, Environment: environment}
	switch {
	case environment == "":
		r.Status, r.Detail = Failed, "the job did not run in a GitHub environment"
		return r
	case l == nil || appID == "":
		r.Status, r.Detail = Claimed, "no GitHub App is configured to read the environment's protection rules"
		return r
	}
	rules, found, err := l.ProtectionRules(ctx, repo, environment)
	if err != nil {
		r.Status, r.Detail = Claimed, "the environment's protection rules could not be read: "+short(err.Error())
		return r
	}
	if !found {
		r.Status, r.Detail = Failed, fmt.Sprintf("environment %s is not in %s, or the App cannot see it", environment, repo)
		return r
	}
	for _, x := range rules {
		if x.AppID == appID {
			if x.Enabled {
				r.Status, r.Detail = Verified, fmt.Sprintf("environment %s in %s has Clearance's deployment protection rule", environment, repo)
				return r
			}
			r.Status, r.Detail = Failed, fmt.Sprintf("Clearance's deployment protection rule on environment %s in %s is disabled", environment, repo)
			return r
		}
	}
	r.Status, r.Detail = Failed, fmt.Sprintf("environment %s in %s has no Clearance deployment protection rule", environment, repo)
	return r
}

func short(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

// GitHubOIDCHost is the issuer host of GitHub Actions' workflow tokens, as an IAM OIDC provider and its condition
// keys name it.
const GitHubOIDCHost = "token.actions.githubusercontent.com"

// TrustNamesEnvironment checks the role-trust path on an IAM role's trust policy (a JSON document, or the
// URL-encoded form GetRole returns): every Allow statement that lets GitHub's OIDC provider assume the role must pin
// the token's sub to repo's environment, "repo:<repo>:environment:<environment>", with StringEquals, or StringLike
// whose patterns match nothing else. Both are compared with case, as IAM does, so repo is written as GitHub writes it.
// Wildcard actions count as the actions they match, and an Allow that lets a wildcard principal (or a NotPrincipal)
// assume the role fails, whatever its conditions. A policy with no such statement fails too: GitHub's workflows cannot assume it,
// so it is not the apply role of a gate in GitHub Actions. Either is Failed. Any other named principal that an Allow lets
// assume the role (an account, a role, another provider, an AWS service) can apply without the gate: it is often meant,
// a break-glass role, so the path is Claimed and why names each one. A Deny is not weighed. Verified is left for a policy
// under which nobody but that environment can assume the role. A policy that does not parse is an error.
func TrustNamesEnvironment(policy, repo, environment string) (status, why string, err error) {
	doc := strings.TrimSpace(policy)
	if strings.HasPrefix(doc, "%7B") || strings.HasPrefix(doc, "%7b") {
		if doc, err = url.QueryUnescape(doc); err != nil {
			return "", "", fmt.Errorf("the trust policy is not URL-encoded JSON: %w", err)
		}
	}
	var p struct {
		Statement json.RawMessage
	}
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		return "", "", fmt.Errorf("the trust policy is not JSON: %w", err)
	}
	stmts, err := statements(p.Statement)
	if err != nil {
		return "", "", err
	}
	if repo == "" || environment == "" {
		return "", "", errors.New("a repository and an environment are needed to read the trust")
	}
	want := "repo:" + repo + ":environment:" + environment
	github := 0
	var others []string
	for i, s := range stmts {
		if s.Effect != "Allow" {
			continue
		}
		if slices.ContainsFunc(assumeActions, s.allows) {
			if s.anyPrincipal() {
				return Failed, fmt.Sprintf("statement %s lets a wildcard principal assume the role", s.name(i)), nil
			}
			others = append(others, s.otherPrincipals()...)
		}
		if !s.federatedGitHub() || !s.allows("sts:AssumeRoleWithWebIdentity") {
			continue
		}
		github++
		name := s.name(i)
		subs, op := s.subjects()
		if len(subs) == 0 {
			return Failed, fmt.Sprintf("statement %s lets any GitHub workflow assume the role: no condition on %s:sub", name, GitHubOIDCHost), nil
		}
		for _, v := range subs {
			if !subjectOnly(op, v, want) {
				return Failed, fmt.Sprintf("statement %s admits sub %q, which is not %s", name, v, want), nil
			}
		}
	}
	if github == 0 {
		return Failed, fmt.Sprintf("no statement lets a GitHub workflow (%s) assume the role", GitHubOIDCHost), nil
	}
	if len(others) > 0 {
		slices.Sort(others)
		return Claimed, fmt.Sprintf("%s is the only GitHub workflow that may assume the role, but the trust also names %s, which can apply without the gate",
			want, strings.Join(slices.Compact(others), ", ")), nil
	}
	return Verified, fmt.Sprintf("only %s may assume the role", want), nil
}

type statement struct {
	Sid          string
	Effect       string
	Principal    json.RawMessage
	NotPrincipal json.RawMessage
	Action       json.RawMessage
	NotAction    json.RawMessage
	Condition    map[string]map[string]json.RawMessage
}

func statements(raw json.RawMessage) ([]statement, error) {
	if len(raw) == 0 {
		return nil, errors.New("the trust policy has no Statement")
	}
	var list []statement
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("the trust policy's Statement: %w", err)
		}
		return list, nil
	}
	var one statement
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, fmt.Errorf("the trust policy's Statement: %w", err)
	}
	return []statement{one}, nil
}

// strOrList is IAM's "a string or a list of strings".
func strOrList(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}
	}
	var l []string
	if json.Unmarshal(raw, &l) == nil {
		return l
	}
	return nil
}

func (s statement) name(i int) string {
	if s.Sid != "" {
		return s.Sid
	}
	return fmt.Sprintf("#%d", i+1)
}

func (s statement) federatedGitHub() bool {
	var p map[string]json.RawMessage
	if json.Unmarshal(s.Principal, &p) != nil {
		return false
	}
	return slices.ContainsFunc(strOrList(p["Federated"]), isGitHubProvider)
}

func isGitHubProvider(v string) bool {
	return v == GitHubOIDCHost || strings.HasSuffix(v, ":oidc-provider/"+GitHubOIDCHost)
}

// otherPrincipals are the statement's named principals but GitHub's OIDC provider.
func (s statement) otherPrincipals() []string {
	var p map[string]json.RawMessage
	if json.Unmarshal(s.Principal, &p) != nil {
		return nil // anyPrincipal reads it as open
	}
	var out []string
	for kind, raw := range p {
		for _, v := range strOrList(raw) {
			if kind != "Federated" || !isGitHubProvider(v) {
				out = append(out, v)
			}
		}
	}
	return out
}

// assumeActions are the actions that assume a role.
var assumeActions = []string{"sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML"}

// anyPrincipal says whether the statement's principal is open: "*", a value with a wildcard, NotPrincipal, or a
// principal this reader does not understand.
func (s statement) anyPrincipal() bool {
	var p map[string]json.RawMessage
	if len(s.NotPrincipal) > 0 || json.Unmarshal(s.Principal, &p) != nil {
		return true
	}
	for _, raw := range p {
		vals := strOrList(raw)
		if vals == nil || slices.ContainsFunc(vals, func(v string) bool { return strings.ContainsAny(v, "*?") }) {
			return true
		}
	}
	return false
}

// allows says whether the statement covers action: an Action that matches it, or a NotAction that does not. IAM's
// wildcards (* and ?) match, and actions are compared without case.
func (s statement) allows(action string) bool {
	matches := func(pattern string) bool { return wildcard(strings.ToLower(pattern), strings.ToLower(action)) }
	if len(s.NotAction) > 0 {
		return !slices.ContainsFunc(strOrList(s.NotAction), matches)
	}
	return slices.ContainsFunc(strOrList(s.Action), matches)
}

// wildcard matches an IAM pattern: * is any run of characters, ? any one.
func wildcard(pattern, v string) bool {
	if pattern == "" {
		return v == ""
	}
	switch pattern[0] {
	case '*':
		return wildcard(pattern[1:], v) || (v != "" && wildcard(pattern, v[1:]))
	case '?':
		return v != "" && wildcard(pattern[1:], v[1:])
	}
	return v != "" && v[0] == pattern[0] && wildcard(pattern[1:], v[1:])
}

// subjects are the sub values the statement's conditions allow, and their operator ("StringEquals" or
// "StringLike"). Any other operator on sub (or none) leaves the list empty, which reads as "any sub".
func (s statement) subjects() ([]string, string) {
	key := GitHubOIDCHost + ":sub"
	for _, op := range []string{"StringEquals", "StringLike"} {
		for k, v := range s.Condition[op] {
			if strings.EqualFold(k, key) {
				return strOrList(v), op
			}
		}
	}
	return nil, ""
}

// subjectOnly says whether the condition value v (under op) admits want and nothing else: equal, or a StringLike
// pattern with no wildcard that is want. IAM compares both with case.
func subjectOnly(op, v, want string) bool {
	if op == "StringLike" && strings.ContainsAny(v, "*?") {
		return false
	}
	return v == want
}

// TrustReader reads an IAM role's trust policy (the doctor's AWS reader, internal/applypath/awsiam).
type TrustReader interface {
	TrustPolicy(ctx context.Context, roleARN string) (string, error)
}

// RoleTrustCheck checks the role-trust path: roleARN's trust policy lets only repo's environment assume it
// (TrustNamesEnvironment). A reader that cannot answer (nil, or an error) leaves the path claimed.
func RoleTrustCheck(ctx context.Context, r TrustReader, roleARN, repo, environment string) Result {
	res := Result{Declared: RoleTrust, Environment: environment}
	switch {
	case roleARN == "":
		res.Status, res.Detail = Claimed, "no apply role was named, so its trust was not read"
		return res
	case r == nil:
		res.Status, res.Detail = Claimed, "no AWS credentials to read the role's trust"
		return res
	case repo == "" || environment == "":
		res.Status, res.Detail = Claimed, "a repository and an environment are needed to read the role's trust"
		return res
	}
	doc, err := r.TrustPolicy(ctx, roleARN)
	if err != nil {
		res.Status, res.Detail = Claimed, "the role's trust could not be read: "+short(err.Error())
		return res
	}
	res.Status, res.Detail, err = TrustNamesEnvironment(doc, repo, environment)
	if err != nil {
		res.Status, res.Detail = Failed, err.Error()
	}
	return res
}
