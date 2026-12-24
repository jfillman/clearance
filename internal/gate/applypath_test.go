package gate_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/applypath"
	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/gate"
)

// SDK-10: the apply path a registration declares, what the core finds of it, and the targets that require it.

type envRules struct {
	rules map[string][]applypath.Rule // "repo@env" -> rules; a missing key is a missing environment
	err   error
	asked int
}

func (e *envRules) ProtectionRules(_ context.Context, repo, env string) ([]applypath.Rule, bool, error) {
	e.asked++
	if e.err != nil {
		return nil, false, e.err
	}
	rs, ok := e.rules[repo+"@"+env]
	return rs, ok, nil
}

const apRepo = "example-org/deploy-scratch"

func apGate(t *testing.T, require ...string) (*fixture, *envRules) {
	t.Helper()
	f := newGate(t)
	f.svc.Config.Verifiers = append(f.svc.Config.Verifiers, "github:repo:example-org/*")
	f.svc.Config.RequireVerifiedApplyPath = require
	rules := &envRules{rules: map[string][]applypath.Rule{
		apRepo + "@prod":    {{AppID: "4242", AppSlug: "clearance", Enabled: true}},
		apRepo + "@staging": {{AppID: "9", AppSlug: "someone-else", Enabled: true}},
	}}
	f.svc.ApplyPathRules, f.svc.ApplyPathAppID = rules, "4242"
	return f, rules
}

func workflow(env string) authn.Principal {
	claims := map[string]any{"repository": apRepo}
	id := "github:repo:" + apRepo + ":ref:refs/heads/main"
	if env != "" {
		claims["environment"] = env
		id = "github:repo:" + apRepo + ":environment:" + env
	}
	return authn.Principal{ID: id, Kind: authn.KindGitHubActions, Claims: claims}
}

func apChange(applyPath string, over map[string]any) map[string]any {
	b := map[string]any{"app": "deploy-scratch", "repo": apRepo, "objects": secret}
	if applyPath != "" {
		b["applyPath"] = applyPath
	}
	for k, v := range over {
		b[k] = v
	}
	return change(b)
}

func applyPathOf(t *testing.T, f *fixture, tool string) map[string]any {
	t.Helper()
	rs := f.records(t, tool)
	if len(rs) == 0 {
		t.Fatalf("no %s record", tool)
	}
	r := rs[len(rs)-1]
	if err := evidenceSchema(t).Validate(jsonRoundTrip(t, r)); err != nil {
		t.Fatalf("the %s record is not an evidence record: %v", tool, err)
	}
	ap, _ := r["apply_path"].(map[string]any)
	if ap != nil {
		// A-129 b: the field is claimed for now, so it is never in the record's verified list.
		ver, _ := r["verified"].([]any)
		for _, v := range ver {
			if v == "apply_path" {
				t.Fatalf("apply_path is listed verified on %s: %v", tool, ver)
			}
		}
		if ap["status"] == applypath.Verified {
			t.Fatalf("the %s record says verified: %v", tool, ap)
		}
	}
	return ap
}

func jsonRoundTrip(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Done when 1 (as A-129 b decided): a gate declaring github-environment, run in an environment with Clearance's
// protection rule, is read by the core and recorded claimed, the detail saying the core saw the rule; a later card
// records it verified.
func TestApplyPathGitHubEnvironmentSeenByTheCoreIsRecordedClaimed(t *testing.T) {
	f, rules := apGate(t)
	c := f.registerBy(t, workflow("prod"), apChange(applypath.GitHubEnvironment, nil))
	if c.ApplyPath == nil || c.ApplyPath.Status != applypath.Claimed || c.ApplyPath.Environment != "prod" ||
		!strings.Contains(c.ApplyPath.Detail, "has Clearance's deployment protection rule") ||
		!strings.Contains(c.ApplyPath.Detail, "recorded as claimed") {
		t.Fatalf("view %+v", c.ApplyPath)
	}
	ap := applyPathOf(t, f, "deploy.request")
	if ap["declared"] != applypath.GitHubEnvironment || ap["status"] != applypath.Claimed || ap["environment"] != "prod" {
		t.Fatalf("record %v", ap)
	}
	if rules.asked != 1 {
		t.Fatalf("GitHub asked %d times", rules.asked)
	}
	if got := f.get(t, c.ID).ApplyPath; got == nil || got.Status != applypath.Claimed {
		t.Fatalf("stored %+v", got)
	}
}

func TestApplyPathStatusesTheCoreRecords(t *testing.T) {
	for _, c := range []struct {
		name     string
		p        authn.Principal
		declared string
		err      error
		status   string
	}{
		{"another App's rule only", workflow("staging"), applypath.GitHubEnvironment, nil, applypath.Failed},
		{"an environment that is not there", workflow("qa"), applypath.GitHubEnvironment, nil, applypath.Failed},
		{"a job outside any environment", workflow(""), applypath.GitHubEnvironment, nil, applypath.Failed},
		{"GitHub unreachable", workflow("prod"), applypath.GitHubEnvironment, errors.New("timeout"), applypath.Claimed},
		{"a caller that is not a workflow", principals["ci"], applypath.GitHubEnvironment, nil, applypath.Claimed},
		{"role-trust", workflow("prod"), applypath.RoleTrust, nil, applypath.Claimed},
		{"admission", workflow("prod"), applypath.Admission, nil, applypath.Claimed},
		{"none", workflow("prod"), applypath.None, nil, applypath.NoPath},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, rules := apGate(t)
			rules.err = c.err
			body := apChange(c.declared, nil)
			if c.p.Kind != authn.KindGitHubActions {
				body = apChange(c.declared, map[string]any{"app": "gate-api", "repo": "jfillman/gitops-gate-api"})
			}
			got := f.registerBy(t, c.p, body)
			if got.ApplyPath == nil || got.ApplyPath.Declared != c.declared || got.ApplyPath.Status != c.status || got.ApplyPath.Detail == "" {
				t.Fatalf("%+v", got.ApplyPath)
			}
			if ap := applyPathOf(t, f, "deploy.request"); ap["status"] != c.status {
				t.Fatalf("record %v", ap)
			}
		})
	}
}

func TestApplyPathUndeclaredRecordsNothing(t *testing.T) {
	f, rules := apGate(t)
	c := f.registerBy(t, workflow("prod"), apChange("", nil))
	if c.ApplyPath != nil || applyPathOf(t, f, "deploy.request") != nil || rules.asked != 0 {
		t.Fatalf("undeclared: view %+v, GitHub asked %d", c.ApplyPath, rules.asked)
	}
}

func TestApplyPathAValueOutsideTheEnumIsRefused(t *testing.T) {
	var bc *gate.BadChange
	if _, err := gate.ParseRequest(apChange("hope", nil)); !errors.As(err, &bc) {
		t.Fatal(err)
	}
}

// Done when 2 (negative): where the target requires a verified apply path, a tier 2+ registration that does not show
// one is refused DG-APPLY-PATH and nothing is written. Since the core records every apply path claimed for now
// (A-129 b), that includes a github-environment path whose rule the core saw; below tier 2 nothing is required.
func TestApplyPathRequiredAtTier2AndAbove(t *testing.T) {
	f, _ := apGate(t, "*/prod")
	for _, c := range []struct {
		name     string
		p        authn.Principal
		declared string
	}{
		{"none", workflow("prod"), applypath.None},
		{"not declared", workflow("prod"), ""},
		{"claimed", workflow("prod"), applypath.RoleTrust},
		{"failed", workflow("staging"), applypath.GitHubEnvironment},
		{"seen by the core, recorded claimed", workflow("prod"), applypath.GitHubEnvironment},
	} {
		before := len(f.records(t, ""))
		_, err := f.svc.Register(f.ctx, c.p, apChange(c.declared, nil))
		if r, s := ruleOf(err); r != "DG-APPLY-PATH" || s != 403 {
			t.Fatalf("%s: %v", c.name, err)
		}
		if after := len(f.records(t, "")); after != before {
			t.Fatalf("%s: a refused registration wrote %d records", c.name, after-before)
		}
	}
	// Off the list, the same registration holds at tier 2+ with its path recorded claimed.
	off, _ := apGate(t)
	c := off.registerBy(t, workflow("prod"), apChange(applypath.GitHubEnvironment, nil))
	if c.Tier < gate.RequireApplyPathTier || c.State != "holding" || c.ApplyPath.Status != applypath.Claimed {
		t.Fatalf("not required: tier %d %s %+v", c.Tier, c.State, c.ApplyPath)
	}
	// Tier 1 (a docs-only change): nothing is required.
	low := f.registerBy(t, workflow("prod"), apChange(applypath.None, map[string]any{"objects": []any{}, "head": "0000000000000000000000000000000000000abc"}))
	if low.Tier >= gate.RequireApplyPathTier {
		t.Fatalf("the low-tier fixture is tier %d", low.Tier)
	}
	// Another target is not required.
	g, _ := apGate(t, "*/staging")
	if c := g.registerBy(t, workflow("prod"), apChange(applypath.None, nil)); c.ApplyPath.Status != applypath.NoPath {
		t.Fatalf("%+v", c.ApplyPath)
	}
	// A kind-qualified entry names only that kind.
	h, _ := apGate(t, "com.example.*:*/prod")
	if c := h.registerBy(t, workflow("prod"), apChange(applypath.None, nil)); c.ApplyPath.Status != applypath.NoPath {
		t.Fatalf("%+v", c.ApplyPath)
	}
}

func TestApplyPathRecordOnlyIsNeverRefused(t *testing.T) {
	f, _ := apGate(t, "*/prod")
	c := f.registerBy(t, workflow("prod"), apChange(applypath.None, map[string]any{"enforcement": "record-only"}))
	if c.ApplyPath == nil || c.ApplyPath.Status != applypath.NoPath {
		t.Fatalf("%+v", c.ApplyPath)
	}
	if ap := applyPathOf(t, f, "deploy.recorded"); ap["status"] != applypath.NoPath {
		t.Fatalf("record %v", ap)
	}
}

// A-129 b: RecordedStatus records a path the core saw hold as claimed, and every other status as found.
func TestApplyPathRecordedStatusNeverVerified(t *testing.T) {
	got := gate.RecordedStatus(applypath.Result{Declared: applypath.GitHubEnvironment, Status: applypath.Verified, Detail: "seen"})
	if got.Status != applypath.Claimed || !strings.HasPrefix(got.Detail, "seen; recorded as claimed") {
		t.Fatalf("%+v", got)
	}
	for _, s := range []string{applypath.Claimed, applypath.Failed, applypath.NoPath} {
		if got := gate.RecordedStatus(applypath.Result{Status: s, Detail: "d"}); got.Status != s || got.Detail != "d" {
			t.Fatalf("%s: %+v", s, got)
		}
	}
}

// hangingRules is a GitHub that never answers: it returns only when the read's context ends.
type hangingRules struct{ left time.Duration }

func (h *hangingRules) ProtectionRules(ctx context.Context, _, _ string) ([]applypath.Rule, bool, error) {
	if d, ok := ctx.Deadline(); ok {
		h.left = time.Until(d)
	}
	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case <-time.After(10 * time.Second):
		return nil, false, errors.New("the read had no deadline")
	}
}

// A GitHub that hangs ends in claimed at the overall deadline, and the hold still registers.
func TestApplyPathAHangingGitHubEndsInClaimed(t *testing.T) {
	f, _ := apGate(t)
	h := &hangingRules{}
	f.svc.ApplyPathRules, f.svc.ApplyPathTimeout = h, 50*time.Millisecond
	c := f.registerBy(t, workflow("prod"), apChange(applypath.GitHubEnvironment, nil))
	if c.State != "holding" || c.ApplyPath == nil || c.ApplyPath.Status != applypath.Claimed ||
		!strings.Contains(c.ApplyPath.Detail, context.DeadlineExceeded.Error()) {
		t.Fatalf("%s %+v", c.State, c.ApplyPath)
	}
	if h.left <= 0 || h.left > 50*time.Millisecond {
		t.Fatalf("the read had %s left", h.left)
	}
	if gate.DefaultApplyPathTimeout != 5*time.Second {
		t.Fatal(gate.DefaultApplyPathTimeout)
	}
}
