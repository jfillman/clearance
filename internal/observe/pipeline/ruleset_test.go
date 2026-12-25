package pipeline

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"cel.dev/cel-go/cel"

	"github.com/jfillman/clearance/internal/vocab"
)

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// Done when: every rule compiles under the cost limit.
func TestEveryRuleCompilesUnderTheCostLimit(t *testing.T) {
	rs := mustRules(t)
	if len(rs.Costs) == 0 {
		t.Fatal("no rule was costed: the check is vacuous")
	}
	n := 0
	for name, c := range rs.Costs {
		n++
		if c > rs.CostLimit {
			t.Errorf("%s: estimated cost %d over the limit %d", name, c, rs.CostLimit)
		}
	}
	// every attribution signal, every conditional noise rule, every conditional scope entry is in the table
	want := len(rs.attribute[Kubernetes]) + len(rs.attribute[AWS])
	for _, r := range rs.noise {
		if r.when != nil {
			want++
		}
	}
	if n != want {
		t.Fatalf("%d rules costed, %d compiled", n, want)
	}
}

func bundleWith(t *testing.T, from, to string) error {
	t.Helper()
	src := string(DefaultRules())
	if !strings.Contains(src, from) {
		t.Fatalf("the default bundle has no %q", from)
	}
	_, err := Load([]byte(strings.Replace(src, from, to, 1)))
	return err
}

// Fail closed: a rule that does not compile, or is over the cost limit, means the bundle does not load.
func TestBundleRefusesBadRules(t *testing.T) {
	cases := []struct{ name, from, to, msg string }{
		{"does not compile", "when: facts.vap_denial", "when: facts.vap_denial &&", "vap-denial"},
		{"unknown function", "when: facts.vap_denial", "when: nosuchfn(facts)", "vap-denial"},
		{"not a bool", "when: facts.vap_denial", `when: '"yes"'`, "vap-denial"},
		{"over the cost limit", "cost_limit: 10000", "cost_limit: 3", "cost limit"},
		{"no catch-all", `      when: "true"
      outcome: out-of-band
      severity: medium
      detail: written by a person`, `      when: facts.refused
      outcome: out-of-band
      severity: medium
      detail: written by a person`, "catch-all"},
		{"rule set unnamed", `name: observe-default`, `name: ""`, "name and version"},
		{"unknown field", "cost_limit: 10000", "cost_limt: 1", "cost_limt"},
		{"a rule sets monitoring-protection", "outcome: attempted-refused\n      severity: medium", "outcome: monitoring-protection\n      severity: medium", "outcome is one of"},
		{"classify lowers monitoring", "monitoring-protection: {coverage: out-of-band-detected, tier: 3}", "monitoring-protection: {coverage: out-of-band-detected, tier: 2}", "tier 3"},
		{"classify missing", "  break-glass: {coverage: break-glass, tier: 2}\n", "", "break-glass"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := bundleWith(t, c.from, c.to)
			if err == nil {
				t.Fatal("the bundle loaded")
			}
			if !strings.Contains(err.Error(), c.msg) {
				t.Fatalf("error %q does not mention %q", err, c.msg)
			}
		})
	}
	if _, err := Load([]byte(strings.Replace(string(DefaultRules()), "when: 'event.owners.exists(o, o.kind == \"Certificate\")'",
		"when: 'event.owners.exists(o, o.kind ==)'", 1))); err == nil {
		t.Fatal("a noise rule that does not compile loaded")
	}
}

// A rule that loads but whose evaluation goes over the cost limit is cut off, and for attribution that is an error,
// never a pass.
func TestRuntimeCostLimitCutsOffEvaluation(t *testing.T) {
	const expr = `event.owners.all(o, o.name.startsWith("a") && o.kind.contains("b") && o.name.endsWith("c"))`
	rs := mustRules(t)
	rs.CostLimit = 5
	if _, err := rs.compile("probe", expr); err == nil {
		t.Fatal("a rule whose worst-case estimate is over the limit loaded")
	}
	// The estimator assumes at most 64 owners: a limit set to that estimate loads, and more owners than that go over it.
	rs.CostLimit = 1 << 30
	if _, err := rs.compile("probe", expr); err != nil {
		t.Fatal(err)
	}
	rs.CostLimit = rs.Costs["probe"]
	prg, err := rs.compile("probe", expr)
	if err != nil {
		t.Fatalf("the limit equal to the estimate should load: %v", err)
	}
	ev := &Event{Owners: make([]Owner, 5000)}
	for i := range ev.Owners {
		ev.Owners[i] = Owner{Kind: "b", Name: "abc"}
	}
	if _, err := evalBool(prg, ev, nil); err == nil {
		t.Fatal("an evaluation over the cost limit completed")
	}
}

// A scope condition that errors covers the event, for an ordinary write and for one to monitoring, whatever the error is.
// One that is false still leaves it out.
func TestAScopeConditionThatErrorsKeepsTheEventInScope(t *testing.T) {
	write := RawEvent{Provider: Kubernetes, Scope: "prod-eu-1", Raw: json.RawMessage(`{"auditID":"w1","stage":"ResponseComplete","verb":"update",
	 "stageTimestamp":"2026-11-05T12:00:00Z","responseStatus":{"code":200},"user":{"username":"alice@example.com"},
	 "objectRef":{"resource":"configmaps","namespace":"shop","name":"web"},
	 "responseObject":{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"web","namespace":"shop"},"data":{"a":"b"}}}`)}
	monitoring := RawEvent{Provider: AWS, Scope: "111122223333", Raw: json.RawMessage(`{"eventID":"m1","eventName":"StopLogging",
	 "eventSource":"cloudtrail.amazonaws.com","eventTime":"2026-11-05T12:00:00Z","awsRegion":"us-east-1","readOnly":false,
	 "recipientAccountId":"111122223333","requestParameters":{"name":"org-trail"},
	 "userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111122223333:assumed-role/ops/alice","accountId":"111122223333"}}`)}
	for _, c := range []struct {
		name, when string
		cut, in    bool
	}{
		{"true", "event.succeeded", false, true},
		{"false", "!event.succeeded", false, false},
		{"a key the event does not have", `event.labels.team == "shop"`, false, true},
		{"the same key, asked for with has()", `has(event.labels.team) && event.labels.team == "shop"`, false, false},
		{"the same key, asked for with in", `"team" in event.labels && event.labels["team"] == "shop"`, false, false},
		{"the cost limit", "", true, true},
	} {
		for name, raw := range map[string]RawEvent{"write": write, "monitoring": monitoring} {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				rs := mustRules(t)
				prg := overLimit(t)
				if !c.cut {
					var err error
					if prg, err = rs.compile("probe", c.when); err != nil {
						t.Fatal(err)
					}
				}
				for i := range rs.governed {
					rs.governed[i].when = prg
				}
				p := New(rs, nil, vocab.Default())
				told := 0
				p.OnScopeError = func(ScopeError) { told++ }
				a, d, detail, err := p.Process(raw)
				if err != nil {
					t.Fatal(err)
				}
				if in := d == Assessed; in != c.in || !c.in && d != OutOfScope {
					t.Fatalf("%v %q, want in scope %v", d, detail, c.in)
				}
				if c.in && a.Monitoring != (name == "monitoring") {
					t.Fatalf("monitoring %v", a.Monitoring)
				}
				if errs := c.cut || c.name == "a key the event does not have"; (told > 0) != errs {
					t.Fatalf("%d scope errors told, want some: %v", told, errs)
				}
			})
		}
	}
}

// An operator is told of a condition that errors at the first event and then once an hour, with the count between.
func TestAScopeErrorIsToldOnceAnHour(t *testing.T) {
	rs := mustRules(t)
	p := New(rs, nil, vocab.Default())
	at := mustTime("2026-11-05T12:00:00Z")
	p.now = func() time.Time { return at }
	var told []ScopeError
	p.OnScopeError = func(s ScopeError) { told = append(told, s) }
	err := errors.New("no such key: team")
	for i := 0; i < 100; i++ {
		p.scopeError(0, err)
	}
	p.scopeError(1, err) // another entry is told at once
	at = at.Add(time.Hour)
	p.scopeError(0, err)
	if len(told) != 3 || told[0].Events != 1 || told[1].Entry != 1 || told[2].Entry != 0 || told[2].Events != 100 {
		t.Fatalf("%+v", told)
	}
	if s := told[2].String(); !strings.Contains(s, "scope.governed[0]") || !strings.Contains(s, "100 event(s)") || !strings.Contains(s, "no such key: team") {
		t.Fatal(s)
	}
}

// A noise rule cut off at the cost limit drops nothing: the write is assessed.
func TestANoiseRuleOverItsCostLimitDropsNothing(t *testing.T) {
	rs := mustRules(t)
	raw := RawEvent{Provider: Kubernetes, Scope: "prod-eu-1", Raw: json.RawMessage(`{"auditID":"n1","stage":"ResponseComplete","verb":"update",
	 "stageTimestamp":"2026-11-05T12:00:00Z","responseStatus":{"code":200},
	 "user":{"username":"system:serviceaccount:kube-system:horizontal-pod-autoscaler"},
	 "objectRef":{"resource":"deployments","subresource":"scale","namespace":"shop","name":"web"},
	 "responseObject":{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":"web","namespace":"shop"},"spec":{"replicas":3}}}`)}
	if _, d, rule, err := New(rs, nil, vocab.Default()).Process(raw); err != nil || d != Filtered || rule != "hpa-scale" {
		t.Fatalf("the rule does not drop the write to begin with: %v %v %q", d, err, rule)
	}
	for i := range rs.noise {
		if rs.noise[i].name == "hpa-scale" {
			rs.noise[i].when = overLimit(t)
		}
	}
	if a, d, rule, err := New(rs, nil, vocab.Default()).Process(raw); err != nil || d != Assessed || a == nil {
		t.Fatalf("a rule that was cut off dropped the write: %v %v %q", d, err, rule)
	}
}

// overLimit is a program that always runs into its cost limit.
func overLimit(t *testing.T) cel.Program {
	t.Helper()
	ast, iss := celEnv.Compile(`[1, 2, 3].all(x, x > 0)`)
	if iss.Err() != nil {
		t.Fatal(iss.Err())
	}
	prg, err := celEnv.Program(ast, cel.CostLimit(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := prg.Eval(map[string]any{}); err == nil || !strings.Contains(err.Error(), "cost limit exceeded") {
		t.Fatalf("the program does not reach its limit: %v", err)
	}
	return prg
}

// Done when (scope note): "anything from a service account" is refused by a validator at bundle load, with a test.
func TestNoiseRuleAnythingFromAServiceAccountIsRefused(t *testing.T) {
	const good = `  - name: hpa-scale
    provider: kubernetes
    why: the HorizontalPodAutoscaler setting replicas through the /scale subresource.
    identity: {subject: "system:serviceaccount:kube-system:horizontal-pod-autoscaler"}
    shape: {kinds: [Deployment, StatefulSet, ReplicaSet], verbs: [update, patch], subresources: [scale], namespaces: [shop, payments]}`
	cases := []struct{ name, rule string }{
		{"every service account", `  - {name: any-sa, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount:*"}, shape: {kinds: [Deployment], verbs: [update]}}`},
		{"every service account of a namespace", `  - {name: ns-sa, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount:argocd:*"}, shape: {kinds: [Deployment], verbs: [update]}}`},
		{"a namespace's service accounts without a name", `  - {name: ns-sa2, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount:argocd"}, shape: {kinds: [Deployment], verbs: [update]}}`},
		{"the service-account group", `  - {name: grp, provider: kubernetes, why: x, identity: {subject: "system:serviceaccounts"}, shape: {kinds: [Deployment], verbs: [update]}}`},
		{"a namespace's group", `  - {name: grp2, provider: kubernetes, why: x, identity: {subject: "system:serviceaccounts:argocd"}, shape: {kinds: [Deployment], verbs: [update]}}`},
		{"an unnamed namespace", `  - {name: nons, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount::default"}, shape: {kinds: [Deployment], verbs: [update]}}`},
		{"authenticated users", `  - {name: auth, provider: kubernetes, why: x, identity: {subject: "system:authenticated"}, shape: {kinds: [Deployment], verbs: [update]}}`},
		{"no identity", `  - {name: noid, provider: kubernetes, why: x, shape: {kinds: [Deployment], verbs: [update]}}`},
		{"no shape", `  - {name: noshape, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount:a:b"}}`},
		{"no kinds", `  - {name: nokinds, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount:a:b"}, shape: {verbs: [update]}}`},
		{"no verbs", `  - {name: noverbs, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount:a:b"}, shape: {kinds: [Secret]}}`},
		{"every kind", `  - {name: allkinds, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount:a:b"}, shape: {kinds: ["*"], verbs: [update]}}`},
		{"a pattern verb", `  - {name: allverbs, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount:a:b"}, shape: {kinds: [Secret], verbs: ["*"]}}`},
		{"an unconditional when", `  - {name: tru, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount:a:b"}, shape: {kinds: [Secret], verbs: [update], when: "true"}}`},
		{"no reason", `  - {name: nowhy, provider: kubernetes, identity: {subject: "system:serviceaccount:a:b"}, shape: {kinds: [Secret], verbs: [update]}}`},
		{"a field the schema does not have", `  - {name: any, provider: kubernetes, why: x, identity: {any_service_account: true}, shape: {kinds: [Secret], verbs: [update]}}`},
		{"monitoring", `  - {name: hooks, provider: kubernetes, why: x, identity: {subject: "system:serviceaccount:a:b"}, shape: {kinds: [ValidatingWebhookConfiguration], verbs: [update]}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := bundleWith(t, good, c.rule)
			if err == nil {
				t.Fatalf("a bundle with the rule loaded:\n%s", c.rule)
			}
			if !strings.Contains(err.Error(), "noise") && !strings.Contains(err.Error(), "any_service_account") {
				t.Fatalf("not a noise validation error: %v", err)
			}
		})
	}
	// and the rule the card allows loads, as does an exact service account
	if err := bundleWith(t, good, good); err != nil {
		t.Fatal(err)
	}
	err := bundleWith(t, good, strings.Replace(good, "horizontal-pod-autoscaler", "*", 1))
	if err == nil || !errors.Is(err, ErrBlanketNoise) {
		t.Fatalf("a pattern identity: %v", err)
	}
}

func TestDuplicateNoiseRuleNamesRefused(t *testing.T) {
	const a = "  - name: hpa-scale\n"
	if err := bundleWith(t, a, "  - name: cert-manager-secret-rotation\n"); err == nil {
		t.Fatal("two rules named the same loaded")
	}
}

func TestBundleThatGovernsNothingIsRefused(t *testing.T) {
	src := string(DefaultRules())
	i, j := strings.Index(src, "scope:\n"), strings.Index(src, "# Noise:")
	if i < 0 || j < i {
		t.Fatal("the default bundle's layout changed")
	}
	if _, err := Load([]byte(src[:i] + "scope:\n  governed: []\n\n" + src[j:])); err == nil || !strings.Contains(err.Error(), "governs nothing") {
		t.Fatalf("%v", err)
	}
}
