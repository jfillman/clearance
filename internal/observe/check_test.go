package observe

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/vocab"
)

func obsEvent() map[string]any {
	return map[string]any{
		"scope":     "aws-1",
		"source":    map[string]any{"name": "cloudtrail", "event_id": "e-1"},
		"resource":  map[string]any{"kind": "Instance", "id": "i-1"},
		"actor":     map[string]any{"subject": "alice"},
		"action":    map[string]any{"verb": "create", "api": "RunInstances", "succeeded": true},
		"integrity": map[string]any{"sourceVerified": true, "completenessClaimed": false},
		"times":     map[string]any{"observed": "2026-11-09T10:00:00Z"},
	}
}

func edit(base func() map[string]any, f func(m map[string]any)) func() map[string]any {
	return func() map[string]any { m := base(); f(m); return m }
}

func sub2(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }

func TestCheckObservationAcceptsAWellFormedRecordAndFixesWhatTheCoreDecides(t *testing.T) {
	ev := obsEvent()
	ev["coverage"] = "observed-not-attributed"
	res, err := Check("observation", ev, vocab.Vocabulary{})
	if err != nil || res.Source != "cloudtrail" || res.EventID != "e-1" || !res.Succeeded || res.Monitoring {
		t.Fatalf("%+v %v", res, err)
	}
	if ev["coverage"] != "observed-not-attributed" {
		t.Fatal("coverage is not set by the core")
	}
	if _, set := ev["tier"]; set {
		t.Fatal("an ordinary observation gets no tier from the core")
	}
}

func TestCheckObservationMonitoringOperationIsTierThreeWhetherMarkedOrMatched(t *testing.T) {
	ev := obsEvent()
	sub2(ev, "action")["protects_monitoring"] = true
	res, err := Check("observation", ev, vocab.Vocabulary{})
	if err != nil || !res.Monitoring || ev["tier"] != json.Number("3") {
		t.Fatalf("%+v %v tier=%v", res, err, ev["tier"])
	}
	ev = obsEvent()
	v := vocab.Default()
	v.MonitoringProtectionOps = []string{"RunInstances"}
	res, err = Check("observation", ev, v)
	if err != nil || !res.Monitoring || ev["tier"] != json.Number("3") {
		t.Fatalf("%+v %v", res, err)
	}
	if !Monitoring(v, "cloudtrail", "RunInstances") || Monitoring(v, "cloudtrail", "Other") {
		t.Fatal("exported Monitoring disagrees with the glob")
	}
}

func TestCheckObservationRefusesMalformedRecords(t *testing.T) {
	big := strings.Repeat("x", MaxObject+1)
	cases := map[string]func(m map[string]any){
		"no scope":                  func(m map[string]any) { delete(m, "scope") },
		"scope with space":          func(m map[string]any) { m["scope"] = "a b" },
		"source missing":            func(m map[string]any) { delete(m, "source") },
		"source unknown field":      func(m map[string]any) { sub2(m, "source")["zzz"] = "x" },
		"source name uppercase":     func(m map[string]any) { sub2(m, "source")["name"] = "CloudTrail" },
		"no event id":               func(m map[string]any) { delete(sub2(m, "source"), "event_id") },
		"event id with space":       func(m map[string]any) { sub2(m, "source")["event_id"] = "a b" },
		"source level not text":     func(m map[string]any) { sub2(m, "source")["level"] = 5 },
		"other coverage":            func(m map[string]any) { m["coverage"] = "authorized-and-verified" },
		"resource missing":          func(m map[string]any) { delete(m, "resource") },
		"resource unknown":          func(m map[string]any) { sub2(m, "resource")["zzz"] = "x" },
		"resource field not text":   func(m map[string]any) { sub2(m, "resource")["name"] = 3 },
		"resource without name/id":  func(m map[string]any) { delete(sub2(m, "resource"), "id") },
		"actor missing":             func(m map[string]any) { delete(m, "actor") },
		"actor unknown":             func(m map[string]any) { sub2(m, "actor")["zzz"] = "x" },
		"actor no subject":          func(m map[string]any) { delete(sub2(m, "actor"), "subject") },
		"chain not list":            func(m map[string]any) { sub2(m, "actor")["chain"] = "x" },
		"chain too long":            func(m map[string]any) { sub2(m, "actor")["chain"] = make([]any, MaxChain+1) },
		"chain element not text":    func(m map[string]any) { sub2(m, "actor")["chain"] = []any{1} },
		"issuer not text":           func(m map[string]any) { sub2(m, "actor")["issuer"] = 1 },
		"client not text":           func(m map[string]any) { sub2(m, "actor")["client"] = 1 },
		"attributes not object":     func(m map[string]any) { sub2(m, "actor")["attributes"] = "x" },
		"attributes too big":        func(m map[string]any) { sub2(m, "actor")["attributes"] = map[string]any{"k": big} },
		"action missing":            func(m map[string]any) { delete(m, "action") },
		"action unknown":            func(m map[string]any) { sub2(m, "action")["zzz"] = 1 },
		"verb missing":              func(m map[string]any) { delete(sub2(m, "action"), "verb") },
		"succeeded missing":         func(m map[string]any) { delete(sub2(m, "action"), "succeeded") },
		"succeeded not bool":        func(m map[string]any) { sub2(m, "action")["succeeded"] = "yes" },
		"refused_reason on success": func(m map[string]any) { sub2(m, "action")["refused_reason"] = "no" },
		"refused_reason not text": func(m map[string]any) {
			sub2(m, "action")["succeeded"] = false
			sub2(m, "action")["refused_reason"] = 1
		},
		"admission_audit on failure": func(m map[string]any) {
			sub2(m, "action")["succeeded"] = false
			sub2(m, "action")["admission_audit"] = "x"
		},
		"admission_audit not text":     func(m map[string]any) { sub2(m, "action")["admission_audit"] = 1 },
		"protects_monitoring not bool": func(m map[string]any) { sub2(m, "action")["protects_monitoring"] = "y" },
		"integrity missing":            func(m map[string]any) { delete(m, "integrity") },
		"integrity unknown":            func(m map[string]any) { sub2(m, "integrity")["zzz"] = true },
		"sourceVerified missing":       func(m map[string]any) { delete(sub2(m, "integrity"), "sourceVerified") },
		"method not text":              func(m map[string]any) { sub2(m, "integrity")["method"] = 1 },
		"health_seq a float":           func(m map[string]any) { sub2(m, "integrity")["health_seq"] = json.Number("1.5") },
		"health_seq not number":        func(m map[string]any) { sub2(m, "integrity")["health_seq"] = "1" },
		"times missing":                func(m map[string]any) { delete(m, "times") },
		"times unknown":                func(m map[string]any) { sub2(m, "times")["zzz"] = "x" },
		"observed not a time":          func(m map[string]any) { sub2(m, "times")["observed"] = "yesterday" },
		"requested not a time":         func(m map[string]any) { sub2(m, "times")["requested"] = "x" },
		"state_change not object":      func(m map[string]any) { m["state_change"] = "x" },
		"state_change unknown":         func(m map[string]any) { m["state_change"] = map[string]any{"zzz": 1} },
		"state_change source not text": func(m map[string]any) {
			m["state_change"] = map[string]any{"source": 1, "before": 1, "after": 2}
		},
		"state_change too big":    func(m map[string]any) { m["state_change"] = map[string]any{"before": big, "after": 1} },
		"correlation not object":  func(m map[string]any) { m["correlation"] = "x" },
		"correlation unknown":     func(m map[string]any) { m["correlation"] = map[string]any{"zzz": "x"} },
		"correlation not text":    func(m map[string]any) { m["correlation"] = map[string]any{"grant": 1} },
		"a field of another kind": func(m map[string]any) { m["resolution"] = map[string]any{} },
	}
	if _, err := Check("observation", obsEvent(), vocab.Vocabulary{}); err != nil {
		t.Fatal("the baseline must pass:", err)
	}
	for name, f := range cases {
		if _, err := Check("observation", edit(obsEvent, f)(), vocab.Vocabulary{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckObservationAcceptsItsOptionalFields(t *testing.T) {
	ev := obsEvent()
	sub2(ev, "source")["level"] = "Metadata"
	sub2(ev, "actor")["chain"] = []any{"a", "b"}
	sub2(ev, "actor")["issuer"] = "i"
	sub2(ev, "actor")["client"] = "kubectl"
	sub2(ev, "actor")["attributes"] = map[string]any{"k": "v"}
	sub2(ev, "integrity")["method"] = "m"
	sub2(ev, "integrity")["health_seq"] = json.Number("12")
	sub2(ev, "times")["requested"] = "2026-11-09T09:59:00Z"
	sub2(ev, "times")["delivered"] = "2026-11-09T10:01:00Z"
	ev["state_change"] = map[string]any{"before": map[string]any{"a": 1}, "after": map[string]any{"a": 2}, "source": "cloudtrail-request"}
	ev["correlation"] = map[string]any{"grant": "g", "run_id": "r"}
	ev["tier"] = json.Number("2")
	if _, err := Check("observation", ev, vocab.Vocabulary{}); err != nil {
		t.Fatal(err)
	}
	ev = obsEvent()
	sub2(ev, "action")["succeeded"] = false
	sub2(ev, "action")["refused_reason"] = "denied"
	if res, err := Check("observation", ev, vocab.Vocabulary{}); err != nil || res.Succeeded {
		t.Fatalf("%+v %v", res, err)
	}
	ev = obsEvent()
	sub2(ev, "action")["admission_audit"] = "allowed by policy"
	if _, err := Check("observation", ev, vocab.Vocabulary{}); err != nil {
		t.Fatal(err)
	}
}

func TestSecretsAreObservedAtMetadataOnlyAndNeverCarryABody(t *testing.T) {
	secret := func() map[string]any {
		ev := obsEvent()
		sub2(ev, "resource")["kind"] = "Secret"
		sub2(ev, "source")["level"] = "Metadata"
		return ev
	}
	if _, err := Check("observation", secret(), vocab.Vocabulary{}); err != nil {
		t.Fatal("a Secret at Metadata level is observable:", err)
	}
	for name, f := range map[string]func(m map[string]any){
		"state_change on a Secret": func(m map[string]any) { m["state_change"] = map[string]any{"before": 1, "after": 2} },
		"not Metadata level":       func(m map[string]any) { sub2(m, "source")["level"] = "Request" },
		"no level":                 func(m map[string]any) { delete(sub2(m, "source"), "level") },
	} {
		if _, err := Check("observation", edit(secret, f)(), vocab.Vocabulary{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a body anywhere in what the provider reported
	body := map[string]any{"kind": "Secret", "data": map[string]any{"p": "x"}}
	for name, f := range map[string]func(m map[string]any){
		"secret object in state_change": func(m map[string]any) { m["state_change"] = map[string]any{"before": body, "after": 1} },
		"secret in a list":              func(m map[string]any) { sub2(m, "actor")["attributes"] = map[string]any{"l": []any{body}} },
		"stringData anywhere": func(m map[string]any) {
			m["correlation"] = map[string]any{"grant": "g"}
			sub2(m, "actor")["attributes"] = map[string]any{"stringData": "x"}
		},
		"SecretList apiVersion": func(m map[string]any) {
			sub2(m, "actor")["attributes"] = map[string]any{"kind": "SecretList", "apiVersion": "v1"}
		},
	} {
		if _, err := Check("observation", edit(obsEvent, f)(), vocab.Vocabulary{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a non-Secret mentioning kind is fine, and so is a Secret-kind that is only a resource description
	ev := obsEvent()
	sub2(ev, "actor")["attributes"] = map[string]any{"kind": "ConfigMap", "data": map[string]any{"a": "b"}}
	if _, err := Check("observation", ev, vocab.Vocabulary{}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []any{"secret", " Secrets ", "SECRETLIST"} {
		if !isSecretKind(k) {
			t.Errorf("%q is a Secret kind", k)
		}
	}
	if isSecretKind("ConfigMap") || isSecretKind(nil) || isSecretKind(3) {
		t.Fatal("not a Secret kind")
	}
}

func assessmentEvent() map[string]any {
	return map[string]any{"scope": "aws-1", "about": map[string]any{"seq": json.Number("7")}, "coverage": "authorized-and-verified",
		"tier": json.Number("2"), "rule_set": map[string]any{"version": "1", "name": "rs"},
		"attribution": map[string]any{"signal": "grant", "detail": "d", "grant": "g"}}
}

func TestCheckAssessment(t *testing.T) {
	if _, err := Check("assessment", assessmentEvent(), vocab.Vocabulary{}); err != nil {
		t.Fatal(err)
	}
	if n, ok := About(assessmentEvent()); !ok || n != 7 {
		t.Fatal(n, ok)
	}
	for name, f := range map[string]func(m map[string]any){
		"no about":            func(m map[string]any) { delete(m, "about") },
		"about unknown":       func(m map[string]any) { sub2(m, "about")["zzz"] = 1 },
		"about seq float":     func(m map[string]any) { sub2(m, "about")["seq"] = json.Number("1.5") },
		"about seq negative":  func(m map[string]any) { sub2(m, "about")["seq"] = json.Number("-1") },
		"unknown coverage":    func(m map[string]any) { m["coverage"] = "bogus" },
		"tier 4":              func(m map[string]any) { m["tier"] = json.Number("4") },
		"tier a string":       func(m map[string]any) { m["tier"] = "2" },
		"no rule_set":         func(m map[string]any) { delete(m, "rule_set") },
		"rule_set unknown":    func(m map[string]any) { sub2(m, "rule_set")["zzz"] = "x" },
		"no rule version":     func(m map[string]any) { delete(sub2(m, "rule_set"), "version") },
		"rule name not text":  func(m map[string]any) { sub2(m, "rule_set")["name"] = 1 },
		"no attribution":      func(m map[string]any) { delete(m, "attribution") },
		"attribution unknown": func(m map[string]any) { sub2(m, "attribution")["zzz"] = "x" },
		"no signal":           func(m map[string]any) { delete(sub2(m, "attribution"), "signal") },
		"detail not text":     func(m map[string]any) { sub2(m, "attribution")["detail"] = 1 },
		"grant not text":      func(m map[string]any) { sub2(m, "attribution")["grant"] = 1 },
	} {
		if _, err := Check("assessment", edit(assessmentEvent, f)(), vocab.Vocabulary{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := About(map[string]any{}); ok {
		t.Fatal("no about, no seq")
	}
	if _, ok := About(map[string]any{"about": map[string]any{"seq": json.Number("99999999999999999999")}}); ok {
		t.Fatal("an overflowing seq is not a seq")
	}
}

func resolutionEvent() map[string]any {
	return map[string]any{"scope": "aws-1", "about": map[string]any{"seq": json.Number("7")},
		"resolution": map[string]any{"state": "reverted", "cause": "agent-caused", "by": "alice", "note": "n"}}
}

func TestCheckResolution(t *testing.T) {
	ev := resolutionEvent()
	if _, err := Check("resolution", ev, vocab.Vocabulary{}); err != nil || ev["coverage"] != "observed-not-attributed" {
		t.Fatal(err, ev["coverage"])
	}
	ok := edit(resolutionEvent, func(m map[string]any) {
		sub2(m, "resolution")["state"] = "ratified"
		delete(sub2(m, "resolution"), "cause")
		sub2(m, "resolution")["batch"] = map[string]any{"id": "b1", "size": json.Number("3")}
	})
	if _, err := Check("resolution", ok(), vocab.Vocabulary{}); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(m map[string]any){
		"a coverage":         func(m map[string]any) { m["coverage"] = "authorized-and-verified" },
		"no about":           func(m map[string]any) { delete(m, "about") },
		"no resolution":      func(m map[string]any) { delete(m, "resolution") },
		"unknown field":      func(m map[string]any) { sub2(m, "resolution")["zzz"] = 1 },
		"unknown state":      func(m map[string]any) { sub2(m, "resolution")["state"] = "maybe" },
		"reverted no cause":  func(m map[string]any) { delete(sub2(m, "resolution"), "cause") },
		"reverted bad cause": func(m map[string]any) { sub2(m, "resolution")["cause"] = "gremlins" },
		"cause on ratified":  func(m map[string]any) { sub2(m, "resolution")["state"] = "ratified" },
		"by not text":        func(m map[string]any) { sub2(m, "resolution")["by"] = 1 },
		"note not text":      func(m map[string]any) { sub2(m, "resolution")["note"] = 1 },
		"batch not object":   func(m map[string]any) { sub2(m, "resolution")["batch"] = "x" },
		"batch unknown": func(m map[string]any) {
			sub2(m, "resolution")["batch"] = map[string]any{"id": "b", "size": 1, "zzz": 1}
		},
		"batch no id": func(m map[string]any) { sub2(m, "resolution")["batch"] = map[string]any{"size": 1} },
		"batch size zero": func(m map[string]any) {
			sub2(m, "resolution")["batch"] = map[string]any{"id": "b", "size": json.Number("0")}
		},
		"batch size not a num": func(m map[string]any) { sub2(m, "resolution")["batch"] = map[string]any{"id": "b", "size": "3"} },
	} {
		if _, err := Check("resolution", edit(resolutionEvent, f)(), vocab.Vocabulary{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func healthEvent() map[string]any {
	return map[string]any{"scope": "aws-1", "source": map[string]any{"name": "cloudtrail"},
		"health": map[string]any{"state": "healthy", "interval_seconds": json.Number("300"),
			"checks": []any{map[string]any{"name": "trail", "ok": true, "detail": "fine"}}}}
}

func TestCheckHealth(t *testing.T) {
	ev := healthEvent()
	res, err := Check("observation.health", ev, vocab.Vocabulary{})
	if err != nil || res.Source != "cloudtrail" || res.EventID != "" {
		t.Fatalf("%+v %v", res, err)
	}
	failing := func(state string) func(m map[string]any) {
		return func(m map[string]any) {
			h := sub2(m, "health")
			h["state"] = state
			h["checks"] = []any{map[string]any{"name": "trail", "ok": false}}
		}
	}
	if _, err := Check("observation.health", edit(healthEvent, failing("blind"))(), vocab.Vocabulary{}); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(m map[string]any){
		"a coverage":       func(m map[string]any) { m["coverage"] = "authorized-and-verified" },
		"no health":        func(m map[string]any) { delete(m, "health") },
		"unknown field":    func(m map[string]any) { sub2(m, "health")["zzz"] = 1 },
		"unknown state":    func(m map[string]any) { sub2(m, "health")["state"] = "fine" },
		"no checks":        func(m map[string]any) { sub2(m, "health")["checks"] = []any{} },
		"too many checks":  func(m map[string]any) { sub2(m, "health")["checks"] = make([]any, MaxChecks+1) },
		"check not object": func(m map[string]any) { sub2(m, "health")["checks"] = []any{"x"} },
		"check unknown": func(m map[string]any) {
			sub2(m, "health")["checks"] = []any{map[string]any{"name": "a", "ok": true, "zzz": 1}}
		},
		"check bad name": func(m map[string]any) { sub2(m, "health")["checks"] = []any{map[string]any{"name": "A b", "ok": true}} },
		"duplicate check": func(m map[string]any) {
			sub2(m, "health")["checks"] = []any{map[string]any{"name": "a", "ok": true}, map[string]any{"name": "a", "ok": true}}
		},
		"check ok missing": func(m map[string]any) { sub2(m, "health")["checks"] = []any{map[string]any{"name": "a"}} },
		"check detail not text": func(m map[string]any) {
			sub2(m, "health")["checks"] = []any{map[string]any{"name": "a", "ok": true, "detail": 1}}
		},
		"healthy but failed":  func(m map[string]any) { sub2(m, "health")["checks"] = []any{map[string]any{"name": "a", "ok": false}} },
		"degraded no failure": func(m map[string]any) { sub2(m, "health")["state"] = "degraded" },
		"interval too small":  func(m map[string]any) { sub2(m, "health")["interval_seconds"] = json.Number("9") },
		"interval too large":  func(m map[string]any) { sub2(m, "health")["interval_seconds"] = json.Number("604801") },
		"interval not number": func(m map[string]any) { sub2(m, "health")["interval_seconds"] = "300" },
		"source missing":      func(m map[string]any) { delete(m, "source") },
	} {
		if _, err := Check("observation.health", edit(healthEvent, f)(), vocab.Vocabulary{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckLeavesOtherKindsAloneButRefusesObservationFieldsOnThem(t *testing.T) {
	if Is("tool.call") || !Is("observation") || Is("observation.audit-gap") {
		t.Fatal("Is")
	}
	if len(Kinds()) != 5 {
		t.Fatal(Kinds())
	}
	if _, err := Check("tool.call", map[string]any{"tool": "x"}, vocab.Vocabulary{}); err != nil {
		t.Fatal(err)
	}
	for _, f := range Fields {
		if _, err := Check("tool.call", map[string]any{f: 1}, vocab.Vocabulary{}); err == nil {
			t.Errorf("a tool.call may not carry %s", f)
		}
	}
	// a field that belongs to another observation kind
	ev := healthEvent()
	ev["resource"] = map[string]any{}
	if _, err := Check("observation.health", ev, vocab.Vocabulary{}); err == nil {
		t.Error("a health record may not carry a resource")
	}
}

func TestRankHealthSupportAndPrevRank(t *testing.T) {
	if Rank(Healthy) != 0 || Rank(Degraded) != 1 || Rank(Blind) != 2 || Rank("") != 2 || Rank("weird") != 2 {
		t.Fatal("rank")
	}
	if PrevRank(nil) != -1 || PrevRank(health(1, t0, Degraded, 300, "x")) != 1 || PrevRank(Record{}) != 2 {
		t.Fatal("prev rank")
	}
	if HealthState(nil) != "" || HealthState(Record{"health": "x"}) != "" {
		t.Fatal("HealthState of a non-record")
	}
	// a healthy record with no interval is fresh for twice the default cadence
	h := Record{"ts": t0.Format(time.RFC3339), "health": map[string]any{"state": Healthy}}
	if !Supports(h, t0.Add(2*DefaultCadence-time.Second)) || Supports(h, t0.Add(2*DefaultCadence)) {
		t.Fatal("default cadence")
	}
	// a zero interval falls back to the default too
	h["health"].(map[string]any)["interval_seconds"] = json.Number("0")
	if !Supports(h, t0.Add(20*time.Minute)) {
		t.Fatal("zero interval is the default cadence")
	}
}

func TestSeqOfAndIntOfReadEveryNumberShapeAndNothingElse(t *testing.T) {
	for in, want := range map[any]int64{json.Number("5"): 5, int64(6): 6, float64(7): 7} {
		if got := seqOf(Record{"seq": in}); got != want {
			t.Errorf("seqOf(%v)=%d", in, got)
		}
	}
	if seqOf(Record{"seq": "5"}) != -1 || seqOf(Record{}) != -1 {
		t.Fatal("not a number: -1")
	}
	for in, want := range map[any]int64{json.Number("5"): 5, int64(6): 6, 7: 7, float64(8): 8} {
		if got, ok := intOf(in); !ok || got != want {
			t.Errorf("intOf(%v)=%d,%v", in, got, ok)
		}
	}
	if _, ok := intOf("5"); ok {
		t.Fatal("a string is not a number")
	}
	if _, ok := intOf(json.Number("1.5")); ok {
		t.Fatal("a fraction is not an int")
	}
}

// KubeObjectKey does not escape its '|' separator because Kubernetes values cannot contain one. k8s.io/apimachinery is
// not a dependency, so the rules are written out: names and namespaces are DNS-1123 subdomains / labels, a kind is a
// CamelCase identifier.
var (
	dns1123Subdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
	dns1123Label     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	kubeKind         = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)
)

func TestKubeObjectKeyIsInjectiveOverValidKubernetesValues(t *testing.T) {
	scopes := []string{"c1", "c2"}
	kinds := []string{"Deployment", "Service", "ConfigMap"}
	nss := []string{"ns", "ns-b", "a.b"}
	names := []string{"web", "web-2", "a.b.c", "x"}
	seen := map[string][4]string{}
	for _, s := range scopes {
		for _, k := range kinds {
			for _, ns := range nss {
				for _, n := range names {
					if !dns1123Label.MatchString(s) || !kubeKind.MatchString(k) || !dns1123Subdomain.MatchString(ns) || !dns1123Subdomain.MatchString(n) {
						t.Fatalf("sample %q %q %q %q is not valid", s, k, ns, n)
					}
					key := KubeObjectKey(s, k, ns, n)
					if prev, dup := seen[key]; dup {
						t.Fatalf("%v and %v share the key %q", prev, [4]string{s, k, ns, n}, key)
					}
					seen[key] = [4]string{s, k, ns, n}
				}
			}
		}
	}
	if want := len(scopes) * len(kinds) * len(nss) * len(names); len(seen) != want {
		t.Fatalf("%d keys, want %d", len(seen), want)
	}
}

func TestAPipeIsNotAValidKubernetesValue(t *testing.T) {
	for _, v := range []string{"a|b", "|", "web|", "|ns"} {
		if dns1123Label.MatchString(v) || dns1123Subdomain.MatchString(v) || kubeKind.MatchString(v) {
			t.Errorf("%q is accepted as a Kubernetes name, namespace or kind", v)
		}
	}
	// the colliding pair from TestParseFilteredAndKubeObjectKey uses a '|' in a part, so neither side is valid
	if kubeKind.MatchString("b|c") || dns1123Subdomain.MatchString("c|d") {
		t.Error("the colliding example is made of valid values")
	}
}

func TestParseFilteredAndKubeObjectKey(t *testing.T) {
	doc := `{"schema":"` + FilteredSchema + `","since":"a","until":"b","rule_set":"r@1","filtered":[{"rule":"x","count":3}],"events":10,"assessed":2,"truncated":true}`
	f, ok := ParseFiltered(doc)
	if !ok || f.Events != 10 || f.Assessed != 2 || !f.Truncated || len(f.Filtered) != 1 || f.Filtered[0].Count != 3 || f.RuleSet != "r@1" {
		t.Fatalf("%+v %v", f, ok)
	}
	for _, bad := range []string{"", "not json", `{"schema":"other/v1"}`, `{}`, `[]`} {
		if f, ok := ParseFiltered(bad); ok || f.Events != 0 {
			t.Errorf("%q parsed as a filtered detail", bad)
		}
	}
	if k := KubeObjectKey("c1", "Deployment", "ns", "web"); k != "c1|Deployment|ns|web" {
		t.Fatal(k)
	}
	// the documented property: the separator is not escaped, so parts that contain '|' (never valid Kubernetes
	// kinds, namespaces or names; see TestAPipeIsNotAValidKubernetesValue) can collide
	if k1, k2 := KubeObjectKey("a", "b|c", "d", "e"), KubeObjectKey("a", "b", "c|d", "e"); k1 != k2 {
		t.Errorf("keys with a '|' in a part no longer collide as documented: %q vs %q", k1, k2)
	}
}
