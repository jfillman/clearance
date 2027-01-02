package collector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/observe"
	"github.com/jfillman/clearance/internal/observe/pipeline"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/providers/observe-k8s/receiver"
	"github.com/jfillman/clearance/internal/vocab"
)

// strictCore answers a record the core's own check refuses as the core does (a 400), where fakeCore stops the test.
type strictCore struct {
	*fakeCore
	posts  int
	answer func(*client.RecordRequest) error // asked first
}

func check(req *client.RecordRequest) error {
	b, _ := json.Marshal(req.Record)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var ev map[string]any
	if err := dec.Decode(&ev); err != nil {
		return err
	}
	_, err := observe.Check(req.Kind, ev, vocab.Default())
	return err
}

func (c *strictCore) Record(ctx context.Context, req *client.RecordRequest) (*client.RecordRef, error) {
	c.posts++
	if c.answer != nil {
		if err := c.answer(req); err != nil {
			return nil, err
		}
	}
	if err := check(req); err != nil {
		return nil, &client.APIError{Op: "record", Status: 400, Message: err.Error()}
	}
	if err := seal(req); errors.Is(err, evidence.ErrNotStorable) {
		return nil, &client.APIError{Op: "record", Status: 400, Message: err.Error()}
	} else if err != nil {
		return nil, &client.APIError{Op: "record", Status: 503, Message: "the record could not be recorded"}
	}
	return c.fakeCore.Record(ctx, req)
}

// seal is the core's last step before the store.
func seal(req *client.RecordRequest) error {
	b, _ := json.Marshal(req.Record)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var ev map[string]any
	if err := dec.Decode(&ev); err != nil {
		return err
	}
	ev["tool"], ev["ts"] = req.Kind, t0.UTC().Format(time.RFC3339)
	_, _, err := evidence.Seal(evidence.Start, ev, evidence.Writer{Provider: evidence.Provider{Name: ProviderName, Version: "1"}})
	return err
}

func strictRig(t *testing.T, opts ...rigOpt) (*rig, *strictCore) {
	t.Helper()
	sc := &strictCore{}
	r := newRig(t, append([]rigOpt{func(_ *Config, d *Deps) { sc.fakeCore = d.Core.(*fakeCore); d.Core = sc }}, opts...)...)
	return r, sc
}

func method(r observe.Record) string { s, _ := sub(r, "integrity")["method"].(string); return s }

func TestTwoWritesWithOneAuditIDAreBothRecorded(t *testing.T) {
	r, _ := strictRig(t)
	first := auditEv("jo@example.com", "kubectl", "create", "configmaps", "payments", "one", 201, nil)
	second := auditEv("jo@example.com", "kubectl", "update", "deployments", "payments", "api", 200, map[string]any{"auditID": first["auditID"]})
	r.push(first, second, second) // and a second delivery of the second
	r.drain()
	obs := r.core.kind("observation")
	if len(obs) != 2 || sub(obs[0], "resource")["name"] != "one" || sub(obs[1], "resource")["name"] != "api" {
		t.Fatalf("%d observations of two writes: %s", len(obs), r.core.all())
	}
	for i, o := range obs {
		if id := fmt.Sprint(sub(o, "source")["event_id"]); !strings.HasPrefix(id, fmt.Sprint(first["auditID"], "~")) {
			t.Errorf("observation %d: event_id %s does not start with the audit id", i, id)
		}
	}
	var b bytes.Buffer
	if err := r.c.WriteMetrics(&b); err != nil || !strings.Contains(b.String(), "\nclearance_observe_shared_audit_ids_total 1\n") {
		t.Errorf("the shared audit id is not counted once: %v", err)
	}
}

// Whatever the text in an event is, its record is accepted and keeps the object's name; the minimal one holds none of it.
func TestAnyTextInEveryFieldOfAnEvent(t *testing.T) {
	for name, text := range map[string]string{
		"long": strings.Repeat("TEXT", 2000), "NUL": "TEXT\x00TEXT", "spaces": "TEXT \n\t TEXT", "wide": strings.Repeat("é", 3000) + "TEXT", "a secret's kind": "SecretList",
	} {
		r, sc := strictRig(t)
		groups := []any{}
		for range 200 {
			groups = append(groups, text)
		}
		obj := map[string]any{"apiVersion": text, "kind": text, text: text, "metadata": map[string]any{"name": text, "namespace": text, "uid": text, "resourceVersion": text,
			"annotations": map[string]any{"clearance.example.com/grant": text, text: text}, "labels": map[string]any{text: text},
			"ownerReferences": []any{map[string]any{"kind": text, "name": text, "controller": true}}}}
		for _, code := range []int{200, 403} {
			e := auditEv(text, text, "update", text, "payments", text, code, map[string]any{"auditID": text, "level": text, "requestURI": text,
				"user":             map[string]any{"username": text, "groups": groups, "extra": map[string]any{"task_id": []any{text}}},
				"impersonatedUser": map[string]any{"username": text}, "sourceIPs": []any{text},
				"annotations":    map[string]any{"validation.policy.admission.k8s.io/" + text: text, "authorization.k8s.io/" + text: text},
				"requestObject":  obj,
				"responseObject": obj, "responseStatus": map[string]any{"code": code, "message": text, "reason": text}})
			e["objectRef"] = map[string]any{"resource": text, "namespace": "payments", "name": text, "apiGroup": text, "apiVersion": text, "subresource": text, "uid": text, "resourceVersion": text}
			r.push(e)
			b, _ := json.Marshal(e)

			a, disp, _, err := r.pipe.Process(pipeline.RawEvent{Provider: pipeline.Kubernetes, Scope: cluster, Raw: b, ID: receiver.EventID(b), Final: true})
			if err != nil || disp != pipeline.Assessed {
				t.Fatalf("%s: %s %v", name, disp, err)
			}
			full := observation("src", text, true, true, "", a, t0)
			m := minimal(full, "the record")
			if err := check(m); err != nil {
				t.Errorf("%s: the core refuses the minimal record: %v", name, err)
			}
			src := m.Record.Source
			if src["event_id"] != full.Record.Source["event_id"] {
				t.Errorf("%s: the minimal record has another event id", name)
			}
			delete(src, "event_id") // the start of the cleaned audit id
			if b, _ := json.Marshal(m.Record); bytes.Contains(b, []byte("TEXT")) || bytes.Contains(b, []byte("é")) || bytes.Contains(b, []byte("SecretList")) {
				t.Errorf("%s: the minimal record holds the event's text: %s", name, b)
			}
		}
		if n, err := r.c.ProcessOnce(context.Background()); err != nil || n != 2 {
			t.Fatalf("%s: %d events, %.300v", name, n, err)
		}
		for _, o := range r.core.kind("observation") {
			if sub(o, "resource")["kind"] == "Unreported" {
				t.Errorf("%s: recorded without the object's name", name)
			}
		}
		t.Logf("%s: %d posts", name, sc.posts)
	}
}

// A name longer than the core takes is recorded with its length and hash.
func TestALongObjectNameIsRecordedWithItsHash(t *testing.T) {
	r, _ := strictRig(t)
	for _, last := range []string{"a", "b"} {
		r.push(auditEv("jo@example.com", "kubectl", "delete", "configmaps", "payments", strings.Repeat("n", 1100)+last, 404, map[string]any{"level": "Metadata"}))
	}
	r.push(auditEv("sam@example.com", "kubectl", "update", "configmaps", "payments", "later", 200, nil))
	r.drain()
	obs := r.core.kind("observation")
	if len(obs) != 3 {
		t.Fatalf("%d observations", len(obs))
	}
	a, b := fmt.Sprint(sub(obs[0], "resource")["name"]), fmt.Sprint(sub(obs[1], "resource")["name"])
	if !strings.HasPrefix(a, strings.Repeat("n", 800)) || !strings.Contains(a, "1101 bytes, sha256 ") || a == b {
		t.Errorf("%s", a[len(a)-120:])
	}
}

// The record of an object whose content the core refuses keeps the object's identity and hash.
func TestAnObjectTheCoreRefusesIsRecordedWithoutItsContent(t *testing.T) {
	r, sc := strictRig(t)
	o := configMap("payments", "odd", "10", nil)
	o["spec"] = map[string]any{"stringData": map[string]any{"k": "v-1234"}}
	e := auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "odd", 200, map[string]any{"responseObject": o})
	r.push(e, e)
	r.drain()
	obs := r.core.kind("observation")
	if len(obs) != 1 {
		t.Fatalf("%d observations", len(obs))
	}
	after := sub(sub(obs[0], "state_change"), "after")
	if sub(obs[0], "resource")["name"] != "odd" || after["truncated"] != true || len(fmt.Sprint(after["sha256"])) < 64 || !strings.Contains(method(obs[0]), "content left out") {
		t.Errorf("%v", obs[0])
	}
	if b, _ := json.Marshal(obs); strings.Contains(string(b), "v-1234") || strings.Contains(string(b), "stringData") {
		t.Error("the content is in the record")
	}
	if sc.posts != 2*3 { // for each delivery: the full record, the one without content, the assessment
		t.Errorf("%d posts", sc.posts)
	}
	var b bytes.Buffer
	if _ = r.c.WriteMetrics(&b); !strings.Contains(b.String(), "\nclearance_observe_records_shortened_total 1\n") {
		t.Error("not counted once")
	}
}

// A record over the route's size is posted without the objects' content, and the events behind it are recorded in full.
func TestARecordOverTheRoutesSizeIsPostedShorter(t *testing.T) {
	r, sc := strictRig(t)
	sc.answer = func(req *client.RecordRequest) error {
		if b, _ := json.Marshal(req); len(b) > 8<<10 {
			return &client.APIError{Op: "record", Status: 413, Message: "body too large"}
		}
		return nil
	}
	o := configMap("payments", "big", "10", nil)
	o["data"] = map[string]any{"k": strings.Repeat("v", 10<<10)}
	r.push(auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "big", 200, map[string]any{"responseObject": o}),
		auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "next", 200, nil))
	r.drain()
	obs := r.core.kind("observation")
	if len(obs) != 2 {
		t.Fatalf("%d observations", len(obs))
	}
	after := sub(sub(obs[0], "state_change"), "after")
	if sub(obs[0], "resource")["name"] != "big" || after["truncated"] != true || !strings.Contains(method(obs[0]), "content left out") {
		t.Errorf("%v", obs[0])
	}
	if sub(obs[1], "resource")["name"] != "next" || strings.Contains(method(obs[1]), "left out") {
		t.Errorf("%v", obs[1])
	}
	// Refused for its size whatever it holds: the minimal record is tried once, and then the queue waits.
	sc.answer = func(*client.RecordRequest) error {
		return &client.APIError{Op: "record", Status: 413, Message: "body too large"}
	}
	sc.posts = 0
	r.push(auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "last", 200, nil))
	if _, err := r.c.ProcessOnce(context.Background()); err == nil || sc.posts != 2 {
		t.Errorf("%d posts, %v", sc.posts, err)
	}
	sc.answer = nil
	r.drain()
	if obs := r.core.kind("observation"); len(obs) != 3 || sub(obs[2], "resource")["name"] != "last" {
		t.Errorf("%v", obs)
	}
}

// Content that the core cannot seal is left out before the first post, in an event and in a gap.
func TestContentTheCoreCannotStoreIsLeftOut(t *testing.T) {
	nest := func(n int) any {
		var v any = "x"
		for range n {
			v = map[string]any{"a": v}
		}
		return v
	}
	for name, c := range map[string]struct {
		v    any
		kept bool
		text string // v in the canonical JSON, when it is not as encoding/json writes it
	}{
		"a NUL": {"a\x00b", false, ""}, "a large float": {json.Number("1e20"), false, "1e+20"}, "negative zero": {json.Number("-0.0"), false, ""},
		"a number of 5000 digits": {json.Number(strings.Repeat("9", 5000)), false, ""}, "600 levels": {nest(600), false, ""},
		"509 levels": {nest(509), false, ""}, "510 levels": {nest(510), false, ""}, "511 levels": {nest(511), false, ""}, "512 levels": {nest(512), false, ""},
		"400 levels": {nest(400), true, ""}, "a large integer": {json.Number("12345678901234567890"), true, ""}, "a fraction": {json.Number("0.5"), true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r, sc := strictRig(t)
			o := configMap("payments", "odd", "10", map[string]any{"k": "v"})
			o["spec"] = map[string]any{"v": c.v}
			r.push(auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "odd", 200, map[string]any{"responseObject": o}),
				auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "next", 200, nil))
			r.drain()
			g := configMap("payments", "gap", "11", map[string]any{"k": "v"})
			g["spec"] = o["spec"]
			r.c.gaps.Watched(Change{Kind: "ConfigMap", Namespace: "payments", Name: "gap", RV: "11", Desired: true, At: t0, After: g})
			r.advance(time.Hour)
			_ = r.c.HealthOnce(context.Background())
			obs := r.core.kind("observation")
			if len(obs) != 3 {
				t.Fatalf("%d observations, want the event, the one behind it and the gap", len(obs))
			}
			for i, name := range map[int]string{0: "odd", 2: "gap"} {
				after := sub(sub(obs[i], "state_change"), "after")
				if sub(obs[i], "resource")["name"] != name || (after["truncated"] == true) == c.kept {
					t.Errorf("%s: %.300v", name, obs[i])
				}
				if c.kept {
					continue
				}
				// The hash is over the whole object without the API server's own metadata, worked out here without the collector's code.
				v, _ := json.Marshal(c.v)
				if c.text != "" {
					v = []byte(c.text)
				}
				whole := fmt.Sprintf(`{"apiVersion":"v1","data":{"k":"v"},"kind":"ConfigMap","metadata":{"name":%q,"namespace":"payments"},"spec":{"v":%s}}`, name, v)
				if want := fmt.Sprintf("%x", sha256.Sum256([]byte(whole))); after["sha256"] != want {
					t.Errorf("%s: sha256 %v, want %s", name, after["sha256"], want)
				}
			}
			if sc.posts != 2*3 && sc.posts != 2*3+1 { // an observation and an assessment for each, and perhaps the health record
				t.Errorf("%d posts", sc.posts)
			}
		})
	}
}

// refuseText refuses whatever holds more than the minimal record, as a core with a narrower check would.
func refuseText(part string) func(*client.RecordRequest) error {
	return func(req *client.RecordRequest) error {
		if (req.Kind == "observation" && req.Record.Resource["kind"] != "Unreported") ||
			(req.Kind == "assessment" && !strings.Contains(fmt.Sprint(req.Record.Attribution["detail"]), "the detail is left out")) {
			return &client.APIError{Op: "record", Status: 400, Message: part + " holds \"quoted text\""}
		}
		return nil
	}
}

// The minimal record is the event's one record: a later delivery, when the core takes the full one, adds none.
func TestTheMinimalRecordIsTheEventsOneRecord(t *testing.T) {
	r, sc := strictRig(t)
	sc.answer = refuseText("actor.subject")
	e := auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "x", 200, nil)
	r.push(e, auditEv("sam@example.com", "kubectl", "update", "configmaps", "payments", "y", 200, nil))
	r.drain()
	obs, as := r.core.kind("observation"), r.core.kind("assessment")
	if len(obs) != 2 || len(as) != 2 {
		t.Fatalf("%d observations, %d assessments", len(obs), len(as))
	}
	if m := method(obs[0]); !strings.Contains(m, "minimal record: the core refused actor") || strings.Contains(string(r.core.all()), "quoted text") {
		t.Errorf("%s", m)
	}
	sc.answer = nil
	r.push(e)
	r.drain()
	if n := len(r.core.kind("observation")); n != 2 {
		t.Errorf("a later delivery made observation %d", n)
	}
}

// When the configuration is what the core refuses, no event is at fault: all of them wait, the check says why, and they
// are recorded once it is right.
func TestARefusedConfigurationLosesNothing(t *testing.T) {
	for name, o := range map[string]rigOpt{
		"the cluster's name": func(c *Config, _ *Deps) { c.Cluster = "prod 1" },
		"the source's name":  func(c *Config, _ *Deps) { c.Source = "K8s Audit" },
	} {
		r, sc := strictRig(t, o)
		if name == "the cluster's name" { // the rule set governs prod-*: "prod 1" matches no glob, so take one that does
			r, sc = strictRig(t, func(c *Config, _ *Deps) { c.Cluster = "prod-1 x" })
		}
		r.push(auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "x", 200, nil),
			auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "y", 200, nil))
		for range 5 {
			if _, err := r.c.ProcessOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "nothing from the event") {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if sc.posts > 5*3 || r.q.Stats().Pending != 2 {
			t.Errorf("%s: %d posts, %d events waiting", name, sc.posts, r.q.Stats().Pending)
		}
		found := false
		for _, ch := range r.c.checks(context.Background(), *r.clock) {
			if ch.Name == CheckPosting {
				found = !ch.OK && strings.Contains(ch.Detail, "the source name")
			}
		}
		if !found {
			t.Errorf("%s: records-posting does not say it", name)
		}
		r.c.cfg.Cluster, r.c.cfg.Source = cluster, "k8s-audit-webhook"
		r.c.inflight = nil // the restart with the right configuration reads the queue again
		r2 := newRigIn(t, r.dir)
		r2.drain()
		if n := len(r2.core.kind("observation")); n != 2 {
			t.Errorf("%s: %d observations after the restart", name, n)
		}
	}
}

// Only a 400 and a 413 are about the record. Any other answer waits, with the full record.
func TestOnlyARefusalOfTheRecordIsPostedShorter(t *testing.T) {
	for _, status := range []int{401, 403, 409, 412, 429, 503} {
		r, sc := strictRig(t)
		sc.answer = func(*client.RecordRequest) error {
			return &client.APIError{Op: "record", Status: status, Message: "no"}
		}
		r.push(auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "x", 200, nil))
		if _, err := r.c.ProcessOnce(context.Background()); err == nil || sc.posts != 1 {
			t.Errorf("HTTP %d: %d posts, %v", status, sc.posts, err)
		}
		sc.answer = nil
		r.drain()
		if obs := r.core.kind("observation"); len(obs) != 1 || sub(obs[0], "resource")["name"] != "x" {
			t.Errorf("HTTP %d: %v", status, obs)
		}
	}
}

// A gap of an object whose content the core refuses is recorded; while one is not, the audit-gap check fails.
func TestAGapIsRecordedOrTheCheckFails(t *testing.T) {
	r, sc := strictRig(t)
	o := configMap("payments", "odd", "10", nil)
	o["stringData"] = map[string]any{"k": "v"}
	long := strings.Repeat("n", 250)
	r.c.gaps.Watched(Change{Kind: "ConfigMap", Namespace: "payments", Name: "odd", RV: "10", Desired: true, At: t0, After: o})
	r.c.gaps.Watched(Change{Kind: "ConfigMap", Namespace: "payments", Name: long, RV: "11", Desired: true, At: t0})
	r.advance(time.Hour)
	gap := func() HealthCheck {
		_ = r.c.HealthOnce(context.Background())
		for _, ch := range r.c.checks(context.Background(), *r.clock) {
			if ch.Name == CheckGap {
				return ch
			}
		}
		t.Fatal("no audit-gap check")
		return HealthCheck{}
	}
	sc.answer = func(req *client.RecordRequest) error {
		if req.Kind == "observation" {
			return &client.APIError{Op: "record", Status: 400, Message: "scope is not one"}
		}
		return nil
	}
	if ch := gap(); ch.OK || !strings.Contains(ch.Detail, "2 gaps could not be recorded") {
		t.Errorf("%+v", ch)
	}
	sc.answer = nil
	if ch := gap(); ch.OK || strings.Contains(ch.Detail, "could not be recorded") {
		t.Errorf("%+v", ch)
	}
	obs := r.core.kind("observation")
	if len(obs) != 2 || len(r.core.kind("assessment")) != 2 {
		t.Fatalf("%d observations", len(obs))
	}
	for _, x := range obs {
		if n := sub(x, "resource")["name"]; n != "odd" && n != long {
			t.Errorf("%v", x)
		}
	}
	r.advance(time.Hour)
	if ch := gap(); !ch.OK {
		t.Errorf("%+v", ch)
	}
}

// A gap that could not be recorded fails the check also while it waits again because the queue's lag grew, and until it is
// recorded or its audit event arrives.
func TestAFailedGapFailsTheCheckWhileItWaits(t *testing.T) {
	for _, end := range []string{"recorded", "audited"} {
		r, sc := strictRig(t)
		r.c.gaps.Watched(Change{Kind: "ConfigMap", Namespace: "payments", Name: "a", RV: "10", Desired: true, At: t0})
		r.advance(time.Hour)
		gap := func() HealthCheck {
			_ = r.c.HealthOnce(context.Background())
			for _, ch := range r.c.checks(context.Background(), *r.clock) {
				if ch.Name == CheckGap {
					return ch
				}
			}
			t.Fatal("no audit-gap check")
			return HealthCheck{}
		}
		sc.answer = func(req *client.RecordRequest) error {
			if req.Kind == "observation" {
				return &client.APIError{Op: "record", Status: 503, Message: "not now"}
			}
			return nil
		}
		if ch := gap(); ch.OK || !strings.Contains(ch.Detail, "1 gaps could not be recorded") {
			t.Errorf("%s: failed: %+v", end, ch)
		}
		posts := sc.posts
		r.advance(-time.Hour) // the queue's oldest event is as old as the change
		r.push(auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "other", 200, nil))
		r.advance(time.Hour)
		if ch := gap(); ch.OK || !strings.Contains(ch.Detail, "1 gaps could not be recorded") {
			t.Errorf("%s: waiting: %+v", end, ch)
		}
		if sc.posts != posts+1 { // the health record alone: the gap waits
			t.Fatalf("%s: %d posts: the gap did not wait", end, sc.posts-posts)
		}
		sc.answer = nil
		if end == "audited" {
			r.c.gaps.Audited("ConfigMap", "payments", "a", "10", t0, *r.clock)
			if ch := gap(); !ch.OK || strings.Contains(ch.Detail, "could not be recorded") {
				t.Errorf("%s: %+v", end, ch)
			}
			continue
		}
		r.drain()
		if ch := gap(); ch.OK || strings.Contains(ch.Detail, "could not be recorded") { // recorded: a gap a moment ago
			t.Errorf("%s: %+v", end, ch)
		}
		if got := r.c.gaps.Unrecorded(); got != 0 {
			t.Errorf("%s: %d unrecorded", end, got)
		}
	}
}

// An object with a field "truncated" of its own is not one that is shortened already: the record without its content
// still names the resource and the actor.
func TestAnObjectWithItsOwnTruncatedField(t *testing.T) {
	r, _ := strictRig(t)
	o := configMap("payments", "odd", "10", nil)
	o["truncated"], o["sha256"] = true, "mine"
	o["spec"] = map[string]any{"stringData": map[string]any{"k": "v-1234"}}
	r.push(auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "odd", 200, map[string]any{"responseObject": o}))
	r.drain()
	obs := r.core.kind("observation")
	if len(obs) != 1 {
		t.Fatalf("%d observations", len(obs))
	}
	after := sub(sub(obs[0], "state_change"), "after")
	if sub(obs[0], "resource")["name"] != "odd" || sub(obs[0], "actor")["subject"] != "jo@example.com" || len(fmt.Sprint(after["sha256"])) < 64 || after["bytes"] == nil {
		t.Errorf("%v", obs[0])
	}
}

// The groups are measured as the core measures them: a character can be six bytes of JSON.
func TestGroupsFitWhateverTheirCharacters(t *testing.T) {
	for name, g := range map[string]string{"control": strings.Repeat("\x01", 1024), "angle": strings.Repeat("<", 1024), "plain": strings.Repeat("g", 1024)} {
		gs := make([]string, 200)
		for i := range gs {
			gs[i] = g
		}
		out := fitGroups(gs)
		b, _ := json.Marshal(out)
		if len(b) > maxAttrs+256 { // and the note
			t.Errorf("%s: %d bytes", name, len(b))
		}
		if n := len(out) - 1; n < 20 || out[n] != fmt.Sprintf("[cut: the first %d of 200 groups]", n) {
			t.Errorf("%s: %d groups, %q", name, n, out[n])
		}
	}
}

// An upgrade: what the version before recorded under the audit id alone is recorded once more at most, and what it held
// is decided, each event of it.
func TestUpgradeFromAuditIDsLosesNothing(t *testing.T) {
	r, _ := strictRig(t)
	e := auditEv("jo@example.com", "kubectl", "update", "configmaps", "payments", "x", 200, nil)
	r.core.ids["observation|k8s-audit-webhook|"+fmt.Sprint(e["auditID"])] = 0 // posted, and stopped before the commit
	r.push(e, e)
	r.drain()
	if n := len(r.core.kind("observation")); n != 1 {
		t.Errorf("%d more observations of the write", n)
	}

	dir := t.TempDir()
	old := newRigIn(t, dir)
	var held []heldEvent
	for i, name := range []string{"one", "two"} {
		b, _ := json.Marshal(auditEv(argo, "argocd", "update", "configmaps", "payments", name, 200, map[string]any{"auditID": "same"}))
		held = append(held, heldEvent{ID: "same", Grant: "clr_x", Payload: b, At: t0, Due: t0.Add(time.Duration(i) * time.Hour)})
	}
	m, _ := json.Marshal(meta{Held: held})
	if err := old.q.Commit(old.q.Cursor(), m); err != nil {
		t.Fatal(err)
	}
	old.q.Close()
	now := newRigIn(t, dir)
	now.advance(time.Minute)
	_, _ = now.c.ProcessOnce(context.Background())
	now.advance(2 * time.Hour)
	_, _ = now.c.ProcessOnce(context.Background())
	if n := len(now.core.kind("observation")); n != 2 || len(now.c.held) != 0 {
		t.Errorf("%d of 2 held events recorded, %d still held", n, len(now.c.held))
	}
}

// One request that two API servers report (an aggregated API) is two events with one audit id. Both are observed, and the
// one that shows the object is attributed by it, in either order. The other one is an out-of-band exception although a
// grant covers the write: known, and written down in docs/observe-k8s/openshift.md. Change this test with that.
func TestAggregatedRequestReportedTwice(t *testing.T) {
	for _, contentFirst := range []bool{true, false} {
		r, _ := strictRig(t)
		cm := stampedConfigMap("clr_1")
		r.grants.gs = []agent.Grant{grantOf(t, r, "clr_1", cm)}
		if err := r.c.d.Lookups.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		front := auditEv(argo, "argocd", "update", "configmaps", "shop", "cfg", 200, nil)
		behind := auditEv(argo, "argocd", "update", "configmaps", "shop", "cfg", 200, map[string]any{"auditID": front["auditID"], "responseObject": cm,
			"stageTimestamp": t0.Add(-time.Millisecond).Format(time.RFC3339Nano)})
		if contentFirst {
			r.push(behind, front)
		} else {
			r.push(front, behind)
		}
		r.drain()
		cleared := 0
		for _, a := range r.core.kind("assessment") {
			if a["coverage"] == "authorized-and-verified" {
				cleared++
			}
		}
		if n := len(r.core.kind("observation")); n != 2 || cleared != 1 {
			t.Errorf("content first %v: %d observations, %d cleared", contentFirst, n, cleared)
		}
		if _, excs := r.pipe.Flush(); len(excs) != 1 || excs[0].Kind != "out-of-band" || excs[0].Severity != "high" || len(excs[0].Events) != 1 {
			t.Errorf("content first %v: %+v", contentFirst, excs)
		}
	}
}
