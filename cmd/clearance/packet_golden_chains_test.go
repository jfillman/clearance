package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"strings"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/observe"
	"github.com/jfillman/clearance/internal/receipt"
	"github.com/jfillman/clearance/internal/store"
)

// The fixed chains of the packet goldens (packet_golden_test.go). Everything in them is written out: times, ids, keys and
// bytes. Nothing may come from a clock or a random source, or the goldens change between runs.

const (
	goldFrom = "2026-10-10T00:00:00Z"
	goldTo   = "2026-11-09T00:00:00Z"
	goldNow  = "2026-11-09T06:00:00Z"
	goldVer  = "golden"

	goldChA = "ch-00000000000000a1"
	goldChB = "ch-00000000000000b2"
	goldChC = "ch-00000000000000c3"
)

// goldStep is one record to append. mark names its seq, so a case can put a checkpoint there.
type goldStep struct {
	w    evidence.Writer
	ev   store.Event
	mark string
}

type goldChain struct {
	name  string
	steps []goldStep
	// atts are change id -> the stored attestation bundle. The bytes are written in jsonb's own output form (keys by
	// length then bytes, a space after ':' and ','), so Postgres hands back what was put and every store gives one packet.
	atts map[string]string
}

func (c *goldChain) add(w evidence.Writer, ev store.Event) {
	c.steps = append(c.steps, goldStep{w: w, ev: ev})
}

func (c *goldChain) mark(name string) { c.steps[len(c.steps)-1].mark = name }

func goldWriterOf(name string, verified ...string) evidence.Writer {
	w := evidence.Writer{Provider: evidence.Provider{Name: name, Version: "1.0.0"}, Verified: maps.Clone(evidence.ProviderVerified)}
	for _, v := range verified {
		w.Verified[v] = true
	}
	return w
}

var (
	goldCore     = evidence.Core("golden")
	goldCoreMark = goldWriterOf(evidence.CoreProviderName, "tool", "revocation", "receipt")
	goldGate     = goldWriterOf("deploy-provider")
	goldObs      = goldWriterOf("audit-observer")
	goldObsTier  = goldWriterOf("audit-observer", "tier")
)

func goldHex(c byte) string { return strings.Repeat(string(c), 64) }

func goldNum(n int64) json.Number { return json.Number(fmt.Sprint(n)) }

func goldGateEv(ts, tool, app, env, cluster string, extra map[string]any) store.Event {
	ev := store.Event{"ts": ts, "tool": tool, "boundary": "deployment", "principal": "policy", "agent": nil, "decision": "allow",
		"target": app + "/" + env, "args_sha256": goldHex('0'), "result": tool, "app": app,
		"destination": map[string]any{"cluster": cluster, "environment": env}}
	maps.Copy(ev, extra)
	return ev
}

func goldChange(id, app, env, cluster string, tier int64) map[string]any {
	return map[string]any{"id": id, "app": app, "env": env, "cluster": cluster, "head": goldHex('a')[:40], "tree": goldHex('b'), "tier": goldNum(tier)}
}

func goldObsEv(ts, scope, api string, extra map[string]any) store.Event {
	ev := store.Event{"ts": ts, "tool": "observation", "boundary": "deployment", "coverage": "observed-not-attributed", "scope": scope,
		"source":   map[string]any{"name": "cloudtrail", "event_id": scope + "-" + api + "-" + ts},
		"resource": map[string]any{"kind": "Bucket", "name": "made-up"}, "actor": map[string]any{"subject": "arn:aws:iam::111122223333:user/ops"},
		"action": map[string]any{"verb": "write", "api": api, "succeeded": true}, "args_sha256": goldHex('0'), "decision": "allow", "result": "observed"}
	maps.Copy(ev, extra)
	return ev
}

func goldHealth(ts, scope, source, state string, interval int64, checks ...any) store.Event {
	if len(checks) == 0 {
		checks = []any{map[string]any{"name": "trail-enabled", "ok": state == "healthy"}}
	}
	return store.Event{"ts": ts, "tool": "observation.health", "boundary": "deployment", "coverage": "observed-not-attributed", "scope": scope,
		"source": map[string]any{"name": source}, "health": map[string]any{"state": state, "interval_seconds": goldNum(interval), "checks": checks},
		"args_sha256": goldHex('0'), "decision": "allow", "result": "health"}
}

// goldAbout is an assessment, resolution or verification of the record at seq about.
func goldAbout(ts, tool, scope string, about int, extra map[string]any) store.Event {
	ev := store.Event{"ts": ts, "tool": tool, "boundary": "deployment", "coverage": "observed-not-attributed", "scope": scope,
		"about": map[string]any{"seq": goldNum(int64(about))}, "args_sha256": goldHex('0'), "decision": "allow", "result": tool}
	maps.Copy(ev, extra)
	return ev
}

// last is the seq of the record just added.
func (c *goldChain) last() int { return len(c.steps) - 1 }

func goldEmpty() *goldChain { return &goldChain{name: "empty"} }

func goldNothingInWindow() *goldChain {
	c := &goldChain{name: "nothing-in-window"}
	c.add(goldObs, goldHealth("2026-09-01T00:00:00Z", "acct-one", "cloudtrail", "healthy", 60))
	c.add(goldCore, goldGateEv("2026-09-02T00:00:00Z", "deploy.clear", "app-one", "prod", "cluster-one", map[string]any{"change": goldChange(goldChA, "app-one", "prod", "cluster-one", 2)}))
	c.add(goldObs, goldObsEv("2026-09-03T00:00:00Z", "acct-one", "PutBucketPolicy", nil))
	c.add(goldObs, goldAbout("2026-11-09T01:00:00Z", "assessment", "acct-one", c.last(), map[string]any{"coverage": "out-of-band-detected"}))
	return c
}

// goldOutOfOrder has ts that do not follow seq: records outside the window between records inside it, a clearance dated
// before its request, and health and policy records out of order.
func goldOutOfOrder() *goldChain {
	c := &goldChain{name: "out-of-order-ts"}
	pol := func(ref string) map[string]any { return map[string]any{"ref": ref, "version": "gate-1+" + ref} }
	ch := goldChange(goldChA, "app-one", "prod", "cluster-one", 2)
	c.add(goldObs, goldHealth("2026-10-20T00:00:00Z", "acct-one", "cloudtrail", "healthy", 86400))
	c.add(goldCore, goldGateEv("2026-11-01T00:00:00Z", "deploy.request", "app-one", "prod", "cluster-one", map[string]any{"change": ch, "policy": pol("aaa")}))
	c.add(goldCore, goldGateEv("2026-09-01T00:00:00Z", "deploy.request", "app-two", "dev", "cluster-two", map[string]any{"change": goldChange(goldChB, "app-two", "dev", "cluster-two", 1), "policy": pol("bbb")}))
	c.add(goldCore, goldGateEv("2026-10-12T00:00:00Z", "deploy.clear", "app-one", "prod", "cluster-one", map[string]any{"change": ch, "policy": pol("ccc")}))
	c.add(goldObs, goldObsEv("2026-12-01T00:00:00Z", "acct-one", "DeleteRole", nil))
	c.add(goldGate, goldGateEv("2026-10-11T00:00:00Z", "deploy.outcome", "app-one", "prod", "cluster-one", map[string]any{"change": ch,
		"outcome": map[string]any{"applied": true, "health": "Healthy"}}))
	c.add(goldObs, goldHealth("2026-10-15T00:00:00Z", "acct-one", "cloudtrail", "degraded", 86400))
	c.add(goldObs, goldHealth("2026-10-01T00:00:00Z", "acct-one", "cloudtrail", "healthy", 86400))
	c.add(goldObs, goldObsEv("2026-10-14T00:00:00Z", "acct-one", "PutBucketPolicy", nil))
	c.add(goldCore, goldGateEv("2026-11-10T00:00:00Z", "deploy.revoke", "app-two", "dev", "cluster-two", map[string]any{"change": goldChange(goldChB, "app-two", "dev", "cluster-two", 1)}))
	c.add(goldCore, goldGateEv("2026-10-10T00:00:00Z", "deploy.request", "app-two", "dev", "cluster-two", map[string]any{"change": goldChange(goldChC, "app-two", "dev", "cluster-two", 1), "policy": pol("aaa")}))
	return c
}

// goldLateVerdicts has assessments, resolutions, verifications and re-clearances dated after the window.
func goldLateVerdicts() *goldChain {
	c := &goldChain{name: "late-verdicts"}
	ch := goldChange(goldChA, "app-one", "prod", "cluster-one", 2)
	c.add(goldObs, goldHealth("2026-10-09T00:00:00Z", "acct-one", "cloudtrail", "healthy", 5184000))
	c.add(goldObs, goldObsEv("2026-10-20T00:00:00Z", "acct-one", "PutBucketPolicy", nil))
	o1 := c.last()
	c.add(goldObs, goldObsEv("2026-10-21T00:00:00Z", "acct-one", "DeleteRole", nil))
	o2 := c.last()
	c.add(goldGate, goldGateEv("2026-10-22T00:00:00Z", "deploy.exception", "app-one", "prod", "cluster-one", map[string]any{"change": ch,
		"coverage": "out-of-band-detected", "exception": map[string]any{"kind": "out-of-band", "detail": "made up"}}))
	c.add(goldCore, goldGateEv("2026-10-23T00:00:00Z", "deploy.revoke", "app-one", "prod", "cluster-one", map[string]any{"change": ch}))
	// Past the window from here.
	c.add(goldObs, goldAbout("2026-11-09T01:00:00Z", "assessment", "acct-one", o1, map[string]any{"coverage": "authorized-and-verified"}))
	c.add(goldObs, goldAbout("2026-11-09T01:00:01Z", "assessment", "acct-one", o2, map[string]any{"coverage": "out-of-band-detected"}))
	c.add(goldObs, goldAbout("2026-11-09T01:00:02Z", "resolution", "acct-one", o2, map[string]any{"principal": "user:ops",
		"resolution": map[string]any{"state": "reverted", "cause": "human-initiated"}}))
	c.add(goldObs, goldAbout("2026-11-09T01:00:03Z", "observation.verification", "acct-one", o1, nil))
	c.add(goldCore, goldGateEv("2026-11-09T02:00:00Z", "deploy.clear", "app-one", "prod", "cluster-one", map[string]any{"change": ch}))
	c.add(goldObs, goldHealth("2026-11-09T02:00:01Z", "acct-one", "cloudtrail", "blind", 60))
	c.add(goldObs, goldAbout("2026-11-09T03:00:00Z", "assessment", "acct-one", o2, map[string]any{"coverage": "attempted-refused"}))
	return c
}

// goldReceipt is a packet.receipt record. The envelope's signature is made up: the packet reads the payload and leaves
// the signature to `clearance verify`, and a real ECDSA signature would differ on every run.
func goldReceipt(ts, recipient, keyID string, digest byte) store.Event {
	d := goldHex(digest)
	raw, err := json.Marshal(receipt.Payload{Type: receipt.Type, PacketID: "pk-" + d[:32], PacketDigest: d, Delivery: "dl-3", Recipient: recipient,
		Engagement: "made-up review", Mappings: []string{"soc2/2017"}, Verdict: receipt.Accepted, ControlNotes: map[string]string{}, SignedAt: "2026-10-01T00:00:00Z"})
	if err != nil {
		panic(err)
	}
	return store.Event{"ts": ts, "tool": "packet.receipt", "boundary": "deployment", "principal": recipient, "decision": "allow",
		"args_sha256": goldHex('0'), "result": "receipt",
		"receipt": map[string]any{"key_id": keyID, "payload_sha256": fmt.Sprintf("%x", sha256.Sum256(raw)),
			"envelope": map[string]any{"payloadType": receipt.PayloadType, "payload": base64.StdEncoding.EncodeToString(raw),
				"signatures": []any{map[string]any{"keyid": keyID, "sig": "bWFkZS11cA=="}}}}}
}

func goldRevocation(ts, recipient, keyID string) store.Event {
	return store.Event{"ts": ts, "tool": "assurance.key.revoke", "boundary": "deployment", "principal": "user:admin", "decision": "allow",
		"args_sha256": goldHex('0'), "result": "revoked",
		"revocation": map[string]any{"kind": "recipient-key", "recipient": recipient, "key_id": keyID, "as_of": "2026-10-02T00:00:00Z"}}
}

// goldReceipts has receipts and revocations before, inside and after the window, a receipt recorded twice and a second
// revocation of one key.
func goldReceipts() *goldChain {
	c := &goldChain{name: "receipts-revocations"}
	c.add(goldCoreMark, goldReceipt("2026-09-01T00:00:00Z", "auditor-one", "key-one", '1'))
	c.add(goldCore, goldGateEv("2026-10-12T00:00:00Z", "deploy.clear", "app-one", "prod", "cluster-one", map[string]any{"change": goldChange(goldChA, "app-one", "prod", "cluster-one", 2)}))
	c.add(goldCoreMark, goldReceipt("2026-10-13T00:00:00Z", "auditor-one", "key-one", '1'))
	c.add(goldCore, goldGateEv("2026-10-14T00:00:00Z", "deploy.clear", "app-one", "prod", "cluster-one", map[string]any{"change": goldChange(goldChB, "app-one", "prod", "cluster-one", 2)}))
	c.add(goldCoreMark, goldReceipt("2026-11-09T01:00:00Z", "auditor-two", "key-two", '2'))
	c.add(goldCoreMark, goldRevocation("2026-11-09T02:00:00Z", "auditor-one", "key-one"))
	c.add(goldCoreMark, goldRevocation("2026-11-09T03:00:00Z", "auditor-one", "key-one"))
	c.add(goldCoreMark, goldRevocation("2026-11-09T04:00:00Z", "auditor-unused", "key-three"))
	return c
}

// goldBreakGlass has windows opened inside the packet's window and closed after it, and opened before and closed inside.
func goldBreakGlass() *goldChain {
	c := &goldChain{name: "breakglass-closed-outside"}
	bg := func(ts, tool, id string, extra map[string]any) store.Event {
		ev := goldGateEv(ts, tool, "app-one", "prod", "cluster-one", map[string]any{"principal": "user:ops", "reason": "made up",
			"breakglass": map[string]any{"id": id, "cluster": "cluster-one", "env": "prod", "app": "app-one", "expires_at": "2026-11-09T02:00:00Z", "closed_by": "admin"}})
		maps.Copy(ev, extra)
		return ev
	}
	closed := func(from, to string) map[string]any {
		return map[string]any{"window": map[string]any{"from": from, "to": to}, "reported": goldNum(1), "changes": []any{}}
	}
	c.add(goldCore, bg("2026-10-09T23:00:00Z", "breakglass.open", "bg-early", nil))
	c.add(goldCore, bg("2026-10-10T01:00:00Z", "breakglass.close", "bg-early", closed("2026-10-09T23:00:00Z", "2026-10-10T01:00:00Z")))
	c.add(goldCore, bg("2026-11-08T23:00:00Z", "breakglass.open", "bg-late", nil))
	c.add(goldGate, goldGateEv("2026-11-08T23:10:00Z", "deploy.exception", "app-one", "prod", "cluster-one", map[string]any{"coverage": "break-glass",
		"breakglass": map[string]any{"id": "bg-late"}, "exception": map[string]any{"kind": "out-of-band", "detail": "made up"}}))
	c.add(goldCore, bg("2026-11-09T01:00:00Z", "breakglass.close", "bg-late", closed("2026-11-08T23:00:00Z", "2026-11-09T01:00:00Z")))
	return c
}

// goldMixed is the chain of the view, scope, filter, checkpoint and stream cases: two apps, two scopes, every exception
// class, a change with a stored bundle and one without.
func goldMixed() *goldChain {
	c := &goldChain{name: "mixed", atts: map[string]string{
		goldChA: `{"note": "made-up bundle", "mediaType": "application/vnd.dev.sigstore.bundle+json"}`}}
	a := goldChange(goldChA, "app-one", "prod", "cluster-one", 2)
	b := goldChange(goldChB, "app-two", "dev", "cluster-two", 3)
	one := func(ts, tool string, extra map[string]any) store.Event {
		return goldGateEv(ts, tool, "app-one", "prod", "cluster-one", extra)
	}
	two := func(ts, tool string, extra map[string]any) store.Event {
		return goldGateEv(ts, tool, "app-two", "dev", "cluster-two", extra)
	}
	filtered := `{"schema":"` + observe.FilteredSchema + `","since":"2026-10-11T00:00:00Z","until":"2026-10-12T00:00:00Z","rule_set":"default@1",` +
		`"filtered":[{"rule":"reads","count":7,"why":"reads change nothing"},{"rule":"own","count":3}],"events":10}`
	person := func(sub string) map[string]any {
		return map[string]any{"sub": sub, "iss": "https://idp.example", "person": sub, "role": "approver", "kind": "person", "at": "2026-10-12T08:00:00Z"}
	}

	c.add(goldObs, goldHealth("2026-10-09T23:00:00Z", "acct-one", "cloudtrail", "healthy", 5184000))
	c.add(goldObs, goldHealth("2026-10-09T23:00:00Z", "acct-one", "config", "healthy", 5184000))
	c.add(goldObs, goldHealth("2026-10-09T23:00:00Z", "cluster-one", "k8s-audit", "healthy", 86400))
	c.add(goldCore, store.Event{"ts": "2026-10-09T23:30:00Z", "tool": "definition.load", "boundary": "runtime", "target": "agent-one", "args_sha256": goldHex('d'), "decision": "allow", "result": "loaded"})
	c.add(goldCore, one("2026-10-10T01:00:00Z", "deploy.config", map[string]any{"enforcement": "enforce", "principal": "user:admin"}))
	for i, ts := range []string{"2026-10-10T08:00:00Z", "2026-10-10T08:01:00Z"} {
		c.add(goldCore, store.Event{"ts": ts, "tool": "repo.pr.open", "boundary": "runtime", "principal": "runs/one", "agent": "agent-one", "model_version": "made-up-1",
			"session": "s-1", "decision": "allow", "target": "org/repo", "args_sha256": goldHex(byte('1' + i)), "result": "ok"})
	}
	c.add(goldCore, store.Event{"ts": "2026-10-10T08:02:00Z", "tool": "repo.pr.merge", "boundary": "runtime", "principal": "runs/one", "agent": "agent-one",
		"decision": "deny", "rule": "R006", "target": "org/repo", "args_sha256": goldHex('4'), "result": "not permitted"})
	c.add(goldGate, store.Event{"ts": "2026-10-11T00:00:00Z", "tool": "tool.call", "boundary": "runtime", "coverage": "coverage-unavailable", "principal": "runs/one",
		"agent": "agent-one", "target": "repo.pr.list", "args_sha256": goldHex('5'), "decision": "allow", "result": "read in an outage"})
	c.add(goldObs, goldHealth("2026-10-11T12:00:00Z", "acct-one", "cloudtrail", "healthy", 5184000, map[string]any{"name": observe.FilteredCheck, "ok": true, "detail": filtered}))

	c.add(goldCore, one("2026-10-12T07:00:00Z", "deploy.request", map[string]any{"change": a, "agent": "agent-one", "operational_class": []any{"availability"},
		"policy": map[string]any{"ref": "clearance.yaml@aaa111", "version": "gate-1+aaa111"}}))
	c.add(goldCore, one("2026-10-12T08:05:00Z", "deploy.clear", map[string]any{"change": a, "agent": "agent-one", "cleared_by": "approvals",
		"approvals": []any{person("alice"), person("bob")}}))
	c.add(goldGate, one("2026-10-12T08:20:00Z", "deploy.outcome", map[string]any{"change": a,
		"outcome": map[string]any{"applied": true, "health": "Healthy", "rollback": map[string]any{"available": true, "used": false}}}))
	c.add(goldCore, one("2026-10-12T08:21:00Z", "deploy.attestation", map[string]any{"change": a,
		"attestation": map[string]any{"digest": goldHex('9'), "backend": "keyless"}}))

	c.add(goldObs, goldObsEv("2026-10-14T09:00:00Z", "acct-one", "PutBucketPolicy", nil))
	c.add(goldObs, goldAbout("2026-10-14T09:00:05Z", "assessment", "acct-one", c.last(), map[string]any{"coverage": "authorized-and-verified", "tier": goldNum(1)}))
	c.add(goldCore, two("2026-10-15T07:00:00Z", "deploy.request", map[string]any{"change": b, "policy": map[string]any{"ref": "clearance.yaml@bbb222", "version": "gate-1+bbb222"}}))
	c.add(goldCore, two("2026-10-15T07:01:00Z", "deploy.clear", map[string]any{"change": b, "cleared_by": "policy", "approvals": []any{}}))
	c.add(goldGate, two("2026-10-15T07:30:00Z", "deploy.outcome", map[string]any{"change": b, "outcome": map[string]any{"applied": false, "error": "made-up failure"}}))
	c.add(goldCore, two("2026-10-15T07:31:00Z", "deploy.attestation", map[string]any{"change": b,
		"attestation": map[string]any{"digest": goldHex('8'), "backend": "keyless"}}))
	c.mark("cp") // the mid-window checkpoint covers up to here
	c.add(goldCore, two("2026-10-16T00:00:00Z", "deploy.request", map[string]any{"change": goldChange(goldChC, "app-two", "dev", "cluster-two", 1), "decision": "deny", "rule": "DG-UNREGISTERED"}))

	c.add(goldObs, goldObsEv("2026-10-30T09:00:00Z", "acct-one", "AuthorizeSecurityGroupIngress", map[string]any{"state_change": map[string]any{"before": "closed", "after": "open"}}))
	o2 := c.last()
	c.add(goldObs, goldAbout("2026-10-30T09:00:05Z", "assessment", "acct-one", o2, map[string]any{"coverage": "out-of-band-detected"}))
	c.add(goldObs, goldAbout("2026-10-30T12:00:00Z", "resolution", "acct-one", o2, map[string]any{"principal": "user:ops",
		"resolution": map[string]any{"state": "reverted", "cause": "human-initiated", "by": "user:ops", "note": "made up"}}))
	c.add(goldObsTier, goldObsEv("2026-11-01T01:00:00Z", "acct-one", "StopLogging", map[string]any{"tier": goldNum(3)}))
	c.add(goldObs, goldObsEv("2026-11-01T02:00:00Z", "cluster-one", "patch", map[string]any{"correlation": map[string]any{"grant": "g-1"}}))
	c.add(goldObs, goldAbout("2026-11-01T02:00:05Z", "assessment", "cluster-one", c.last(), map[string]any{"coverage": "observed-not-attributed"}))
	c.add(goldObs, goldAbout("2026-11-01T02:01:00Z", "observation.verification", "cluster-one", c.last()-1, nil))
	c.add(goldObs, store.Event{"ts": "2026-11-01T03:00:00Z", "tool": "observation.audit-gap", "boundary": "deployment", "scope": "acct-one",
		"source": map[string]any{"name": "cloudtrail"}, "gap": map[string]any{"state": "open", "reason": "lost"}, "args_sha256": goldHex('0'), "decision": "allow", "result": "gap"})

	bg := map[string]any{"id": "bg-1", "cluster": "cluster-one", "env": "prod", "app": "app-one", "expires_at": "2026-11-02T11:00:00Z", "closed_by": "admin"}
	c.add(goldCore, one("2026-11-02T10:00:00Z", "breakglass.open", map[string]any{"principal": "user:ops", "reason": "made up", "breakglass": bg}))
	c.add(goldGate, one("2026-11-02T10:20:00Z", "deploy.exception", map[string]any{"coverage": "break-glass", "breakglass": map[string]any{"id": "bg-1"},
		"exception": map[string]any{"kind": "out-of-band", "objects": []any{map[string]any{"kind": "Deployment", "namespace": "ns", "name": "web"}}, "detail": "made up"}}))
	c.add(goldCore, one("2026-11-02T10:59:00Z", "breakglass.close", map[string]any{"principal": "user:ops", "breakglass": bg,
		"window": map[string]any{"from": "2026-11-02T10:00:00Z", "to": "2026-11-02T10:59:00Z"}, "reported": goldNum(1), "changes": []any{}}))
	for i, kind := range []string{"attempted-refused", "monitoring-protection", "untraced-apply"} {
		cov := []string{"attempted-refused", "out-of-band-detected", "out-of-band-detected"}[i]
		c.add(goldGate, one(fmt.Sprintf("2026-11-03T0%d:00:00Z", i), "deploy.exception", map[string]any{"coverage": cov,
			"exception": map[string]any{"kind": kind, "actor": "user:someone", "detail": "made up"}}))
	}
	c.add(goldCore, one("2026-11-04T00:00:00Z", "deploy.exception", map[string]any{"coverage": "out-of-band-detected", "exception": map[string]any{"kind": "gate-exemption",
		"exemption": map[string]any{"application": "web", "rule": "R1", "expires": "2026-12-01", "reason": "made up", "state": "active"}}}))
	c.add(goldGate, two("2026-11-05T00:00:00Z", "deploy.recorded", map[string]any{"coverage": "recorded-not-gated", "enforcement": "record-only"}))
	c.add(goldGate, two("2026-11-06T02:00:00Z", "deploy.degraded", map[string]any{"coverage": "coverage-unavailable",
		"outage": map[string]any{"from": "2026-11-06T01:00:00Z", "to": "2026-11-06T01:30:00Z"}, "outage_policy": map[string]any{"action": "allow", "conforms": true}}))
	c.add(goldGate, store.Event{"ts": "2026-11-07T05:00:00Z", "tool": "federated.decision", "boundary": "runtime", "coverage": "observed-not-attributed", "principal": "hub",
		"source": map[string]any{"name": "other-gateway", "event_id": "e-1", "correlated": false}, "target": "mcp/tool", "decision": "allow", "args_sha256": goldHex('7'), "result": "x"})
	c.add(goldCore, store.Event{"ts": "2026-11-08T00:00:00Z", "tool": "sync.accepted", "boundary": "deployment", "principal": "sender",
		"args_sha256": goldHex('0'), "decision": "allow", "result": "accepted",
		"sync": map[string]any{"stream": "site-z", "count": goldNum(7), "head_hash": goldHex('c')}})
	c.add(goldCore, one("2026-11-08T01:00:00Z", "deploy.expire", map[string]any{"change": b}))
	return c
}

// goldCoreFlip is a flip the core wrote, held by the collector's degraded records, with the window starting after the
// flip. NOT in the golden set yet: the fix on branch packet-carry-core-flip changes which records such a packet carries,
// and so its bytes. It runs only with CLEARANCE_GOLDEN_CORE_FLIP=1; once that fix is in, drop the gate in
// TestPacketGoldens and generate its golden.
func goldCoreFlip() *goldChain {
	c := &goldChain{name: "core-flip"}
	c.add(goldObs, goldHealth("2026-10-09T20:00:00Z", "acct-one", "cloudtrail", "healthy", 86400))
	c.add(goldObsTier, goldObsEv("2026-10-09T21:00:00Z", "acct-one", "StopLogging", map[string]any{"tier": goldNum(3)}))
	flip := goldHealth("2026-10-09T21:00:00Z", "acct-one", "cloudtrail", "blind", 86400, map[string]any{"name": "monitoring-protection", "ok": false})
	flip["about"] = map[string]any{"seq": goldNum(int64(c.last()))}
	c.add(goldCore, flip)
	c.add(goldObs, goldHealth("2026-10-09T22:00:00Z", "acct-one", "cloudtrail", "degraded", 86400)) // the last one before the window
	c.add(goldObs, goldHealth("2026-10-10T12:00:00Z", "acct-one", "cloudtrail", "degraded", 86400))
	c.add(goldObs, goldHealth("2026-10-11T12:00:00Z", "acct-one", "cloudtrail", "healthy", 5184000))
	return c
}
