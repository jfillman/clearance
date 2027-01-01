package collector

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jfillman/clearance/client"
	canonjson "github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/observe/pipeline"
	"github.com/jfillman/clearance/internal/providers/observe-k8s/receiver"
)

// ProviderName is the provider the core registers the collector as (CLEARANCE_PROVIDERS, kinds observation,
// assessment, resolution, observation.health).
const ProviderName = "observe-k8s"

// maxState is the most a state_change side may be (observe.MaxObject is 64 KiB; the rest is headroom).
const maxState = 56 << 10

// vapPrefix is the audit-annotation prefix a ValidatingAdmissionPolicy writes its result under.
const vapPrefix = "validation.policy.admission.k8s.io/"

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) { // never end inside a multi-byte character: the text stays valid UTF-8
		n--
	}
	return s[:n]
}

// level is the audit level of the event as recorded; a Secret's is always Metadata (the receiver cut anything else).
func levelOf(raw map[string]any) string {
	l, _ := raw["level"].(string)
	if l == "" {
		return "Metadata"
	}
	return l
}

// stateSide is one side of state_change: the canonical object, or its digest when it is too large to carry or the core could not
// store it (storable).
func stateSide(o map[string]any, hash string) any {
	if o == nil {
		return nil
	}
	b, _ := json.Marshal(o)
	if len(b) > maxState || !storable(o) {
		return map[string]any{"truncated": true, "sha256": hash, "bytes": len(b)}
	}
	return o
}

// storable is whether the core can seal a record that holds o: no nesting deeper than canon.MaxDepth, no number too long, no NUL
// (evidence.Seal). It is asked before the record is posted, so that the answer does not depend on the core's version. The lists stand
// for the record around o, with room for more.
func storable(o map[string]any) bool {
	b, err := canonjson.Canonical([]any{[]any{[]any{[]any{o}}}})
	if err != nil {
		return false
	}
	v, err := canonjson.Parse(b)
	if err != nil {
		return false
	}
	return evidence.CheckStorable(map[string]any{"object": v}) == nil
}

// observation builds the observation record of an assessed event. A Secret carries no state_change and says its
// source level is Metadata: the object is not in the event (the policy records Secrets at Metadata, the receiver cuts
// anything more), and the record names the Secret and its namespace, not its keys.
func observation(source, level string, complete, verified bool, method string, a *pipeline.Assessment, now time.Time) *client.RecordRequest {
	e := a.Event()
	res := map[string]any{"kind": fit(e.Kind, maxName)}
	if e.Name != "" {
		res["name"] = fit(e.Name, maxName)
	} else {
		res["id"] = "-" // a create by generateName, a deletecollection: the audit event names no object
	}
	if e.Namespace != "" {
		res["namespace"] = fit(e.Namespace, maxName)
	}
	if e.KindGuessed && e.Group != "" {
		// The event did not say the kind and the kind is the resource made singular: the group says which resource it was
		// (the action's api names the resource).
		res["group"] = fit(e.Group, maxName)
	}
	attrs := map[string]any{}
	if len(e.Groups) > 0 {
		attrs["groups"] = fitGroups(e.Groups)
	}
	if e.TaskID != "" {
		attrs["task_id"] = fit(e.TaskID, maxName)
	}
	if e.Subresource != "" {
		attrs["subresource"] = fit(e.Subresource, maxName)
	}
	actor := map[string]any{"subject": fit(e.Subject, maxName), "attributes": attrs}
	if e.Impersonated != "" {
		actor["chain"] = []string{fit(e.Subject, maxName), fit(e.Impersonated, maxName)}
	}
	if e.UserAgent != "" {
		actor["client"] = cut(clean(e.UserAgent), 1000)
	}
	action := map[string]any{"verb": e.Verb, "api": fit(e.API, maxShort), "succeeded": e.Succeeded}
	if !e.Succeeded {
		reason := fmt.Sprintf("HTTP %d", e.Code)
		var keys []string
		for k := range e.AuditAnnotations {
			if strings.HasPrefix(k, vapPrefix) || strings.HasPrefix(k, "authorization.k8s.io/") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			reason += "; " + k + ": " + e.AuditAnnotations[k]
		}
		action["refused_reason"] = cut(clean(reason), 3500)
	} else {
		// A policy in Audit mode lets the request through and says what it would have refused: keep that.
		var keys []string
		for k := range e.AuditAnnotations {
			if strings.HasPrefix(k, vapPrefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for i, k := range keys {
			keys[i] = k + ": " + e.AuditAnnotations[k]
		}
		if len(keys) > 0 {
			action["admission_audit"] = cut(clean(strings.Join(keys, "; ")), 3500)
		}
	}
	if e.Monitoring {
		action["protects_monitoring"] = true
	}
	if method == "" {
		method = "kube-apiserver audit event"
	}
	src := map[string]any{"name": source, "event_id": e.ID, "level": cut(clean(level), 64)}
	rec := client.ProviderEvent{
		Scope: client.String(e.Scope), Source: src, Resource: res, Actor: actor, Action: action,
		Integrity: map[string]any{"sourceVerified": verified, "completenessClaimed": complete,
			"method": method},
		Times: map[string]any{"observed": ts(e.Time), "delivered": ts(now)},
	}
	if !secretKind(e.Kind) && (e.Before != nil || e.After != nil) {
		rec.StateChange = map[string]any{"before": stateSide(e.Before, e.BeforeHash), "after": stateSide(e.After, e.AfterHash)}
	} else if secretKind(e.Kind) {
		src["level"] = "Metadata"
	}
	corr := map[string]any{}
	if e.TaskID != "" {
		corr["task_id"] = fit(e.TaskID, maxShort)
	}
	if a.Grant != "" && (a.Outcome == pipeline.OutcomeCleared || claimsGrant(e, a.Grant)) {
		corr["grant"] = fit(a.Grant, maxShort)
	}
	if len(corr) > 0 {
		rec.Correlation = corr
	}
	return &client.RecordRequest{Kind: "observation", Record: rec}
}

// secretKind: a kind the core takes for a Secret's, whichever API group it is in: no content, and level Metadata.
func secretKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "secret", "secrets", "secretlist":
		return true
	}
	return false
}

// claimsGrant: the object itself names the grant (a stamp annotation), as opposed to the grant being found by the
// collector's own lookup of what a grant lists.
func claimsGrant(e *pipeline.Event, grant string) bool {
	for _, v := range e.ObjAnnotations {
		if v == grant {
			return true
		}
	}
	return false
}

// assessment is what was made of the observation at seq.
func assessment(a *pipeline.Assessment, seq int64) *client.RecordRequest {
	detail := fmt.Sprintf("[%s] %s", a.Severity, a.Detail)
	if a.Confidence != "" {
		detail += " (confidence: " + a.Confidence + ")"
	}
	if len(a.Diff) > 0 {
		detail += "; diff: " + strings.Join(a.Diff, "; ")
	}
	at := map[string]any{"signal": a.Signal, "detail": cut(clean(detail), 3900)}
	if a.Grant != "" {
		at["grant"] = fit(a.Grant, maxName)
	}
	return &client.RecordRequest{Kind: "assessment", Record: client.ProviderEvent{
		Scope: client.String(a.Scope), About: map[string]any{"seq": seq},
		Coverage: client.String(a.Coverage), Tier: &a.Tier,
		RuleSet:     map[string]any{"name": a.RuleSet.Name, "version": a.RuleSet.Version},
		Attribution: at}}
}

// resolutionReverted is the resolution of an apply-and-revert the pipeline folded into one exception.
func resolutionReverted(scope string, seq int64, note string) *client.RecordRequest {
	return &client.RecordRequest{Kind: "resolution", Record: client.ProviderEvent{
		Scope: client.String(scope), About: map[string]any{"seq": seq},
		Resolution: map[string]any{"state": "reverted", "cause": "unattributed", "by": ProviderName, "note": cut(clean(note), 3900)}}}
}

// resolutionStillLive is the collector's own first resolution of a change it did not see put back.
func resolutionStillLive(scope string, seq int64) *client.RecordRequest {
	return &client.RecordRequest{Kind: "resolution", Record: client.ProviderEvent{
		Scope: client.String(scope), About: map[string]any{"seq": seq},
		Resolution: map[string]any{"state": "still-live", "by": ProviderName}}}
}

// HealthCheck is one check of a health record.
type HealthCheck struct {
	Name   string
	OK     bool
	Detail string
}

func healthRecord(scope, source, state string, checks []HealthCheck, every time.Duration) *client.RecordRequest {
	cs := make([]any, 0, len(checks))
	for _, c := range checks {
		m := map[string]any{"name": c.Name, "ok": c.OK}
		if c.Detail != "" {
			m["detail"] = cut(c.Detail, 3900)
		}
		cs = append(cs, m)
	}
	return &client.RecordRequest{Kind: "observation.health", Record: client.ProviderEvent{
		Scope: client.String(scope), Source: map[string]any{"name": source},
		Health: map[string]any{"state": state, "checks": cs, "interval_seconds": int(every / time.Second)}}}
}

// gapObservation and its assessment: a change the watch stream showed and no audit event reported. There is no actor:
// the source is the API server's watch, not its audit log, so the record says what changed and that nobody was
// recorded changing it.
func gapObservation(scope, source string, ch Change, hash func(map[string]any) string, now time.Time) *client.RecordRequest {
	res := map[string]any{"kind": fit(ch.Kind, maxName), "name": fit(ch.Name, maxName)}
	if ch.Namespace != "" {
		res["namespace"] = fit(ch.Namespace, maxName)
	}
	verb := "update"
	switch {
	case ch.Created:
		verb = "create"
	case ch.Deleted:
		verb = "delete"
	}
	rec := client.ProviderEvent{
		Scope: client.String(scope),
		Source: map[string]any{"name": source, "level": "watch",
			"event_id": receiver.Identifier("gap:" + scope + ":" + ch.Kind + "/" + ch.Namespace + "/" + ch.Name + ":" + ch.RV)},
		Resource: res,
		Actor:    map[string]any{"subject": "unknown (no audit event)"},
		Action:   map[string]any{"verb": verb, "api": fit("watch."+strings.ToLower(ch.Kind), maxShort), "succeeded": true},
		Integrity: map[string]any{"sourceVerified": false, "completenessClaimed": false,
			"method": "watch stream change with no audit event"},
		Times: map[string]any{"observed": ts(ch.At), "delivered": ts(now)},
	}
	if secretKind(ch.Kind) {
		rec.Source["level"] = "Metadata"
	}
	if !secretKind(ch.Kind) && (ch.Before != nil || ch.After != nil) {
		rec.StateChange = map[string]any{"before": stateSide(canon(ch.Before), hashOf(hash, ch.Before)), "after": stateSide(canon(ch.After), hashOf(hash, ch.After))}
	}
	return &client.RecordRequest{Kind: "observation", Record: rec}
}

func hashOf(h func(map[string]any) string, o map[string]any) string {
	if o == nil {
		return ""
	}
	return h(o)
}

// canon drops what is not desired state from a watch object (status, managed fields) for the record.
func canon(o map[string]any) map[string]any {
	if o == nil {
		return nil
	}
	out := make(map[string]any, len(o))
	for k, v := range o {
		if k == "status" {
			continue
		}
		out[k] = v
	}
	if m, ok := o["metadata"].(map[string]any); ok {
		mm := make(map[string]any, len(m))
		for k, v := range m {
			if !slices.Contains([]string{"managedFields", "resourceVersion", "uid", "generation", "creationTimestamp", "selfLink"}, k) {
				mm[k] = v
			}
		}
		out["metadata"] = mm
	}
	return out
}

func gapAssessment(scope string, seq int64, ch Change, rs pipeline.RuleSetRef, grace time.Duration) *client.RecordRequest {
	tier := 1
	return &client.RecordRequest{Kind: "assessment", Record: client.ProviderEvent{
		Scope: client.String(scope), About: map[string]any{"seq": seq}, Coverage: client.String("observed-not-attributed"), Tier: &tier,
		RuleSet: map[string]any{"name": rs.Name, "version": rs.Version},
		Attribution: map[string]any{"signal": "audit-gap", "detail": cut(clean(fmt.Sprintf(
			"[high] %s/%s/%s changed (resourceVersion %s) and the audit feed reported no write to it within %s: the policy dropped it, "+
				"the webhook lost it, or the feed was down. Who changed it is not known.", ch.Kind, ch.Namespace, ch.Name, ch.RV, grace)), 3900)}}}
}
