// Package chaingen appends a deterministic, realistically sized evidence chain to a store through the normal
// append path (store.Tx.Append, so every record is sealed and hash-chained exactly as in production).
//
// It is test tooling for the start-time benchmarks (internal/store/pg): only _test files import it, and no
// production package may.
//
// The mix is 60% decisions (tool.call, model.call and session.open records shaped like internal/decide's), 15%
// outcomes (deploy.outcome records) and 25% observations (the observation kind with its nested resource, actor,
// action, integrity and times objects). A decision record is about 600 bytes canonical, an outcome about 700 and an
// observation about 1.1 KB.
package chaingen

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// Batch is how many records one transaction appends.
const Batch = 500

// Writer seals the generated records.
var Writer = evidence.Writer{Provider: evidence.Provider{Name: "clearance", Version: "0.0.0-bench"}}

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Event returns the i'th record's event. The same i always gives the same event.
func Event(i int64) store.Event {
	r := rand.New(rand.NewPCG(uint64(i), 0x9e3779b97f4a7c15))
	ts := t0.Add(time.Duration(i) * 250 * time.Millisecond).Format("2006-01-02T15:04:05Z")
	args := digest(fmt.Sprintf("args-%d", i))
	session := fmt.Sprintf("s-%d", i/40)
	task := fmt.Sprintf("t-%d", i/40)
	principal := fmt.Sprintf("system:serviceaccount:agents:agent-%d", r.IntN(50))
	app := fmt.Sprintf("app-%d", r.IntN(200))
	switch p := r.IntN(100); {
	case p < 60: // decision
		tools := []string{"tool.call", "model.call", "session.open", "kubectl.apply", "git.push", "http.fetch"}
		tool := tools[r.IntN(len(tools))]
		ev := store.Event{"ts": ts, "task_id": task, "session": session, "parent": nil, "principal": principal,
			"agent": "agent-" + fmt.Sprint(r.IntN(50)), "tool": tool, "tier": r.IntN(4), "decision": "allow",
			"rule": nil, "target": []string{"dev", "staging", "prod"}[r.IntN(3)], "args_sha256": args, "result": "ok",
			"app": app}
		if r.IntN(10) == 0 {
			ev["decision"], ev["rule"], ev["result"] = "deny", "tier-requires-approval", "tier 3 needs a named approver"
		}
		return ev
	case p < 75: // outcome
		return store.Event{"ts": ts, "task_id": task, "session": session, "parent": nil, "principal": principal,
			"agent": nil, "tool": "deploy.outcome", "tier": nil, "decision": nil, "rule": nil,
			"target": "prod/" + app, "args_sha256": nil, "result": "synced", "app": app,
			"outcome": map[string]any{"state": "healthy", "revision": digest(fmt.Sprintf("rev-%d", i))[:40],
				"tree_sha256": digest(fmt.Sprintf("tree-%d", i)), "observed": ts, "attempt": r.IntN(3) + 1}}
	default: // observation
		return store.Event{"ts": ts, "task_id": nil, "session": nil, "parent": nil, "principal": nil, "agent": nil,
			"tool": evidence.KindObservation, "tier": nil, "decision": nil, "rule": nil, "target": nil,
			"args_sha256": nil, "result": nil, "scope": "cluster-" + fmt.Sprint(r.IntN(8)),
			"source": map[string]any{"name": "observe-k8s", "event_id": digest(fmt.Sprintf("ev-%d", i))},
			"resource": map[string]any{"kind": "Deployment", "name": app, "namespace": "ns-" + fmt.Sprint(r.IntN(30)),
				"uid": digest(fmt.Sprintf("uid-%d", i))[:32]},
			"actor": map[string]any{"subject": principal, "chain": []any{principal, "system:masters"},
				"issuer": "https://kubernetes.default.svc", "client": "kubectl/1.31",
				"attributes": map[string]any{"groups": []any{"system:authenticated", "agents"}}},
			"action":    map[string]any{"verb": []string{"create", "update", "patch", "delete"}[r.IntN(4)], "api": "apps/v1", "succeeded": true, "refused_reason": nil},
			"integrity": map[string]any{"sourceVerified": true, "completenessClaimed": false},
			"times":     map[string]any{"requested": ts, "observed": ts, "delivered": ts}}
	}
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Append appends records until s holds n, and returns how many it appended. Records are a pure function of
// their position, so a chain filled in several calls (or several processes) is the same chain.
func Append(ctx context.Context, s store.Store, n int64) (int64, error) {
	var added int64
	for {
		seq, _, err := s.Head(ctx)
		if err != nil {
			return added, err
		}
		have := seq + 1
		if have >= n {
			return added, nil
		}
		end := min(have+Batch, n)
		if err := s.Atomic(ctx, func(tx store.Tx) error {
			for i := have; i < end; i++ {
				if _, err := tx.Append(ctx, Event(i), Writer); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return added, err
		}
		added += end - have
	}
}
