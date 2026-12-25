package agent_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/store/memory"
)

// Issue 691, from the core to the cluster: 8 days after the last release the core's own signed feed still gives the
// namespace an active, valid merged grant with the running object, and the exception scan has nothing to report. The same
// change cleared and never applied is the control: its grant goes, and the scan reports what stands there.
func TestTheRunningVersionHasAnActiveGrantAWeekAfterItsRelease(t *testing.T) {
	for _, applied := range []bool{true, false} {
		w := newOptWorld(t)
		w.kube.strict, w.kube.live = false, nil // the feed is the core's, not the fake's claims
		w.addApp("web-prod", "app-a", protect())
		w.mustReconcile()
		w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
		live, hash := stamped(t, "Deployment", "web", "app-a", "web-prod", ch1, hex("c"))
		w.kube.objs["app-a"] = []agent.ObjectDetail{live}

		st := memory.New()
		svc := gate.NewService(gate.Config{Verifiers: []string{"ci"}, Protected: []string{"hangar-none/*"}}, st, w.clock.now)
		svc.Tokens = &gate.Tokens{Signer: w.feeds.signer, Issuer: "clearance", TTL: 15 * time.Minute}
		raw, _ := json.Marshal(map[string]any{"app": "web", "env": "prod", "cluster": "hangar-prod", "repo": "acme/gitops", "pr": 7,
			"head": strings.Repeat("a", 40), "base": strings.Repeat("b", 40), "proposer": "user:dana", "proposerKind": "person", "owner": "group:default/team",
			"protected": true, "treeDigest": hex("c"), "paths": []string{"x.yaml"}, "linesChanged": 1,
			"objects": []any{map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "app-a", "name": "web", "op": "changed",
				"fields": []string{"/spec/replicas"}, "images": []string{}, "digest": hash}},
			"checks": map[string]any{"ci": "pass", "provenance": "not-agent", "render": "ok", "admission": "pass"}})
		body, err := pycompat.Decode(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		c, err := svc.Register(bg, authn.Principal{ID: "ci", Kind: "workload"}, body)
		if err != nil || c.State != gate.StateCleared {
			t.Fatalf("%+v %v", c, err)
		}
		if applied {
			if _, err := svc.RecordOutcome(bg, map[string]any{"tool": "deploy.outcome", "boundary": "deployment", "app": "web", "target": "t", "principal": "p",
				"result": "applied", "destination": map[string]any{"cluster": "hangar-prod", "environment": "prod"}, "change": map[string]any{"id": c.ID},
				"outcome": map[string]any{"applied": true, "digests": map[string]any{"sha256": hex("c")}}},
				evidence.Writer{Provider: evidence.Provider{Name: "argocd-agent", Version: "1"}}); err != nil {
				t.Fatal(err)
			}
		}
		pass := func() {
			t.Helper()
			if _, _, err := svc.Refresh(bg); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.RefreshFeeds(bg); err != nil {
				t.Fatal(err)
			}
			row, err := st.Feed(bg, "hangar-prod")
			if err != nil {
				t.Fatal(err)
			}
			w.feeds.raw, _ = json.Marshal(map[string]any{"cluster": "hangar-prod", "seq": row.Seq, "feed": row.Envelope, "tokens": row.Tokens})
			if err := w.sync(); err != nil {
				t.Fatal(err)
			}
			if err := w.a.ScanExceptions(bg); err != nil {
				t.Fatal(err)
			}
		}
		pass()
		if !w.kube.hasActiveValid("app-a") || len(w.core.of("deploy.exception")) != 0 {
			t.Fatalf("applied=%t: at the release: active %t, %d exceptions", applied, w.kube.hasActiveValid("app-a"), len(w.core.of("deploy.exception")))
		}
		w.clock.add(8 * 24 * time.Hour)
		pass()
		g, _ := w.merged("app-a")
		has := w.kube.hasActiveValid("app-a") && g.Spec.Objects["apps/Deployment/web"].Rendered == hash
		if ex := w.core.of("deploy.exception"); has != applied || (len(ex) == 0) != applied {
			t.Fatalf("applied=%t: 8 days on: active grant with the object %t, exceptions %+v", applied, has, ex)
		} else if !applied && *ex[0].Record.Result != agent.ReasonNotListd {
			t.Fatalf("the scan reports %q", *ex[0].Record.Result)
		}
	}
}
