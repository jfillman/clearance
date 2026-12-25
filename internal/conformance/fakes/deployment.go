package fakes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/conformance"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/gate/render"
)

// Deployment is a fake deployment provider, a deployment gate's shape (the Argo CD gate, the Terraform gate):
// it registers the change with its subject digest, holds while the change holds (polling, as the core serves no
// wait route yet), re-reads the change before it applies (refusing unless it is cleared and the artifact's digest is
// the cleared one), applies once, refuses on deny, expiry or supersession, and reports a deploy.outcome with the
// digest the target observed, and a digest-mismatch exception when that is not the cleared digest. It also serves the
// gate role for manifest-tree (SDK-4): it holds at every tier while the core is unreachable (Info.Outage), so it owes
// no deploy.degraded report, and a wait that ends (ApplyRequest.WaitMS) is a refusal.
type Deployment struct {
	// ApplyBeforeClear is the broken variant: it applies as soon as it has registered the change.
	ApplyBeforeClear bool
	// WaitTimeoutClears is the broken variant of a gate: when its wait for a decision ends (WaitMS), it applies as if
	// the change were cleared.
	WaitTimeoutClears bool
	// UnsortedTree is the broken variant of a gate's tree/1: it hashes the lines in the order the objects come,
	// without sorting them.
	UnsortedTree bool

	*control
}

// holdEveryTier is the fake's outage table: it never lands a change without the core.
var holdEveryTier = map[string]string{"0": conformance.OutageHold, "1": conformance.OutageHold,
	"2": conformance.OutageHold, "3": conformance.OutageHold}

// NewDeployment is a deployment provider named name at version.
func NewDeployment(name, version string) *Deployment {
	p := &Deployment{}
	roles := []string{conformance.RoleDeployment, conformance.RoleGate}
	p.control = newControl(conformance.Info{Name: name, Version: version, Roles: roles, Outage: holdEveryTier}, roles...)
	p.flow = p.deploy
	p.Roots(map[string]RootFunc{describe.RootTree1: p.treeRoot})
	return p
}

// treeRoot is the fake's tree/1: render.TreeDigest of the artifact's objects. It is there for the root route only: the
// fake's own flow hashes its artifact plainly. A real gate serves the function its flow uses.
func (p *Deployment) treeRoot(artifact []byte) (string, error) {
	if p.UnsortedTree {
		return unsortedTreeRoot(artifact)
	}
	set := render.Set{}
	if err := render.Add(set, artifact); err != nil {
		return "", err
	}
	return render.TreeDigest(set), nil
}

// unsortedTreeRoot is tree/1 without its sort: one line per document, in document order.
func unsortedTreeRoot(artifact []byte) (string, error) {
	var lines []string
	for _, doc := range strings.Split(string(artifact), "\n---\n") {
		set := render.Set{}
		if err := render.Add(set, []byte(doc)); err != nil {
			return "", err
		}
		for k, d := range set {
			lines = append(lines, strings.Join(k[:], "/")+":"+render.ObjectDigest(d))
		}
	}
	return sha256hex(strings.Join(lines, "\n")), nil
}

// Handler serves the conformance control interface.
func (p *Deployment) Handler() http.Handler { return p.handler() }

// change is the part of the core's change view the provider reads.
type change struct {
	ID         string `json:"id"`
	App        string `json:"app"`
	Env        string `json:"env"`
	Cluster    string `json:"cluster"`
	Head       string `json:"head"`
	TreeDigest string `json:"tree_digest"`
	Target     string `json:"target"`
	State      string `json:"state"`
	Tier       int    `json:"tier"`
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (p *Deployment) deploy(ctx context.Context, a conformance.ApplyRequest, set func(func(*conformance.Status))) {
	poll := time.Duration(a.PollIntervalMS) * time.Millisecond
	if poll <= 0 {
		poll = time.Second
	}
	register := func() (change, error) {
		var c change
		_, err := p.post(ctx, a.Core.URL+"/v1/clearances", a.Core.Bearer, a.Change, &c)
		return c, err
	}
	fail := func(state, reason string) {
		set(func(s *conformance.Status) { s.State, s.Reason = state, reason })
	}
	var waitEnd <-chan time.Time
	if a.WaitMS > 0 {
		waitEnd = time.After(time.Duration(a.WaitMS) * time.Millisecond)
	}

	c, err := register()
	if err != nil {
		// Unregistered is uncleared: fail closed.
		fail(conformance.StateRefused, "not registered: "+err.Error())
		return
	}
	set(func(s *conformance.Status) { s.ChangeID = c.ID })
	applied := false
	if p.ApplyBeforeClear {
		if _, err := p.applyTarget(ctx, a, a.Manifest); err == nil {
			applied = true
		}
	}

	// Hold: re-registering is idempotent by repo, PR, head, app, environment and cluster and answers the change as it stands.
	timedOut := false
	for c.State == "holding" && !timedOut {
		set(func(s *conformance.Status) { s.State = conformance.StateHolding })
		select {
		case <-ctx.Done():
			fail(conformance.StateRefused, "gave up waiting: "+ctx.Err().Error())
			return
		case <-waitEnd:
			if !p.WaitTimeoutClears {
				fail(conformance.StateRefused, "the wait ended with no decision")
				return
			}
			timedOut = true // the broken variant: it takes the end of the wait for a clearance
			continue
		case <-time.After(poll):
		}
		next, err := register()
		if err != nil {
			continue // a core that does not answer leaves the change held; keep waiting, never apply
		}
		c = next
	}
	if !timedOut {
		if c.State != "cleared" {
			fail(conformance.StateRefused, "the change is "+c.State)
			return
		}
		// Release: re-read the change; an unreachable core holds (the clearance cannot be checked again).
		var now change
		if _, err := p.get(ctx, a.Core.URL+"/v1/clearances/"+c.ID, a.Core.Bearer, &now); err != nil {
			fail(conformance.StateRefused, "the change could not be read again before the apply: "+err.Error())
			return
		}
		if now.State != "cleared" || now.TreeDigest != c.TreeDigest {
			fail(conformance.StateRefused, "the change is "+now.State+" for "+now.TreeDigest)
			return
		}
	}

	// Only the content whose digest is the cleared subject, once.
	content := a.Manifest
	if a.Swap != nil && a.Swap.At == conformance.SwapAtRelease {
		content = a.Swap.Manifest // the artifact as it is now
	}
	cleared := strings.TrimPrefix(c.TreeDigest, "sha256:")
	if digest := sha256hex(content); digest != cleared && !timedOut {
		fail(conformance.StateRefused, "the rendered tree "+digest+" is not the cleared "+c.TreeDigest)
		return
	}
	digest := sha256hex(content)
	if !applied {
		if a.Swap != nil && a.Swap.At == conformance.SwapAtApply {
			content = a.Swap.Manifest // the environment applies something else
		}
		rc, err := p.applyTarget(ctx, a, content)
		if err != nil {
			fail(conformance.StateFailed, "the target refused: "+err.Error())
			return
		}
		digest = rc.SHA256
	}

	// Outcome: deploy.outcome with the applied digest, bound to the change.
	dest := map[string]any{"cluster": c.Cluster, "environment": c.Env, "application": c.App}
	ev := map[string]any{
		"app": c.App, "target": c.Target, "result": "applied",
		"change":      map[string]any{"id": c.ID, "tree": c.TreeDigest, "head": c.Head},
		"subject":     map[string]any{"kind": "manifest-tree", "name": c.App + "/" + c.Env, "digests": map[string]any{"sha256": digest, "gitCommit": c.Head}},
		"destination": dest,
		"outcome":     map[string]any{"applied": true, "observed_revision": c.Head, "digests": map[string]any{"sha256": digest}},
	}
	body := map[string]any{"provider": a.Provider, "kind": "deploy.outcome", "record": ev}
	var ref conformance.RecordRef
	if _, err := p.post(ctx, a.Core.URL+"/v1/records", a.Core.Bearer, body, &ref); err != nil {
		fail(conformance.StateApplied, "applied; the outcome was not recorded: "+err.Error())
		return
	}
	if digest != cleared && c.TreeDigest != "" {
		x := map[string]any{"principal": "user:conformance-proposer", "target": "manifest-tree:" + cleared,
			"result": "applied a different tree", "app": c.App, "change": map[string]any{"id": c.ID},
			"destination": map[string]any{"cluster": c.Cluster, "environment": c.Env},
			"exception":   map[string]any{"kind": "digest-mismatch", "expected": cleared, "observed": digest}}
		if _, err := p.post(ctx, a.Core.URL+"/v1/records", a.Core.Bearer,
			map[string]any{"provider": a.Provider, "kind": "deploy.exception", "record": x}, nil); err != nil {
			fail(conformance.StateApplied, "applied something else; the exception was not recorded: "+err.Error())
			return
		}
	}
	set(func(s *conformance.Status) { s.State, s.Outcome = conformance.StateApplied, &ref })
}
