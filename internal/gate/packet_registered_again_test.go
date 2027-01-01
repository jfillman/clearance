package gate_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/verify"
)

// A change registered again has a deploy.request for each registration that changed its decision, and one for each GitHub
// deployment that asked about it. The packet sends its reader to the newest registration, and the packet verifies.
func TestAPacketNamesTheRegistrationTheDecisionRestsOn(t *testing.T) {
	ask := func(t *testing.T, f *fixture, c *gate.Change, run int64) {
		t.Helper()
		n := len(f.records(t, "deploy.request"))
		if _, err := f.svc.DeploymentRequested(f.ctx, "1", c.Repo, c.Head, c.Env, run, "https://cb", 0); err != nil {
			t.Fatal(err)
		}
		recs := f.records(t, "deploy.request")
		if len(recs) != n+1 || recs[n]["principal"] != "app:1" || recs[n]["change"].(map[string]any)["id"] != c.ID {
			t.Fatalf("the deployment left no deploy.request of its own about %s: %v", c.ID, recs[n:])
		}
	}
	for _, tc := range []struct {
		name  string
		again map[string]any // the second registration; nil: none
		state string
		want  string // the result of the record named
	}{
		{"registered once", nil, gate.StateHolding, "tier 2: "},
		{"registered again, cleared", change(map[string]any{"objects": imageBump}), gate.StateCleared, "registered again: tier 1: "},
		{"registered again, another tier", held(map[string]any{"paths": strs([]string{"clearance.yaml"})}), gate.StateHolding, "registered again: tier 3: "},
		{"registered again, nothing changed", held(nil), gate.StateHolding, "tier 2: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGate(t)
			c := f.register(t, "ci", held(nil))
			if c.State != gate.StateHolding || c.Tier != 2 {
				t.Fatal(c.State, c.Tier)
			}
			ask(t, f, c, 1)
			if tc.again != nil {
				c = f.register(t, "ci", tc.again)
			}
			if c.State != tc.state {
				t.Fatal(c.State)
			}
			ask(t, f, c, 2)

			f.clock.advance(time.Minute)
			res, err := packet.Build(f.ctx, f.st, packet.Params{From: T0.Add(-time.Hour), To: f.clock.now(), Now: f.clock.now(), Version: "test"})
			if err != nil {
				t.Fatal(err)
			}
			row := rowOf(t, res.Packet, c.ID)
			if row.Request == nil {
				t.Fatal("the row names no request")
			}
			named := ""
			for _, r := range f.records(t, "deploy.request") {
				if seq, _ := gate.SeqInt(r["seq"]); seq == *row.Request {
					named, _ = r["result"].(string)
				}
			}
			if !strings.HasPrefix(named, tc.want) {
				t.Errorf("the packet names the request %q, want one that begins %q", named, tc.want)
			}

			dir := filepath.Join(t.TempDir(), "packet")
			if _, err := packet.Write(f.ctx, dir, res, nil, nil); err != nil {
				t.Fatal(err)
			}
			for _, k := range verify.Verify(dir, verify.Options{}).Checks {
				if k.Status == verify.Fail {
					t.Errorf("%s: %s %v", k.Name, k.Detail, k.Findings)
				}
			}
		})
	}
}
