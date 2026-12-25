package gate_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/vocab"
)

// settableOwners is a directory whose owner for an app can be set during a test.
type settableOwners map[string]string

func (o settableOwners) OwnerOf(_ context.Context, app string) string { return o[app] }

// noOwnerGate is a gate with no outside group and no owner fallback: a change for an app the directory does not know
// gets an empty owner group.
func noOwnerGate(t *testing.T) (*fixture, settableOwners) {
	f := newGate(t)
	v := vocab.Get()
	t.Cleanup(func() { vocab.Set(v) })
	nofallback := v
	nofallback.OwnerFallback = ""
	vocab.Set(nofallback)
	dir := settableOwners{}
	f.svc.Owners, f.svc.Policy.OutsideGroups = dir, nil
	return f, dir
}

func refusal(t *testing.T, err error) *gate.Error {
	t.Helper()
	var ge *gate.Error
	if !errors.As(err, &ge) {
		t.Fatalf("want a refusal, got %v", err)
	}
	return ge
}

func TestAChangeForAnAppWithNoOwnerSaysSoAndHowToFixIt(t *testing.T) {
	f, dir := noOwnerGate(t)
	body := change(map[string]any{"objects": replicas, "owner": nil})
	c := f.register(t, "ci", body)
	if c.State != gate.StateHolding || c.Tier != 2 || c.Owner != "" || c.Requirement.Owner != 1 || c.Requirement.OwnerGroup != "" {
		t.Fatalf("%+v %+v", c, c.Requirement)
	}
	rec := f.records(t, "deploy.request")[0]["change"].(map[string]any)
	if rec["ownerMissing"] != true {
		t.Fatalf("the change summary does not say the owner is missing: %v", rec)
	}
	// erin is in an owner group, but not this change's (it has none), and there is no outside group.
	_, err := f.svc.Clear(f.ctx, principals["erin"], c.ID, "")
	ge := refusal(t, err)
	want := "app gate-api has no owner group, so no one can give its owner clear. Set the app's owner in the directory " +
		"(or CLEARANCE_GATE_OWNER_FALLBACK) and register the change again; a holding change takes the new owner."
	if ge.Rule != "DG-NO-OWNER" || ge.Status != 403 || ge.Message != want {
		t.Fatalf("%s %d %q", ge.Rule, ge.Status, ge.Message)
	}
	// The fix: the directory gains the app's owner, the change is registered again, and an owner clears it.
	dir["gate-api"] = owner
	again := f.register(t, "ci", body)
	if again.ID != c.ID || again.State != gate.StateHolding || again.Owner != owner || again.Requirement.OwnerGroup != owner {
		t.Fatalf("%+v", again)
	}
	out, err := f.svc.Clear(f.ctx, principals["erin"], c.ID, "")
	if err != nil || out.State != gate.StateCleared {
		t.Fatal(out.State, err)
	}
	recs := f.records(t, "deploy.clear")
	if m := recs[len(recs)-1]["change"].(map[string]any); m["ownerMissing"] != nil {
		t.Fatalf("an owned change's summary carries ownerMissing: %v", m)
	}
}

// The owner of a change nobody names an owner for: the fallback when it is set, else the first outside group, else none.
func TestTheOwnerFallbackWinsOverTheOutsideGroup(t *testing.T) {
	const fallback = "group:default/platform"
	outside := []string{"group:default/admins", "group:default/security"}
	for _, c := range []struct {
		name, fallback string
		outside        []string
		want           string
	}{
		{"both set", fallback, outside, fallback},
		{"only the fallback", fallback, nil, fallback},
		{"only outside groups", "", outside, outside[0]},
		{"neither", "", nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, dir := noOwnerGate(t)
			v := vocab.Get()
			v.OwnerFallback = c.fallback
			vocab.Set(v)
			f.svc.Policy.OutsideGroups = c.outside
			body := change(map[string]any{"objects": secret, "owner": nil}) // tier 3: an owner clear and an outside clear
			got := f.register(t, "ci", body)
			if got.Tier != 3 || got.Owner != c.want || got.Requirement.OwnerGroup != c.want {
				t.Fatalf("tier %d, owner %q, requirement %+v; want owner %q", got.Tier, got.Owner, got.Requirement, c.want)
			}
			// The directory's owner still comes before both.
			dir["gate-api"] = owner
			if again := f.register(t, "ci", body); again.ID != got.ID || again.Owner != owner {
				t.Fatalf("%q, want the directory's %q", again.Owner, owner)
			}
		})
	}
}

func TestATier0ChangeWithNoOwnerStillClears(t *testing.T) {
	f, _ := noOwnerGate(t)
	c := f.register(t, "ci", change(map[string]any{"owner": nil, "paths": strs([]string{"docs/runbook.md"})}))
	if c.State != gate.StateCleared || c.Tier != 0 || c.Owner != "" {
		t.Fatalf("%+v", c)
	}
}

func TestForbiddenWithNoOutsideGroupNamesNoEmptyList(t *testing.T) {
	f, dir := noOwnerGate(t)
	dir["gate-api"] = owner
	c := f.register(t, "ci", change(map[string]any{"objects": replicas, "owner": nil}))
	_, err := f.svc.Clear(f.ctx, principals["sam"], c.ID, "")
	ge := refusal(t, err)
	if ge.Rule != "DG-FORBIDDEN" || strings.Contains(ge.Message, "()") || !strings.Contains(ge.Message, "no outside group is configured") ||
		!strings.Contains(ge.Message, owner) {
		t.Fatalf("%s %q", ge.Rule, ge.Message)
	}
}

func TestForbiddenWithAnOutsideGroupNamesBoth(t *testing.T) {
	f := newGate(t)
	c := f.register(t, "ci", change(map[string]any{"objects": replicas}))
	_, err := f.svc.Clear(f.ctx, principals["sam"], c.ID, "")
	ge := refusal(t, err)
	if want := "user:sam is in neither " + owner + " nor an outside group (group:default/admins)"; ge.Rule != "DG-FORBIDDEN" || ge.Message != want {
		t.Fatalf("%s %q", ge.Rule, ge.Message)
	}
}

func TestFilledNamesOnlyWhatIsStillMissing(t *testing.T) {
	f := newGate(t)
	cid := f.register(t, "ci", change(map[string]any{"objects": secret, "proposer": "user:zed"})).ID
	if _, err := f.svc.Clear(f.ctx, principals["erin"], cid, ""); err != nil {
		t.Fatal(err)
	}
	_, err := f.svc.Clear(f.ctx, principals["dana"], cid, "")
	ge := refusal(t, err)
	want := "the owner requirement is already met; this change still needs 1 from outside (group:default/admins)"
	if ge.Rule != "DG-FILLED" || ge.Message != want {
		t.Fatalf("%s %q", ge.Rule, ge.Message)
	}
}

// A person whose group set holds the empty string (a malformed directory entry) is not "in" the owner group of a change
// that has none: RoleFor refuses DG-NO-OWNER and never returns an owner role.
func TestAnEmptyOwnerGroupNeverMatchesAnEmptyGroupName(t *testing.T) {
	c := &gate.Change{App: "gate-api", State: gate.StateHolding, Tier: 2,
		Requirement: &gate.Requirement{Owner: 1, OwnerGroup: ""}}
	role, err := gate.RoleFor("user:erin", map[string]bool{"": true, owner: true}, c)
	if role != "" || refusal(t, err).Rule != "DG-NO-OWNER" {
		t.Fatalf("role %q err %v", role, err)
	}
}
