package gate_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dirfile "github.com/jfillman/clearance/internal/directory/file"
)

const emptyOwnerWarning = "has no members; the owner seat cannot be filled (fix the owner in the catalog, or break-glass)"

// fileDirectory is a file directory with team-gate empty and team-full with a member.
func fileDirectory(t *testing.T) *dirfile.Directory {
	t.Helper()
	p := filepath.Join(t.TempDir(), "d.yaml")
	doc := "apiVersion: clearance.directory/v1\ngroups:\n  team-gate:\n    members: []\n  team-full:\n    members: [user:erin]\napps:\n  gate-api:\n    owner: team-gate\n"
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	l := dirfile.NewLoader(p, nil)
	if _, err := l.Load(); err != nil {
		t.Fatal(err)
	}
	return l.Dir
}

// requestResult is the why the change's deploy.request record carries.
func requestResult(t *testing.T, f *fixture) string {
	t.Helper()
	recs := f.records(t, "deploy.request")
	if len(recs) != 1 {
		t.Fatalf("%d deploy.request records", len(recs))
	}
	s, _ := recs[0]["result"].(string)
	return s
}

func TestAnEmptyOwnerGroupWarnsAndTheChangeIsHeldAsBefore(t *testing.T) {
	f := newGate(t)
	f.svc.Directory = fileDirectory(t)
	out := f.register(t, "ci", change(map[string]any{"objects": secret}))
	if out.State != "holding" || out.Tier != 3 || out.Requirement.Owner != 1 || out.Requirement.OwnerGroup != owner {
		t.Fatalf("%+v", out)
	}
	why := requestResult(t, f)
	if !strings.Contains(why, "owner group "+owner+" "+emptyOwnerWarning) || !strings.HasPrefix(why, "tier 3: holding for ") {
		t.Fatal(why)
	}
}

func TestAnOwnerGroupWithMembersAddsNoWarning(t *testing.T) {
	f := newGate(t)
	f.svc.Directory = fileDirectory(t)
	out := f.register(t, "ci", change(map[string]any{"objects": secret, "owner": "group:default/team-full"}))
	if out.State != "holding" {
		t.Fatal(out.State)
	}
	if why := requestResult(t, f); strings.Contains(why, "no members") {
		t.Fatal(why)
	}
}

// a directory that answers with an error
type failingCounter struct{ groups }

func (failingCounter) GroupHasMembers(context.Context, string) (bool, error) {
	return false, errors.New("catalog unreachable")
}

func TestUnknownMembershipAddsNoWarningAndRegistrationSucceeds(t *testing.T) {
	// groups{} has no MemberCounter; failingCounter answers with an error.
	for name, dir := range map[string]interface {
		Groups(context.Context, string) []string
	}{"no MemberCounter": groups{}, "error": failingCounter{}} {
		t.Run(name, func(t *testing.T) {
			f := newGate(t)
			f.svc.Directory = dir
			out := f.register(t, "ci", change(map[string]any{"objects": secret}))
			if out.State != "holding" || out.Tier != 3 {
				t.Fatalf("%+v", out)
			}
			if why := requestResult(t, f); strings.Contains(why, "no members") {
				t.Fatal(why)
			}
		})
	}
}

// a directory whose membership answer hangs until its context ends
type hungCounter struct {
	groups
	deadline *time.Duration
}

func (h hungCounter) GroupHasMembers(ctx context.Context, _ string) (bool, error) {
	if d, ok := ctx.Deadline(); ok {
		*h.deadline = time.Until(d)
	}
	<-ctx.Done()
	return false, ctx.Err()
}

func TestAHungMemberLookupIsBoundedAndTheChangeIsStillHeld(t *testing.T) {
	f := newGate(t)
	var left time.Duration
	f.svc.Directory = hungCounter{deadline: &left}
	start := time.Now()
	out := f.register(t, "ci", change(map[string]any{"objects": secret}))
	if out.State != "holding" || out.Tier != 3 {
		t.Fatalf("%+v", out)
	}
	if left <= 0 || left > 3*time.Second {
		t.Fatalf("the lookup had %v, want a short deadline", left)
	}
	if took := time.Since(start); took > 8*time.Second {
		t.Fatalf("registration took %v", took)
	}
	if why := requestResult(t, f); strings.Contains(why, "no members") {
		t.Fatal(why)
	}
}
