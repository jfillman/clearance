package gate_test

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/vocab"
	"github.com/jfillman/clearance/internal/vocab/vocabtest"
)

// mailSeats: people who sign in with an email address; erin owns the app, sec is in the outside group.
type mailSeats struct{}

func (mailSeats) Groups(_ context.Context, p string) []string {
	return map[string][]string{"user:erin@example.com": {owner}, "user:sec@example.com": {"group:default/admins"}}[p]
}

func aliases(t *testing.T, groups ...[]string) {
	t.Helper()
	v := vocabtest.Lab()
	v.ApproverAliases = groups
	vocab.Set(v)
	t.Cleanup(func() { vocab.Set(vocabtest.Lab()) })
}

// lastClear is own_change_check of each approval in the newest deploy.clear, by person ("absent" without the member).
func (f *fixture) lastClear(t *testing.T) map[string]string {
	t.Helper()
	recs := f.records(t, "deploy.clear")
	if len(recs) == 0 {
		t.Fatal("no deploy.clear")
	}
	out := map[string]string{}
	for _, a := range recs[len(recs)-1]["approvals"].([]any) {
		m := a.(map[string]any)
		v, has := m["own_change_check"].(string)
		if !has {
			v = "absent"
		}
		out[m["person"].(string)] = v
	}
	return out
}

func wantChecks(t *testing.T, got map[string]string, erin, sec string) {
	t.Helper()
	if len(got) != 2 || got["user:erin@example.com"] != erin || got["user:sec@example.com"] != sec {
		t.Errorf("the clear's record says %v, want erin %s and sec %s", got, erin, sec)
	}
}

// asOlderRelease is what a core of 0.78.0 or earlier leaves of approvals it reads and writes back: the members it knows.
func asOlderRelease(t *testing.T, as []gate.Approval) []gate.Approval {
	t.Helper()
	var known []struct {
		Person   string  `json:"person"`
		Via      *string `json:"via"`
		Role     string  `json:"role"`
		At       string  `json:"at"`
		Sub      string  `json:"sub,omitempty"`
		Iss      string  `json:"iss,omitempty"`
		Kind     string  `json:"kind,omitempty"`
		Session  string  `json:"session,omitempty"`
		SetAside string  `json:"set_aside,omitempty"`
	}
	through := func(from, to any) {
		b, err := json.Marshal(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, to); err != nil {
			t.Fatal(err)
		}
	}
	through(as, &known)
	var out []gate.Approval
	through(known, &out)
	return out
}

// One approval: the record of the clear and the stored change say what the metric counted, through a delegate too.
func TestAClearsRecordSaysWhetherTheNamesCouldBeCompared(t *testing.T) {
	for name, c := range map[string]struct {
		over map[string]any
		want string
	}{
		"compared":       {map[string]any{"proposer": "user:dana@example.com"}, gate.NamesCompared},
		"not comparable": {map[string]any{"proposer": "user:dana"}, gate.NamesNotComparable},
		"no person":      {map[string]any{"proposer": "system:argocd-cmp", "proposerKind": "system"}, gate.NamesNoPerson},
	} {
		for _, delegated := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				aliases(t)
				f := newSrcGate(t)
				f.svc.Directory = emailGroups{}
				c.over["objects"] = replicas
				cid := f.register(t, "ci", change(c.over)).ID
				p, behalf := person("erin@example.com"), ""
				if delegated {
					p, behalf = principals["tower"], "user:erin@example.com"
				}
				out, err := f.svc.Clear(f.ctx, p, cid, behalf)
				if err != nil {
					t.Fatal(err)
				}
				if got := f.lastClear(t)["user:erin@example.com"]; got != c.want {
					t.Errorf("record: %s, want %s", got, c.want)
				}
				if got := f.get(t, cid).Approvals[0].OwnChangeCheck; got != c.want || out.Approvals[0].OwnChangeCheck != c.want {
					t.Errorf("stored %q, answered %q, want %s", got, out.Approvals[0].OwnChangeCheck, c.want)
				}
			})
		}
	}
}

// Two approvals: the clear that meets the requirement rechecks the first one, so its record is about the people and the
// aliases of that moment for both.
func TestAnEarlierApprovalsCheckIsTakenAgainAtTheNextClear(t *testing.T) {
	start := func(t *testing.T, proposer string) (*fixture, string) {
		aliases(t)
		f := newSrcGate(t)
		f.svc.Directory = mailSeats{}
		cid := f.register(t, "ci", change(map[string]any{"objects": secret, "proposer": proposer})).ID
		if out, err := f.svc.Clear(f.ctx, person("erin@example.com"), cid, ""); err != nil || out.State != "holding" {
			t.Fatal(out.State, err)
		}
		return f, cid
	}
	finish := func(t *testing.T, f *fixture, cid string) {
		t.Helper()
		if out, err := f.svc.Clear(f.ctx, person("sec@example.com"), cid, ""); err != nil || out.State != "cleared" {
			t.Fatal(out.State, err)
		}
	}
	t.Run("a new author of another form", func(t *testing.T) {
		f, cid := start(t, "user:dana@example.com")
		if got := f.lastClear(t)["user:erin@example.com"]; got != gate.NamesCompared {
			t.Fatal(got)
		}
		f.register(t, "ci", change(map[string]any{"objects": secret, "proposer": "user:dana@example.com", "source": src([]string{"dev"}, nil, "")}))
		finish(t, f, cid)
		wantChecks(t, f.lastClear(t), gate.NamesNotComparable, gate.NamesNotComparable)
		if got := f.get(t, cid).Approvals[0].OwnChangeCheck; got != gate.NamesNotComparable {
			t.Errorf("stored: %s", got)
		}
		// a record already written does not change
		if got := f.records(t, "deploy.clear")[0]["approvals"].([]any)[0].(map[string]any)["own_change_check"]; got != gate.NamesCompared {
			t.Errorf("the first record: %v", got)
		}
	})
	t.Run("an alias added between", func(t *testing.T) {
		f, cid := start(t, "user:dana")
		aliases(t, []string{"dana", "dana@example.com"})
		if got := f.get(t, cid).Approvals[0].OwnChangeCheck; got != gate.NamesNotComparable {
			t.Errorf("an alias alone changed the stored value: %s", got)
		}
		finish(t, f, cid)
		wantChecks(t, f.lastClear(t), gate.NamesCompared, gate.NamesCompared)
	})
	t.Run("an approval an older release recorded", func(t *testing.T) {
		f, cid := start(t, "user:dana@example.com")
		c := f.get(t, cid)
		c.Approvals[0].OwnChangeCheck = ""
		f.seed(t, c)
		finish(t, f, cid)
		wantChecks(t, f.lastClear(t), "absent", gate.NamesCompared)
	})
	// After a rollback an older core reads the change into its own type and writes it back: the stored value is gone and is
	// not made up later, and the record on the chain keeps it.
	t.Run("an older release writes the change again", func(t *testing.T) {
		f, cid := start(t, "user:dana@example.com")
		c := f.get(t, cid)
		if c.Approvals[0].OwnChangeCheck != gate.NamesCompared {
			t.Fatalf("before the rollback: %+v", c.Approvals[0])
		}
		c.Approvals = asOlderRelease(t, c.Approvals)
		f.seed(t, c)
		if got := f.get(t, cid).Approvals[0]; got.OwnChangeCheck != "" || got.Person != "user:erin@example.com" {
			t.Errorf("after the older core's write: %+v", got)
		}
		wantFirst := func() {
			t.Helper()
			if got := f.records(t, "deploy.clear")[0]["approvals"].([]any)[0].(map[string]any)["own_change_check"]; got != gate.NamesCompared {
				t.Errorf("the record on the chain: %v", got)
			}
		}
		wantFirst()
		finish(t, f, cid)
		wantChecks(t, f.lastClear(t), "absent", gate.NamesCompared)
		wantFirst()
	})
	t.Run("set aside", func(t *testing.T) {
		f, cid := start(t, "user:dana@example.com")
		f.register(t, "ci", change(map[string]any{"objects": secret, "proposer": "user:dana@example.com", "source": src([]string{"erin@example.com", "dev"}, nil, "")}))
		if out, err := f.svc.Clear(f.ctx, person("sec@example.com"), cid, ""); err != nil || out.State != "holding" {
			t.Fatal(out.State, err)
		}
		if a := f.get(t, cid).Approvals[0]; a.SetAside == "" || a.OwnChangeCheck != gate.NamesCompared {
			t.Errorf("an approval set aside keeps its last value: %+v", a)
		}
		if got := f.lastClear(t); len(got) != 1 || got["user:sec@example.com"] != gate.NamesNotComparable {
			t.Error(got)
		}
	})
	t.Run("counted once each", func(t *testing.T) {
		f, cid := start(t, "user:dana@example.com")
		finish(t, f, cid)
		if got := clears(t, f.svc); !strings.HasPrefix(got, `"compared"} 2 `) {
			t.Error(got)
		}
	})
}

// A held change with one approval is registered again. When policy then clears it, the record and the token are about the
// people of that time; when it stays holding, nothing about the approval changes.
func TestAClearByPolicyLooksAtTheEarlierApprovalsAgain(t *testing.T) {
	const erin = "user:erin@example.com"
	start := func(t *testing.T) (*fixture, token.KeySet, string) {
		aliases(t)
		f, ks := withTokens(t)
		f.svc.Directory = mailSeats{}
		cid := f.register(t, "ci", change(map[string]any{"objects": secret, "proposer": "user:dana@example.com"})).ID
		if out, err := f.svc.Clear(f.ctx, person("erin@example.com"), cid, ""); err != nil || out.State != "holding" {
			t.Fatal(out.State, err)
		}
		if got := f.lastClear(t); len(got) != 1 || got[erin] != gate.NamesCompared {
			t.Fatal(got)
		}
		return f, ks, cid
	}
	again := func(t *testing.T, f *fixture, cid, state string, objects any, authors []string) {
		t.Helper()
		over := map[string]any{"objects": objects, "proposer": "user:dana@example.com"}
		if authors != nil {
			over["source"] = src(authors, nil, "")
		}
		out := f.register(t, "ci", change(over))
		if out.ID != cid || out.State != state {
			t.Fatal(out.ID, out.State, out.Tier, out.Reasons)
		}
		if state == "cleared" && *out.ClearedBy != "policy" {
			t.Fatal(*out.ClearedBy)
		}
	}
	inToken := func(t *testing.T, f *fixture, ks token.KeySet, cid string) int {
		t.Helper()
		cl, err := f.verify(t, ks, f.token(t, cid), f.svc)
		if err != nil {
			t.Fatal(err)
		}
		return len(cl.Approvals)
	}
	t.Run("a new author of another form", func(t *testing.T) {
		f, ks, cid := start(t)
		again(t, f, cid, "cleared", imageBump, []string{"dev"})
		if got := f.lastClear(t); len(got) != 1 || got[erin] != gate.NamesNotComparable {
			t.Errorf("the record says %v", got)
		}
		if a := f.get(t, cid).Approvals[0]; a.OwnChangeCheck != gate.NamesNotComparable || a.SetAside != "" {
			t.Errorf("stored: %+v", a)
		}
		if n := inToken(t, f, ks, cid); n != 1 {
			t.Errorf("%d approvals in the token, want 1", n)
		}
	})
	t.Run("the approver has become an author", func(t *testing.T) {
		f, ks, cid := start(t)
		again(t, f, cid, "cleared", imageBump, []string{"erin@example.com"})
		if got := f.lastClear(t); len(got) != 0 {
			t.Errorf("the record lists %v", got)
		}
		if n := inToken(t, f, ks, cid); n != 0 {
			t.Errorf("%d approvals in the token, want none", n)
		}
		if a := f.get(t, cid).Approvals[0]; a.SetAside == "" {
			t.Errorf("stored: %+v", a)
		}
		setAside, cleared := -1, -1
		for i, r := range f.changeRecords(t) {
			switch result, _ := r["result"].(string); {
			case r["tool"] == "deploy.people" && strings.Contains(result, "set aside"):
				setAside = i
			case r["tool"] == "deploy.clear":
				cleared = i
			}
		}
		if setAside < 0 || setAside > cleared {
			t.Errorf("the approval is set aside in record %d, the change cleared in record %d", setAside, cleared)
		}
	})
	t.Run("the token cannot be signed", func(t *testing.T) {
		f, _, cid := start(t)
		before := len(f.changeRecords(t))
		f.svc.Tokens.Signer = failSigner{f.svc.Tokens.Signer}
		body := change(map[string]any{"objects": imageBump, "proposer": "user:dana@example.com", "source": src([]string{"erin@example.com"}, nil, "")})
		if _, err := f.svc.Register(f.ctx, principals["ci"], body); err == nil || !strings.Contains(err.Error(), "kms unavailable") {
			t.Fatal(err)
		}
		if n := len(f.changeRecords(t)); n != before {
			t.Errorf("a failed clear left %d records", n-before)
		}
		if c := f.get(t, cid); c.State != "holding" || c.Approvals[0].SetAside != "" {
			t.Errorf("stored: %s %+v", c.State, c.Approvals[0])
		}
	})
	t.Run("an approval an older release recorded", func(t *testing.T) {
		f, _, cid := start(t)
		c := f.get(t, cid)
		c.Approvals[0].OwnChangeCheck = ""
		f.seed(t, c)
		again(t, f, cid, "cleared", imageBump, nil)
		if got := f.lastClear(t); len(got) != 1 || got[erin] != "absent" {
			t.Errorf("the record says %v", got)
		}
		if a := f.get(t, cid).Approvals[0]; a.OwnChangeCheck != "" || a.SetAside != "" {
			t.Errorf("stored: %+v", a)
		}
		if got := f.records(t, "deploy.people"); len(got) != 0 {
			t.Errorf("records about the people: %v", got)
		}
	})
	t.Run("it stays holding", func(t *testing.T) {
		f, _, cid := start(t)
		again(t, f, cid, "holding", secret, []string{"dev"})
		if a := f.get(t, cid).Approvals[0]; a.OwnChangeCheck != gate.NamesCompared || a.SetAside != "" {
			t.Errorf("stored: %+v", a)
		}
		if n := len(f.records(t, "deploy.clear")); n != 1 {
			t.Errorf("%d deploy.clear records, want 1", n)
		}
	})
}

// The token of a change is the same bytes whatever the approvals say here: a verifier of any release accepts it.
func TestTheTokenDoesNotCarryTheOwnChangeCheck(t *testing.T) {
	f := newSrcGate(t)
	cid := f.register(t, "ci", change(map[string]any{"objects": replicas})).ID
	if _, err := f.svc.Clear(f.ctx, authn.Principal{ID: "user:erin", Kind: authn.KindPerson}, cid, ""); err != nil {
		t.Fatal(err)
	}
	c := f.get(t, cid)
	claims := func(check string) string {
		c.Approvals[0].OwnChangeCheck = check
		b, err := json.Marshal((&gate.Tokens{}).Claims(c, "n", T0, T0.Add(time.Minute)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	without := claims("")
	if !strings.Contains(without, "user:erin") {
		t.Fatal("no approval in the claims:", without)
	}
	for _, v := range []string{gate.NamesCompared, gate.NamesNotComparable, gate.NamesNoPerson} {
		if got := claims(v); got != without {
			t.Errorf("%s changes the token:\n%s\n%s", v, got, without)
		}
	}
}

// The evidence schema lists exactly the values the gate writes.
func TestTheSchemaHasTheGatesValues(t *testing.T) {
	raw, err := os.ReadFile("../../schemas/evidence.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties struct {
			Approvals struct {
				Items struct {
					Properties map[string]struct {
						Enum []string `json:"enum"`
					} `json:"properties"`
				} `json:"items"`
			} `json:"approvals"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	want := []string{gate.NamesCompared, gate.NamesNotComparable, gate.NamesNoPerson}
	if got := s.Properties.Approvals.Items.Properties["own_change_check"].Enum; !slices.Equal(got, want) {
		t.Errorf("the schema has %v, the gate writes %v", got, want)
	}
}
