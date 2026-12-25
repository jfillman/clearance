package gate_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/vocab"
	"github.com/jfillman/clearance/internal/vocab/vocabtest"
)

func clears(t *testing.T, s *gate.Service) string {
	t.Helper()
	var b strings.Builder
	if err := s.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(b.String(), "\n") {
		if rest, ok := strings.CutPrefix(l, "clearance_gate_clears_total{names="); ok {
			out = append(out, rest)
		}
	}
	return strings.Join(out, " ")
}

// Each approval is counted by whether the approver's name could be compared with every person behind the change.
func TestClearsAreCountedByWhetherTheNamesCouldBeCompared(t *testing.T) {
	email := authn.Principal{ID: "user:erin@example.com", Kind: authn.KindPerson}
	login := person("erin")
	for name, c := range map[string]struct {
		who   authn.Principal
		over  map[string]any
		alias [][]string
		want  string
	}{
		"login and login":          {login, map[string]any{"proposer": "user:dana"}, nil, gate.NamesCompared},
		"email and login":          {email, map[string]any{"proposer": "user:dana"}, nil, gate.NamesNotComparable},
		"email and email":          {email, map[string]any{"proposer": "user:dana@example.com"}, nil, gate.NamesCompared},
		"an alias of the approver": {email, map[string]any{"proposer": "user:dana"}, [][]string{{"user:erin@example.com", "erin-gh"}}, gate.NamesCompared},
		"an alias of the proposer": {email, map[string]any{"proposer": "user:dana"}, [][]string{{"dana", "dana@example.com"}}, gate.NamesCompared},
		"one of two authors":       {email, map[string]any{"proposer": "user:dana@example.com", "source": src([]string{"dev"}, nil, "")}, nil, gate.NamesNotComparable},
		"only the plugin":          {email, map[string]any{"proposer": "system:argocd-cmp", "proposerKind": "system"}, nil, gate.NamesNoPerson},
		"only a bot":               {email, map[string]any{"proposer": "user:release[bot]"}, nil, gate.NamesNoPerson},
		"no proposer known":        {email, map[string]any{"proposer": "unknown"}, nil, gate.NamesNoPerson},
		"the plugin and an author": {email, map[string]any{"proposer": "system:argocd-cmp", "proposerKind": "system", "source": src([]string{"dev"}, nil, "")}, nil, gate.NamesNotComparable},
	} {
		t.Run(name, func(t *testing.T) {
			v := vocabtest.Lab()
			v.ApproverAliases = c.alias
			vocab.Set(v)
			t.Cleanup(func() { vocab.Set(vocabtest.Lab()) })
			var logged bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
			t.Cleanup(func() { slog.SetDefault(old) })
			f := newSrcGate(t)
			f.svc.Directory = emailGroups{}
			over := map[string]any{"objects": replicas}
			for k, v := range c.over {
				over[k] = v
			}
			cid := f.register(t, "ci", change(over)).ID
			if _, err := f.svc.Clear(f.ctx, c.who, cid, ""); err != nil {
				t.Fatal(err)
			}
			want := ""
			for _, r := range []string{gate.NamesCompared, gate.NamesNotComparable, gate.NamesNoPerson} {
				n := 0
				if r == c.want {
					n = 1
				}
				want += fmt.Sprintf("%q} %d ", r, n)
			}
			if got := clears(t, f.svc); got != strings.TrimSpace(want) {
				t.Errorf("counted %s, want %s", got, want)
			}
			warned := strings.Contains(logged.String(), "could not compare them")
			if warned != (c.want == gate.NamesNotComparable) || strings.Contains(logged.String(), "erin") || strings.Contains(logged.String(), "dana") {
				t.Errorf("the log: %s", logged.String())
			}
		})
	}
}

// A refused clear is not counted.
func TestARefusedClearIsNotCounted(t *testing.T) {
	f := newSrcGate(t)
	cid := f.register(t, "ci", change(map[string]any{"objects": replicas, "source": src([]string{"dev"}, nil, "")})).ID
	if _, err := f.svc.Clear(f.ctx, person("dev"), cid, ""); rule(err) != "DG-PROPOSER" {
		t.Fatal(err)
	}
	if got := clears(t, f.svc); strings.Contains(got, "} 1") {
		t.Error(got)
	}
}

// Every verifier refuses a token with a field it does not know, so an approval in the token has these fields and no
// other: whether the names could be compared is never one of them.
func TestTheTokensApprovalHasNoOtherField(t *testing.T) {
	want := map[string]bool{"sub": true, "iss": true, "person": true, "via": true, "role": true, "at": true, "kind": true}
	typ := reflect.TypeOf(token.Approval{})
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if !want[name] {
			t.Errorf("the token's approval has a field %q: every older verifier refuses such a token", name)
		}
		delete(want, name)
	}
	if len(want) != 0 {
		t.Errorf("missing: %v", want)
	}
	raw, _ := json.Marshal(token.Approval{Sub: "s", Iss: "i", Person: "user:erin", Role: "owner", At: "t"})
	if strings.Contains(string(raw), "names") {
		t.Error(string(raw))
	}
}
