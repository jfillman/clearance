package agent_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/providers/argocd/agent"
)

const refusedMsg = `deployments.apps "web" is forbidden: ValidatingAdmissionPolicy 'clearance-grant' with binding 'clearance-grant' denied request: no`

func ended(phase, end string, revisions ...string) *agent.Operation {
	op := &agent.Operation{Phase: phase, StartedAt: "2026-12-31T21:31:22Z", FinishedAt: end, Revisions: revisions}
	if phase != "Succeeded" {
		op.Message = refusedMsg
	}
	return op
}

func (w *world) handle(a *agent.Agent, ops ...*agent.Operation) {
	w.t.Helper()
	for _, op := range ops {
		if err := a.HandleApplication(bg, webApp(op)); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *world) eventIDs() []string {
	var ids []string
	for _, r := range w.core.of("deploy.outcome") {
		ids = append(ids, fmt.Sprint(r.Record.Source["event_id"]))
	}
	return ids
}

// state is the agent's saved state; edit writes it back changed.
func (w *world) state(edit func(map[string]any)) map[string]any {
	w.t.Helper()
	data := w.kube.data["clearance-system/clearance-argocd-agent-state"]
	var st map[string]any
	if err := json.Unmarshal([]byte(data["state.json"]), &st); err != nil {
		w.t.Fatal(err)
	}
	if edit != nil {
		edit(st)
		raw, _ := json.Marshal(st)
		data["state.json"] = string(raw)
	}
	return st
}

func sameSecond(t *testing.T) *world {
	w := newWorld(t)
	w.kube.protect("app-a", map[string]string{agent.LabelEnvironment: "prod"})
	return w
}

// Two syncs that started in the same second (the drift correction and the next commit's sync, as a CI run showed them) are two
// outcomes, and each is posted once: also when it is seen again, after a restart and by a second replica.
func TestTwoSyncsOfOneSecondAreTwoOutcomes(t *testing.T) {
	for name, second := range map[string]*agent.Operation{
		"another revision, a later end":        ended("Succeeded", "2026-12-31T21:31:39Z", "8605d26b"),
		"another revision, the same end":       ended("Succeeded", "2026-12-31T21:31:22Z", "8605d26b"),
		"the same revision, a later end":       ended("Succeeded", "2026-12-31T21:31:39Z", "e5550836"),
		"the end is written again, as a panic": ended("Error", "2026-12-31T21:31:23Z", "e5550836"),
	} {
		t.Run(name, func(t *testing.T) {
			w := sameSecond(t)
			first := ended("Succeeded", "2026-12-31T21:31:22Z", "e5550836")
			w.handle(w.a, first, first)
			w.handle(w.agent(), first)
			replica := w.agent()
			w.handle(w.a, second, second)
			w.handle(w.agent(), second)
			ids := w.eventIDs()
			if len(ids) != 2 || ids[0] == ids[1] {
				t.Fatalf("event ids %v, want two", ids)
			}
			for _, r := range w.core.of("deploy.outcome") {
				if r.Record.Source["operation"] != "uid-app@2026-12-31T21:31:22Z" {
					t.Errorf("source.operation is %v", r.Record.Source["operation"])
				}
			}
			// A replica with older state posts it again, under the same id: the core has it already.
			w.handle(replica, second)
			if ids = w.eventIDs(); len(ids) != 3 || ids[2] != ids[1] {
				t.Errorf("event ids %v, want the second one again", ids)
			}
		})
	}
}

func TestTwoRefusedSyncsOfOneSecondAreTwoExceptions(t *testing.T) {
	w := sameSecond(t)
	first, second := ended("Failed", "2026-12-31T21:31:22Z", "e5550836"), ended("Failed", "2026-12-31T21:31:39Z", "8605d26b")
	w.handle(w.a, first, first)
	w.handle(w.agent(), first)
	w.handle(w.a, second, second)
	w.handle(w.agent(), second)
	if n := len(w.core.of("deploy.exception")); n != 2 {
		t.Fatalf("%d exceptions, want 2", n)
	}
	if n := len(w.state(nil)["exceptions"].(map[string]any)); n != 2 { // one operation, in the old form and in the new one
		t.Errorf("%d refusals are remembered", n)
	}
}

// The state of an agent before 0.82.0 has the operation's key alone. The operation it posted last is not reported again, and the next one is.
func TestAnUpgradeReportsNothingTwice(t *testing.T) {
	const key, app = "uid-app@2026-12-31T21:31:22Z", "argocd-apps/web"
	w := sameSecond(t)
	raw, _ := json.Marshal(map[string]any{"epoch": "", "seq": 0, "outcomes": map[string]string{app: key},
		"exceptions": map[string]string{"refused|" + app + "|" + key: "2026-12-31T21:31:40Z"}})
	w.kube.data["clearance-system/clearance-argocd-agent-state"] = map[string]string{"state.json": string(raw)}
	a := w.agent()
	w.handle(a, ended("Failed", "2026-12-31T21:31:39Z", "8605d26b"))
	if o, x := len(w.core.of("deploy.outcome")), len(w.core.of("deploy.exception")); o != 0 || x != 0 {
		t.Fatalf("after the upgrade: %d outcomes and %d exceptions again", o, x)
	}
	next := ended("Failed", "2026-12-31T21:40:01Z", "8605d26b")
	next.StartedAt = "2026-12-31T21:40:00Z"
	w.handle(a, next, next)
	if o, x := len(w.core.of("deploy.outcome")), len(w.core.of("deploy.exception")); o != 1 || x != 1 {
		t.Fatalf("the next sync: %d outcomes and %d exceptions, want one each", o, x)
	}
}

// An agent before 0.82.0 finds what it looks for in the state, and drops the field that it does not know. The upgrade after that reports
// nothing twice either.
func TestARollbackReportsNothingTwice(t *testing.T) {
	const key, app = "uid-app@2026-12-31T21:31:22Z", "argocd-apps/web"
	w := sameSecond(t)
	op := ended("Failed", "2026-12-31T21:31:39Z", "8605d26b")
	w.handle(w.a, op)
	st := w.state(func(st map[string]any) {
		if st["outcomeEnds"] == nil {
			t.Error("the state has no end of the operation, so this shows nothing")
		}
		delete(st, "outcomeEnds")
	})
	if got := st["outcomes"].(map[string]any)[app]; got != key {
		t.Errorf("outcomes has %v, an older agent looks for %s", got, key)
	}
	if st["exceptions"].(map[string]any)["refused|"+app+"|"+key] == nil {
		t.Errorf("an older agent does not find the refusal: %v", st["exceptions"])
	}
	w.handle(w.agent(), op)
	if o, x := len(w.core.of("deploy.outcome")), len(w.core.of("deploy.exception")); o != 1 || x != 1 {
		t.Errorf("%d outcomes and %d exceptions, want one each", o, x)
	}
}

// The core takes printable ASCII of 1 to 256 bytes. Many sources do not make the id longer, and each of them counts.
func TestTheEventIDOfAnApplicationWithManySources(t *testing.T) {
	var revisions []string
	for i := range 20 {
		revisions = append(revisions, strings.Repeat(fmt.Sprintf("%02x", i), 20))
	}
	id := func(r []string) string {
		return agent.EventID(agent.OperationName(webApp(ended("Succeeded", "2026-12-31T21:31:39Z", r...))))
	}
	got := id(revisions)
	if !regexp.MustCompile(`^[\x21-\x7e]{1,256}$`).MatchString(got) || !strings.HasPrefix(got, "uid-app@2026-12-31T21:31:22Z@2026-12-31T21:31:39Z@") {
		t.Errorf("event id %q", got)
	}
	last := append(append([]string{}, revisions[:19]...), "another")
	if id(last) == got {
		t.Error("another revision of the last source has the same id")
	}
}
