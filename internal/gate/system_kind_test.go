package gate_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/definitions/deftest"
	"github.com/jfillman/clearance/internal/gate"
)

// CF-21: proposer kind system (a change a Clearance component registers on its own, the Argo CD plugin's) classifies
// exactly as person: the same tier, reasons, decision, rule, why and requirement for every person case in the subject
// corpus and for agent definition releases. Only the recorded kind differs.
func TestASystemProposerClassifiesAsAPerson(t *testing.T) {
	type tc struct {
		name, baseline string
		req            map[string]any
	}
	var cases []tc
	for _, cc := range corpusCases() {
		if k, ok := cc.Request["proposerKind"]; ok && k != "person" {
			continue // agent and unknown cases are not the person path
		}
		cases = append(cases, tc{cc.Name, cc.Baseline, cc.Request})
	}
	cases = append(cases,
		tc{"a definition release, unchanged", "lab", release(defDoc(t), defDoc(t), nil)},
		tc{"a definition release, new", "lab", release(nil, defDoc(t), nil)})
	if len(cases) < 20 {
		t.Fatalf("only %d person cases: the comparison would prove little", len(cases))
	}
	for _, c := range cases {
		as := func(kind string) (gate.ChangeRequest, gate.Classification) {
			body := map[string]any{}
			for k, v := range c.req {
				body[k] = v
			}
			body["proposerKind"] = kind
			req, err := gate.ParseRequest(body)
			if err != nil {
				t.Fatalf("%s as %s: %v", c.name, kind, err)
			}
			cl, err := gate.Classify(req, corpusBaseline(c.baseline), deftest.Tools(), nil)
			if err != nil {
				t.Fatalf("%s as %s: %v", c.name, kind, err)
			}
			return req, cl
		}
		_, person := as("person")
		req, system := as("system")
		if req.ProposerKind != "system" {
			t.Errorf("%s: the parsed kind is %q", c.name, req.ProposerKind)
		}
		if !reflect.DeepEqual(person, system) {
			t.Errorf("%s: person %+v, system %+v", c.name, person, system)
		}
		if ch := gate.Open(req, system, T0, "app-gate-api-cicd/pipeline-runner"); ch.ProposerKind != "system" {
			t.Errorf("%s: the change records %q", c.name, ch.ProposerKind)
		}
	}
}

func TestTheParserAcceptsSystemAndStillRefusesAnUnknownKind(t *testing.T) {
	req, err := gate.ParseRequest(change(map[string]any{"proposerKind": "system", "proposer": "system:argocd-cmp"}))
	if err != nil || req.ProposerKind != "system" {
		t.Fatalf("system: %v %q", err, req.ProposerKind)
	}
	for _, kind := range []string{"robot", "System", "automation"} {
		_, err := gate.ParseRequest(change(map[string]any{"proposerKind": kind}))
		var bc *gate.BadChange
		if !errors.As(err, &bc) || !strings.Contains(bc.Message, "proposerKind is person, agent, system or unknown") {
			t.Errorf("%s: %v", kind, err)
		}
	}
	// provenanceReason stays unknown-only: system is not a way to send one.
	_, err = gate.ParseRequest(change(map[string]any{"proposerKind": "system", "provenanceReason": "unvouched-commits"}))
	var bc *gate.BadChange
	if !errors.As(err, &bc) {
		t.Errorf("a reason with system: %v", err)
	}
}
