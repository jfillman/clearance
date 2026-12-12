package gate_test

// Coverage of resolution.go and resolution_bulk.go: who may resolve an observation or an exception, what a
// resolution records, and what a bulk call does with the items it cannot resolve. Memory store, no network.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/vocab"
)

const obsScope = "acct-resolution-cov"

// resObservation appends an observation record in obsScope and returns its seq.
func resObservation(t *testing.T, f *fixture, id string) int64 {
	t.Helper()
	ev := store.Event{"ts": evidence.ISO(f.clock.now()), "tool": "observation", "boundary": "deployment",
		"coverage": "observed-not-attributed", "scope": obsScope,
		"source":   map[string]any{"name": "cloudtrail", "event_id": id},
		"resource": map[string]any{"kind": "instance", "name": "i-" + id}, "actor": map[string]any{"subject": "arn:aws:iam::111:user/ops"},
		"action": map[string]any{"verb": "write", "api": "RunInstances", "succeeded": true}, "principal": nil, "agent": nil,
		"decision": "allow", "args_sha256": strings.Repeat("0", 64), "result": "observed"}
	var n int64
	err := f.st.Atomic(f.ctx, func(tx store.Tx) error {
		rec, err := tx.Append(f.ctx, ev, evidence.Core("test"))
		if err != nil {
			return err
		}
		n, _ = gate.SeqInt(rec["seq"])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func resSeq(t *testing.T, rec store.Record) int64 {
	t.Helper()
	n, ok := gate.SeqInt(rec["seq"])
	if !ok {
		t.Fatalf("no seq in %v", rec)
	}
	return n
}

func strPtr(s string) *string { return &s }

// resolutions are the resolution records, oldest first.
func resolutions(t *testing.T, f *fixture) []store.Record {
	return f.records(t, evidence.KindResolution)
}

func TestResolutionOnlyAnAdminPersonMayResolveAndNothingIsWrittenOtherwise(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "e-1")
	req := gate.ResolutionRequest{State: "ratified"}
	for _, tc := range []struct {
		name, who, onBehalf, rule string
		status                    int
	}{
		{"a person who is not an admin", "dana", "", "DG-RESOLUTION", 403},
		{"a service account", "ci", "", "DG-PERSON", 403},
		{"a workload that is not a delegate naming an admin", "other", "user:root", "DG-DELEGATE", 403},
		{"a delegate naming a person who is not an admin", "tower", "user:dana", "DG-RESOLUTION", 403},
		{"a delegate naming something that is not a person", "tower", "root", "DG-PERSON", 400},
		{"a person naming an admin (a person is not a delegate)", "dana", "user:root", "DG-DELEGATE", 403},
	} {
		_, err := f.svc.SetResolution(f.ctx, principals[tc.who], obs, req, tc.onBehalf)
		if rule, status := ruleOf(err); rule != tc.rule || status != tc.status {
			t.Errorf("%s: got %v (%s %d), want %s %d", tc.name, err, rule, status, tc.rule, tc.status)
		}
	}
	if n := len(resolutions(t, f)); n != 0 {
		t.Fatalf("refused calls wrote %d resolution records", n)
	}
	// The gate off: nothing is resolved, even by an admin.
	f.svc.Config.Off = true
	if _, err := f.svc.SetResolution(f.ctx, principals["root"], obs, req, ""); err == nil {
		t.Fatal("a resolution was written with the gate off")
	} else if rule, status := ruleOf(err); rule != "DG-OFF" || status != 404 {
		t.Fatal(err)
	}
	if n := len(resolutions(t, f)); n != 0 {
		t.Fatalf("the gate off wrote %d resolution records", n)
	}
}

func TestResolutionByAnAdminRecordsThePersonAndTheObservationItIsAbout(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "e-2")
	note := "rolled back by the on-call"
	out, err := f.svc.SetResolution(f.ctx, principals["root"], obs,
		gate.ResolutionRequest{State: "reverted", Cause: strPtr("human-initiated"), Note: &note}, "")
	if err != nil {
		t.Fatal(err)
	}
	if out.About != obs || out.Scope != obsScope || out.State != "reverted" || out.By != "user:root" || out.Via != nil ||
		out.Cause == nil || *out.Cause != "human-initiated" || out.Note == nil || *out.Note != note {
		t.Fatalf("%+v", out)
	}
	recs := resolutions(t, f)
	if len(recs) != 1 {
		t.Fatalf("%d resolution records", len(recs))
	}
	r := recs[0]
	if resSeq(t, r) != out.Seq || r["scope"] != obsScope || r["principal"] != "user:root" {
		t.Fatalf("%v", r)
	}
	if a, _ := r["about"].(map[string]any); fmt.Sprint(a["seq"]) != fmt.Sprint(obs) {
		t.Fatalf("about: %v", r["about"])
	}
	res, _ := r["resolution"].(map[string]any)
	if res["state"] != "reverted" || res["by"] != "user:root" || res["cause"] != "human-initiated" || res["note"] != note {
		t.Fatalf("resolution: %v", res)
	}
	ini, _ := r["initiator"].(map[string]any)
	if ini["sub"] != "user:root" || ini["iss"] != gate.UnattestedIssuer {
		t.Fatalf("initiator: %v", ini)
	}
	// The record sits in a chain that verifies from genesis.
	if _, err := memory.Load(f.records(t, "")); err != nil {
		t.Fatal(err)
	}
}

func TestResolutionByADelegateNamesTheAdminAndTheDelegate(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "e-3")
	out, err := f.svc.SetResolution(f.ctx, principals["tower"], obs, gate.ResolutionRequest{State: "ratified"}, "user:root")
	if err != nil {
		t.Fatal(err)
	}
	if out.By != "user:root" || out.Via == nil || *out.Via != tower {
		t.Fatalf("%+v", out)
	}
	r := resolutions(t, f)[0]
	ini, _ := r["initiator"].(map[string]any)
	if r["principal"] != "user:root" || ini["sub"] != "user:root" || ini["iss"] != "delegate:"+tower {
		t.Fatalf("a delegate's resolution does not name both: %v", r)
	}
}

func TestResolutionIsAppendOnlyAnEditIsANewRecord(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "e-4")
	a, err := f.svc.SetResolution(f.ctx, principals["root"], obs, gate.ResolutionRequest{State: "still-live"}, "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.svc.SetResolution(f.ctx, principals["root"], obs, gate.ResolutionRequest{State: "ratified"}, "")
	if err != nil {
		t.Fatal(err)
	}
	recs := resolutions(t, f)
	if len(recs) != 2 || a.Seq == b.Seq || b.Seq < a.Seq {
		t.Fatalf("%d records, seqs %d then %d", len(recs), a.Seq, b.Seq)
	}
	if recs[0]["resolution"].(map[string]any)["state"] != "still-live" || recs[1]["resolution"].(map[string]any)["state"] != "ratified" {
		t.Fatalf("the earlier record was rewritten: %v", recs)
	}
}

func TestResolutionRefusesAnUnknownOrUnresolvableTarget(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "e-5")
	c := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	cleared := f.records(t, "deploy.clear")
	if len(cleared) == 0 {
		t.Fatalf("no deploy.clear for %s", c.ID)
	}
	refused := f.report(t, exceptionOf(f, "attempted-refused", ""))
	for name, seq := range map[string]int64{
		"a seq past the chain":           obs + 1000,
		"a deploy.clear record":          resSeq(t, cleared[0]),
		"an attempted-refused exception": resSeq(t, refused),
	} {
		_, err := f.svc.SetResolution(f.ctx, principals["root"], seq, gate.ResolutionRequest{State: "ratified"}, "")
		if rule, status := ruleOf(err); rule != "DG-UNKNOWN" || status != 404 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(resolutions(t, f)); n != 0 {
		t.Fatalf("refused targets wrote %d records", n)
	}
}

func TestResolutionOfAnExceptionIsScopedToItsDestination(t *testing.T) {
	f := newGate(t)
	for _, kind := range []string{"out-of-band", "drift", "untraced-apply"} {
		ex := f.report(t, exceptionOf(f, kind, ""))
		out, err := f.svc.SetResolution(f.ctx, principals["root"], resSeq(t, ex), gate.ResolutionRequest{State: "ratified"}, "")
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if out.Scope != "hangar-prod" {
			t.Errorf("%s: scope %q", kind, out.Scope)
		}
	}
	// A Terraform exception names a workspace, not a cluster.
	ev := exceptionOf(f, "drift", "")
	ev["destination"] = map[string]any{"workspace": map[string]any{"backend": "s3", "key": "env/prod.tfstate", "name": "prod"}}
	ex := f.report(t, ev)
	out, err := f.svc.SetResolution(f.ctx, principals["root"], resSeq(t, ex), gate.ResolutionRequest{State: "ratified"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if out.Scope != "s3/env/prod.tfstate#prod" {
		t.Fatalf("scope %q", out.Scope)
	}
	r := resolutions(t, f)
	if got := r[len(r)-1]["result"]; !strings.HasPrefix(fmt.Sprint(got), "exception ") {
		t.Fatalf("result: %v", got)
	}
}

func TestResolutionRefusesAStateOrCauseOutsideTheVocabulary(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "e-6")
	for name, req := range map[string]gate.ResolutionRequest{
		"an unknown state":                 {State: "forgotten"},
		"reverted without a cause":         {State: "reverted"},
		"reverted with an unknown cause":   {State: "reverted", Cause: strPtr("gremlins")},
		"a cause on a ratified resolution": {State: "ratified", Cause: strPtr("human-initiated")},
	} {
		_, err := f.svc.SetResolution(f.ctx, principals["root"], obs, req, "")
		if rule, status := ruleOf(err); rule != "DG-RESOLUTION" || status != 400 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(resolutions(t, f)); n != 0 {
		t.Fatalf("%d records written for refused requests", n)
	}
}

func TestResolutionScopeAndExceptionKindHelpers(t *testing.T) {
	for k, want := range map[string]bool{"out-of-band": true, "drift": true, "untraced-apply": true, "digest-mismatch": true,
		"attempted-refused": false, "monitoring-protection": false, "": false} {
		if gate.ResolvableExceptionKind(k) != want {
			t.Errorf("ResolvableExceptionKind(%q) != %v", k, want)
		}
	}
	long := strings.Repeat("a", 257)
	for name, tc := range map[string]struct {
		rec  map[string]any
		want string
		ok   bool
	}{
		"cluster":                  {map[string]any{"destination": map[string]any{"cluster": "c1"}}, "c1", true},
		"workspace":                {map[string]any{"destination": map[string]any{"workspace": map[string]any{"backend": "s3", "key": "k", "name": "n"}}}, "s3/k#n", true},
		"cluster wins":             {map[string]any{"destination": map[string]any{"cluster": "c1", "workspace": map[string]any{"backend": "s3", "key": "k", "name": "n"}}}, "c1", true},
		"workspace missing a part": {map[string]any{"destination": map[string]any{"workspace": map[string]any{"backend": "s3", "key": "k"}}}, "", false},
		"no destination":           {map[string]any{}, "", false},
		"a space":                  {map[string]any{"destination": map[string]any{"cluster": "a b"}}, "", false},
		"a control character":      {map[string]any{"destination": map[string]any{"cluster": "a\nb"}}, "", false},
		"non ascii":                {map[string]any{"destination": map[string]any{"cluster": "clüster"}}, "", false},
		"too long":                 {map[string]any{"destination": map[string]any{"cluster": long}}, "", false},
	} {
		got, ok := gate.ExceptionScope(tc.rec)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got %q %v", name, got, ok)
		}
	}
}

// -- bulk ----------------------------------------------------------------------------------------------------------

func TestBulkResolutionIsRefusedForAnyoneButAnAdminAndWritesNothing(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "b-1")
	req := gate.BulkResolutionRequest{Items: []int64{obs}, State: "ratified"}
	for who, rule := range map[string]string{"dana": "DG-RESOLUTION", "ci": "DG-PERSON"} {
		if _, err := f.svc.SetResolutions(f.ctx, principals[who], req, ""); err == nil {
			t.Fatalf("%s resolved in bulk", who)
		} else if r, s := ruleOf(err); r != rule || s != 403 {
			t.Fatalf("%s: %v", who, err)
		}
	}
	if _, err := f.svc.SetResolutions(f.ctx, principals["tower"], req, "user:dana"); err == nil {
		t.Fatal("a delegate resolved in bulk for a non-admin")
	} else if r, _ := ruleOf(err); r != "DG-RESOLUTION" {
		t.Fatal(err)
	}
	if n := len(resolutions(t, f)); n != 0 {
		t.Fatalf("refused bulk calls wrote %d records", n)
	}
	f.svc.Config.Off = true
	if _, err := f.svc.SetResolutions(f.ctx, principals["root"], req, ""); err == nil {
		t.Fatal("bulk resolved with the gate off")
	}
}

func TestBulkResolutionRefusesTheWholeCallOnBadInput(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "b-2")
	tooMany := make([]int64, gate.MaxBulkResolutions+1)
	for i := range tooMany {
		tooMany[i] = int64(i)
	}
	for name, req := range map[string]gate.BulkResolutionRequest{
		"no items":                 {State: "ratified"},
		"too many items":           {Items: tooMany, State: "ratified"},
		"a negative seq":           {Items: []int64{obs, -1}, State: "ratified"},
		"an unknown state":         {Items: []int64{obs}, State: "forgotten"},
		"reverted without a cause": {Items: []int64{obs}, State: "reverted"},
	} {
		_, err := f.svc.SetResolutions(f.ctx, principals["root"], req, "")
		if rule, status := ruleOf(err); rule != "DG-RESOLUTION" || status != 400 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(resolutions(t, f)); n != 0 {
		t.Fatalf("a refused call wrote %d records (one bad input must refuse all)", n)
	}
}

// A bulk call is per item for items it cannot resolve: those are skipped with the reason and reported, and the rest
// are still written, each as its own record carrying the same batch id and the number of records written.
func TestBulkResolutionWithItemsItCannotResolveSkipsThemAndReportsThem(t *testing.T) {
	f := newGate(t)
	a := resObservation(t, f, "b-3a")
	b := resObservation(t, f, "b-3b")
	drift := resSeq(t, f.report(t, exceptionOf(f, "drift", "")))
	refused := resSeq(t, f.report(t, exceptionOf(f, "attempted-refused", "")))
	unknown := b + 1000
	note := "reviewed"
	out, err := f.svc.SetResolutions(f.ctx, principals["root"], gate.BulkResolutionRequest{
		Items: []int64{a, unknown, b, a, refused, drift}, State: "ratified", Note: &note}, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.Batch, "bulk-") || out.By != "user:root" || out.Via != nil || out.State != "ratified" || out.TS == "" {
		t.Fatalf("%+v", out)
	}
	if len(out.Recorded) != 3 || out.Recorded[0].Seq != a || out.Recorded[1].Seq != b || out.Recorded[2].Seq != drift {
		t.Fatalf("recorded: %+v", out.Recorded)
	}
	if out.Recorded[0].Scope != obsScope || out.Recorded[2].Scope != "hangar-prod" {
		t.Fatalf("scopes: %+v", out.Recorded)
	}
	skipped := map[int64]string{}
	for _, s := range out.Skipped {
		skipped[s.Seq] = s.Reason
	}
	if len(out.Skipped) != 3 || skipped[unknown] == "" || skipped[refused] == "" || !strings.Contains(skipped[a], "twice") {
		t.Fatalf("skipped: %+v", out.Skipped)
	}
	if len(out.Failed) != 0 {
		t.Fatalf("failed: %+v", out.Failed)
	}
	recs := resolutions(t, f)
	if len(recs) != 3 {
		t.Fatalf("%d records for 3 resolved items", len(recs))
	}
	seen := map[int64]bool{}
	for i, r := range recs {
		res := r["resolution"].(map[string]any)
		batch, _ := res["batch"].(map[string]any)
		if batch["id"] != out.Batch || fmt.Sprint(batch["size"]) != "3" || res["state"] != "ratified" || res["note"] != note || res["by"] != "user:root" {
			t.Errorf("record %d: %v", i, res)
		}
		if resSeq(t, r) != out.Recorded[i].RecordSeq || r["principal"] != "user:root" {
			t.Errorf("record %d does not match its report: %v vs %+v", i, r, out.Recorded[i])
		}
		a, _ := r["about"].(map[string]any)
		n, _ := gate.SeqInt(a["seq"])
		seen[n] = true
	}
	if !seen[a] || !seen[b] || !seen[drift] || seen[refused] || seen[unknown] {
		t.Fatalf("records are about %v", seen)
	}
	if _, err := memory.Load(f.records(t, "")); err != nil {
		t.Fatal(err)
	}
}

func TestBulkResolutionOfOnlyUnresolvableItemsIsASuccessThatWritesNothing(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "b-4")
	out, err := f.svc.SetResolutions(f.ctx, principals["root"], gate.BulkResolutionRequest{Items: []int64{obs + 500}, State: "ratified"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Recorded) != 0 || len(out.Skipped) != 1 || out.Skipped[0].Seq != obs+500 {
		t.Fatalf("%+v", out)
	}
	if n := len(resolutions(t, f)); n != 0 {
		t.Fatalf("%d records", n)
	}
}

func TestBulkResolutionByADelegateNamesBoth(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "b-5")
	out, err := f.svc.SetResolutions(f.ctx, principals["tower"], gate.BulkResolutionRequest{Items: []int64{obs}, State: "still-live"}, "user:root")
	if err != nil {
		t.Fatal(err)
	}
	if out.By != "user:root" || out.Via == nil || *out.Via != tower || len(out.Recorded) != 1 {
		t.Fatalf("%+v", out)
	}
	if ini, _ := resolutions(t, f)[0]["initiator"].(map[string]any); ini["iss"] != "delegate:"+tower {
		t.Fatalf("%v", ini)
	}
}

func TestBulkResolutionBatchIdsDiffer(t *testing.T) {
	f := newGate(t)
	obs := resObservation(t, f, "b-6")
	ids := map[string]bool{}
	for i := 0; i < 5; i++ {
		out, err := f.svc.SetResolutions(f.ctx, principals["root"], gate.BulkResolutionRequest{Items: []int64{obs}, State: "ratified"}, "")
		if err != nil {
			t.Fatal(err)
		}
		ids[out.Batch] = true
	}
	if len(ids) != 5 {
		t.Fatalf("batch ids repeat: %v", ids)
	}
}

// -- HTTP ----------------------------------------------------------------------------------------------------------

func TestResolutionRoutes(t *testing.T) {
	f := newGate(t)
	mux := serve(f)
	obs := resObservation(t, f, "h-1")
	one := fmt.Sprintf("/v1/observations/%d/resolution", obs)
	// No principal: 401.
	if code, _ := call(mux, "POST", one, "", map[string]any{"state": "ratified"}, nil); code != http.StatusUnauthorized {
		t.Fatal(code)
	}
	if code, _ := call(mux, "POST", "/v1/observations/resolutions", "", map[string]any{"items": []int64{obs}, "state": "ratified"}, nil); code != http.StatusUnauthorized {
		t.Fatal(code)
	}
	// A person who is not an admin: 403 with the rule.
	if code, body := call(mux, "POST", one, "dana", map[string]any{"state": "ratified"}, nil); code != 403 || body["rule"] != "DG-RESOLUTION" {
		t.Fatal(code, body)
	}
	if code, body := call(mux, "POST", "/v1/observations/resolutions", "dana", map[string]any{"items": []int64{obs}, "state": "ratified"}, nil); code != 403 || body["rule"] != "DG-RESOLUTION" {
		t.Fatal(code, body)
	}
	if n := len(resolutions(t, f)); n != 0 {
		t.Fatalf("%d records written for refused calls", n)
	}
	// Malformed requests: a bad seq, an unknown field, trailing data, a body over the cap.
	for name, tc := range map[string]struct {
		path string
		body any
		want int
	}{
		"a seq that is not a number": {"/v1/observations/abc/resolution", map[string]any{"state": "ratified"}, 400},
		"a negative seq":             {"/v1/observations/-1/resolution", map[string]any{"state": "ratified"}, 400},
		"an unknown field":           {one, map[string]any{"state": "ratified", "colour": "red"}, 400},
		"a body over the cap":        {one, map[string]any{"state": "ratified", "note": strings.Repeat("x", gate.MaxResolutionBody)}, 413},
		"bulk: an unknown field":     {"/v1/observations/resolutions", map[string]any{"items": []int64{obs}, "state": "ratified", "colour": "red"}, 400},
		"bulk: a body over the cap":  {"/v1/observations/resolutions", map[string]any{"items": []int64{obs}, "state": "ratified", "note": strings.Repeat("x", gate.MaxBulkResolutionBody)}, 413},
	} {
		if code, _ := call(mux, "POST", tc.path, "root", tc.body, nil); code != tc.want {
			t.Errorf("%s: %d, want %d", name, code, tc.want)
		}
	}
	// A body with trailing data after the object.
	for _, path := range []string{one, "/v1/observations/resolutions"} {
		r := newRawRequest(path, "root", `{"state":"ratified","items":[`+fmt.Sprint(obs)+`]} {}`)
		if code := serveRaw(mux, r); code != 400 {
			t.Errorf("trailing data on %s: %d", path, code)
		}
	}
	// The happy paths.
	code, body := call(mux, "POST", one, "root", map[string]any{"state": "ratified"}, nil)
	if code != 200 || body["by"] != "user:root" || body["scope"] != obsScope {
		t.Fatal(code, body)
	}
	code, body = call(mux, "POST", "/v1/observations/resolutions", "root", map[string]any{"items": []int64{obs}, "state": "still-live"}, nil)
	if code != 200 || len(body["recorded"].([]any)) != 1 {
		t.Fatal(code, body)
	}
	// A delegate names the admin by header.
	code, body = call(mux, "POST", one, "tower", map[string]any{"state": "ratified"}, map[string]string{vocab.Get().OnBehalfOfHeader: "user:root"})
	if code != 200 || body["via"] != tower {
		t.Fatal(code, body)
	}
	if n := len(resolutions(t, f)); n != 3 {
		t.Fatalf("%d records, want 3", n)
	}
}

func newRawRequest(path, who, body string) *http.Request {
	r, _ := http.NewRequest("POST", path, strings.NewReader(body))
	return r.WithContext(authn.WithPrincipal(r.Context(), principals[who]))
}

func serveRaw(mux *http.ServeMux, r *http.Request) int {
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w.Code
}
