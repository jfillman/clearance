package gate_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
)

// v0.73.0's wording of a model-change reason, copied from internal/gate/classify.go at that tag (v0.64.0 has the same):
// the login was hidden up to the FIRST "@" and the query was not.
var legacyUserinfo = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/@\s]*@`)

func legacyShow(v string) string {
	if v == "" {
		return "(none)"
	}
	return strconv.Quote(legacyUserinfo.ReplaceAllString(v, "${1}REDACTED@"))
}

func legacyReason(from, to, field string) gate.Reason {
	return gate.Reason{Subject: fmt.Sprintf("%s: model changed from %s to %s (%s)", "InferenceService ns/llm", legacyShow(from), legacyShow(to), field),
		Rule: "model-change", Tier: 2}
}

func rowWith(t *testing.T, rs ...gate.Reason) []byte {
	t.Helper()
	b, err := json.Marshal(&gate.Change{ID: "ch-1", App: "a", Env: "e", Repo: "r", Head: strings.Repeat("1", 40), Reasons: rs})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAChangeStoredBy073ShowsItsModelReasonsRedacted(t *testing.T) {
	const f = "/spec/predictor/model/storageUri"
	other := gate.Reason{Subject: `image "https://u:p@h/i?sig=keep" is new`, Rule: "images:new", Tier: 2}
	row := rowWith(t,
		legacyReason("s3://m/v1", "https://host/m?sig=abc123&se=2030", f),                                                           // a signed link
		legacyReason("s3://m/v1", "https://u:p@ss@host/m", f),                                                                       // a password with an "@": the tail "ss@" was left
		gate.Reason{Subject: `InferenceService ns/llm: model is "https://h/m?sig=zzz9" (` + f + `)`, Rule: "model-change", Tier: 2}, // an added model
		other,
		gate.Reason{Subject: "InferenceService ns/llm: model changed (" + f + ")", Rule: "model-change", Tier: 2},
	)
	c, err := gate.FromRecord(row)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`InferenceService ns/llm: model changed from "s3://m/v1" to "https://host/m?sig=REDACTED&se=REDACTED" (` + f + `)`,
		`InferenceService ns/llm: model changed from "s3://m/v1" to "https://REDACTED@host/m" (` + f + `)`,
		`InferenceService ns/llm: model is "https://h/m?sig=REDACTED" (` + f + `)`,
		other.Subject, // another rule's reason, quotes and all, is not touched
		"InferenceService ns/llm: model changed (" + f + ")",
	}
	for i, w := range want {
		if c.Reasons[i].Subject != w {
			t.Errorf("reason %d:\n got %s\nwant %s", i, c.Reasons[i].Subject, w)
		}
	}
	for _, secret := range []string{"abc123", "ss@", "zzz9"} {
		for _, r := range c.Reasons {
			if strings.Contains(r.Subject, secret) {
				t.Errorf("%q is still shown: %s", secret, r.Subject)
			}
		}
	}
	// Redacting twice is redacting once.
	again, _ := json.Marshal(c)
	c2, err := gate.FromRecord(again)
	if err != nil {
		t.Fatal(err)
	}
	for i := range c.Reasons {
		if c2.Reasons[i] != c.Reasons[i] {
			t.Errorf("reason %d changed on the second read: %q", i, c2.Reasons[i].Subject)
		}
	}
}

// A reason the current core wrote comes back as it was written.
func TestAReasonOfTheCurrentCoreIsReadAsWritten(t *testing.T) {
	f := newGate(t)
	o := inferenceService([]string{"/spec/predictor/model/storageUri"}, []any{map[string]any{"field": "/spec/predictor/model/storageUri",
		"from": "https://u:p@h/a?sig=1", "to": "https://h/b?sig=2&x=y"}})
	c := f.register(t, "ci", change(map[string]any{"objects": objs(o)}))
	row, _ := f.st.Change(f.ctx, c.ID)
	read, err := gate.FromRecord(row.Record)
	if err != nil {
		t.Fatal(err)
	}
	for i := range c.Reasons {
		if read.Reasons[i] != c.Reasons[i] {
			t.Errorf("reason %d: %q became %q", i, c.Reasons[i].Subject, read.Reasons[i].Subject)
		}
	}
}
