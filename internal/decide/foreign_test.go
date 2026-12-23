package decide_test

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/decide"
)

func TestTheForeignSkippedRulesAreRealRulesWithNames(t *testing.T) {
	e, err := decide.New(decide.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range decide.ForeignSkippedRules(e) {
		if k.Name == "" || k.Reason != decide.SkipReasonForeignProfile {
			t.Errorf("%+v is not a rule of the policy in force", k)
		}
	}
}

func TestDecodeForeignIsLenientAboutWhatItDoesNotNeedAndStrictAboutWhatItDoes(t *testing.T) {
	ok := `{"subject":{"type":"anything","id":"a","properties":{"x":1}},"action":{"name":"tools/call","properties":{"args":{"q":1},"args_truncated":true}},
	  "resource":{"id":"t"},"context":{"unknown":[1,2]},"extra":true}`
	fr, err := decide.DecodeForeign(strings.NewReader(ok))
	if err != nil || !fr.ArgsTruncated || string(fr.Args) != `{"q":1}` || !fr.IsToolCall() {
		t.Fatalf("%v %+v", err, fr)
	}
	for _, bad := range []string{``, `null`, `[]`, `{}`, `{"subject":{"id":"a"},"action":{"name":"x"}}`,
		`{"subject":{"id":1},"action":{"name":"x"},"resource":{"id":"t"}}`,
		`{"subject":{"id":"a"},"action":{"name":"x","properties":{"args":[1]}},"resource":{"id":"t"}}`,
		`{"subject":{"id":"a"},"action":{"name":"x","properties":{"args_truncated":"yes"}},"resource":{"id":"t"}}`} {
		if _, err := decide.DecodeForeign(strings.NewReader(bad)); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestServiceAccountOfReadsOnlyTheKubernetesSPIFFEForm(t *testing.T) {
	for id, want := range map[string]string{"spiffe://example.org/ns/a/sa/b": "a/b", "spiffe://x.y/ns/prod/sa/bot-1": "prod/bot-1"} {
		if got, ok := decide.ServiceAccountOf(id); !ok || got != want {
			t.Errorf("%s: %q %v", id, got, ok)
		}
	}
	for _, id := range []string{"spiffe://example.org/workload", "spiffe://example.org/ns/a/sa/b/c", "agent:x", "https://example.org/ns/a/sa/b",
		"spiffe://example.org/ns/A/sa/b"} {
		if _, ok := decide.ServiceAccountOf(id); ok {
			t.Errorf("%s was read as a service account", id)
		}
	}
}
