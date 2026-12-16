package api

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/store"
)

const oldRowValues = `{"id":"c-old","app":"gate-api","objects":[{"kind":"InferenceService","name":"llm","op":"added","fields":[],` +
	`"values":[{"field":"/spec/predictor/model/storageUri","from":"s3://u:oldpw@a/x","to":"https://user:pw123456@host/m"}]}],` +
	`"reasons":[{"subject":"x user:keep@y","rule":"r","tier":2}],"state":"holding","tier":2}`

func TestRedactChangeJSONOnlyTouchesValueStrings(t *testing.T) {
	got := string(redactChangeJSON([]byte(oldRowValues)))
	want := strings.NewReplacer("s3://u:oldpw@a", "s3://REDACTED@a", "https://user:pw123456@host", "https://REDACTED@host").Replace(oldRowValues)
	if got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
	// A row with nothing to redact is the same bytes: no values, values without credentials, an "@" elsewhere.
	for _, row := range []string{
		`{"id":"c","objects":[{"kind":"Deployment","name":"a@b"}],"state":"holding"}`,
		`{"id":"c","objects":[{"values":[{"field":"/spec/storageUri","from":"s3://a/x","to":"s3://b/x"}]}],"reasons":[{"subject":"u@h"}]}`,
		`{ "id" : "c", "objects" : [ { "values" : [ ] } ] , "x":"a@b"}`,
		`not json "values" @`,
	} {
		if got := string(redactChangeJSON([]byte(row))); got != row {
			t.Errorf("changed %q to %q", row, got)
		}
	}
	// Postgres' own text form (spaces after ":" and ",").
	pg := `{"id": "c", "objects": [{"values": [{"to": "https://u:p@h/m", "from": "", "field": "/storageUri"}]}]}`
	if got := string(redactChangeJSON([]byte(pg))); got != strings.Replace(pg, "u:p@", "REDACTED@", 1) {
		t.Errorf("pg form: %s", got)
	}
}

// The list and the single change of the API show no credentials of a row stored before the fix, and a row with no
// values is returned as it was stored.
func TestTheAPIShowsAnOldChangeRowRedacted(t *testing.T) {
	plain := change("c-1", "gate-api", "holding", "group:default/team-gate", 2, "2026-11-01T10:00:00Z", nil)
	old := store.Change{ID: "c-old", App: "gate-api", Env: "prod", State: "holding", Repo: "jfillman/gitops-gate-api", PR: 8,
		Head: strings.Repeat("2", 40), ExpiresAt: plain.ExpiresAt, Record: []byte(oldRowValues)}
	each(t, world{changes: []store.Change{plain, old}}, func(t *testing.T, h *harness) {
		for _, path := range []string{"/v1/clearances", "/v1/clearances/c-old"} {
			body := string(h.get(path, "audit").body)
			if strings.Contains(body, "pw123456") || strings.Contains(body, "oldpw") {
				t.Errorf("%s shows credentials: %s", path, body)
			}
			if !strings.Contains(body, "REDACTED@host") {
				t.Errorf("%s lacks the redacted value: %s", path, body)
			}
		}
		if body := string(h.get("/v1/clearances/c-1", "audit").body); !strings.Contains(body, `"id"`) {
			t.Errorf("c-1: %s", body)
		}
	})
}

func TestRedactChangeJSONHidesAQueryEvenWhenJSONEscapesTheAmpersand(t *testing.T) {
	row := `{"id":"c","objects":[{"values":[{"field":"/storageUri","from":"https://h/m?sig=aaa\u0026se=bbb","to":"https://h/m"}]}]}`
	got := string(redactChangeJSON([]byte(row)))
	if strings.Contains(got, "aaa") || strings.Contains(got, "bbb") || !strings.Contains(got, "sig=REDACTED") {
		t.Fatalf("%s", got)
	}
	if again := string(redactChangeJSON([]byte(got))); again != got {
		t.Fatalf("not stable: %s", again)
	}
	// An unencoded "@" in a password leaves no tail.
	pw := `{"objects":[{"values":[{"to":"s3://u:p@ss@h/x"}]}]}`
	if got := string(redactChangeJSON([]byte(pw))); got != `{"objects":[{"values":[{"to":"s3://REDACTED@h/x"}]}]}` {
		t.Fatalf("%s", got)
	}
}

// A stored model-change reason shows no signed link or password tail, whether or not the row has values, and whichever
// order the row's keys are in; a row that needs no change comes back as it is.
func TestRedactChangeJSONHidesTheAddressInAModelChangeReason(t *testing.T) {
	subj := `InferenceService ns/llm: model changed from \"s3://m/v1\" to \"https://REDACTED@ss@host/m?sig=abc123\" (/spec/predictor/model/storageUri)`
	for name, row := range map[string]string{
		"go order": `{"id":"c","reasons":[{"subject":"x \"https://u:p@h/?a=1\"","rule":"images:new","tier":2},{"subject":"` + subj + `","rule":"model-change","tier":2}],"state":"holding"}`,
		"pg order": `{"id": "c", "state": "holding", "reasons": [{"rule": "images:new", "tier": 2, "subject": "x \"https://u:p@h/?a=1\""}, {"rule": "model-change", "tier": 2, "subject": "` + subj + `"}]}`,
	} {
		got := string(redactChangeJSON([]byte(row)))
		if strings.Contains(got, "abc123") || strings.Contains(got, "ss@") {
			t.Errorf("%s: %s", name, got)
		}
		if !strings.Contains(got, `https://u:p@h/?a=1`) {
			t.Errorf("%s: another rule's reason was changed: %s", name, got)
		}
		if !strings.Contains(got, `to \"https://REDACTED@host/m?sig=REDACTED\" (/spec`) {
			t.Errorf("%s: %s", name, got)
		}
		if again := string(redactChangeJSON([]byte(got))); again != got {
			t.Errorf("%s is not stable: %s", name, again)
		}
	}
	same := `{"id":"c","reasons":[{"subject":"m: model is \"https://REDACTED@h/m?sig=REDACTED\" (/f)","rule":"model-change","tier":2}]}`
	if got := string(redactChangeJSON([]byte(same))); got != same {
		t.Errorf("a reason of the current core changed: %s", got)
	}
}
