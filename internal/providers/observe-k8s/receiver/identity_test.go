package receiver

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

const idEvent = `{"auditID":"11111111-2222-3333-4444-555555555555","stage":"ResponseComplete","requestReceivedTimestamp":"2026-11-09T10:00:00.100000Z",` +
	`"stageTimestamp":"2026-11-09T10:00:00.120000Z","user":{"username":"jo"},"impersonatedUser":{"username":"sam"},"verb":"update",` +
	`"requestURI":"/apis/apps/v1/namespaces/shop/deployments/api?a=1&b=2","responseStatus":{"code":200},` +
	`"objectRef":{"resource":"deployments","namespace":"shop","name":"api","uid":"u","apiGroup":"apps","apiVersion":"v1","resourceVersion":"7","subresource":"scale"}}`

func TestEventIDDiffersWhenAnythingThatTellsTwoRequestsApartDiffers(t *testing.T) {
	ids := map[string]string{EventID([]byte(idEvent)): "the event"}
	for _, c := range [][2]string{
		{`555555555555"`, `555555555556"`}, {"ResponseComplete", "ResponseStarted"}, {"00.100000Z", "00.100001Z"}, {"00.120000Z", "00.120001Z"},
		{`"jo"`, `"joe"`}, {`"sam"`, `"sa"`}, {`"update"`, `"patch"`}, {"a=1", "a=2"}, {"200", "409"}, {`"deployments"`, `"daemonsets"`},
		{`"namespace":"shop"`, `"namespace":"pay"`}, {`"name":"api"`, `"name":"web"`}, {`"uid":"u"`, `"uid":"v"`}, {`"apiGroup":"apps"`, `"apiGroup":"x"`},
		{`"apiVersion":"v1"`, `"apiVersion":"v2"`}, {`"resourceVersion":"7"`, `"resourceVersion":"8"`}, {`"scale"`, `"status"`},
	} {
		ev := strings.Replace(idEvent, c[0], c[1], 1)
		if ev == idEvent {
			t.Fatalf("%s is not in the event", c[0])
		}
		id := EventID([]byte(ev))
		if prior, dup := ids[id]; dup {
			t.Errorf("%s: the same id as %s", c[1], prior)
		}
		ids[id] = c[1]
	}
}

// Every way one event arrives gives one id: the webhook's list, a relay's record (bare, or a message as text or object),
// written with another key order, spacing, time form or escape, and with its bodies cut or not.
func TestEventIDIsTheSameForEveryDelivery(t *testing.T) {
	want := EventID([]byte(idEvent))
	var m map[string]any
	_ = json.Unmarshal([]byte(idEvent), &m)
	m["requestReceivedTimestamp"], m["stageTimestamp"] = "2026-11-09T10:00:00.1Z", "2026-11-09T11:00:00.12+01:00"
	m["annotations"], m["hostname"] = map[string]any{"x": "y"}, "node-1"
	rewritten, _ := json.MarshalIndent(m, "", "  ")
	m["objectRef"].(map[string]any)["resource"] = "secrets"
	m["requestObject"] = map[string]any{"kind": "Secret", "data": map[string]any{"k": "dg=="}}
	m["level"] = "RequestResponse"
	secret, _ := json.Marshal(m)

	got := map[string]json.RawMessage{"as sent": json.RawMessage(idEvent), "written anew": rewritten}
	oneLine, _ := json.Marshal(json.RawMessage(rewritten))
	for name, body := range map[string]string{
		"relayed bare": string(oneLine), "relayed as text": `{"log_type":"audit","message":` + mustQuote(idEvent) + `}`,
		"relayed as an object": `{"log_type":"audit","message":` + string(oneLine) + `}`,
	} {
		raws, err := ParseForwarder([]byte(body))
		if err != nil {
			t.Fatal(name, err)
		}
		items, _, err := SanitizeItems(raws)
		if err != nil {
			t.Fatal(name, err)
		}
		got[name] = items[0]
	}
	items, _, err := Sanitize([]byte(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[` + idEvent + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	got["the webhook"] = items[0]
	for name, item := range got {
		if id := EventID(item); id != want {
			t.Errorf("%s: %s, want %s", name, id, want)
		}
	}
	cutItems, n, err := SanitizeItems([]json.RawMessage{secret})
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if a, b := EventID(secret), EventID(cutItems[0]); a != b {
		t.Errorf("cutting a Secret's body changed the id: %s, %s", a, b)
	}
}

func TestEventIDIsOneTheCoreTakes(t *testing.T) {
	ok := regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)
	if id := EventID([]byte(idEvent)); !strings.HasPrefix(id, "11111111-2222-3333-4444-555555555555~") || !ok.MatchString(id) {
		t.Errorf("%q", id)
	}
	seen := map[string]bool{}
	for _, a := range []string{"a b", "a_b", strings.Repeat("a", 300), strings.Repeat("a", 301), "é", "x\x00y", "~"} {
		for _, id := range []string{EventID([]byte(`{"auditID":` + mustQuote(a) + `}`)), Identifier("gap:" + a)} {
			if !ok.MatchString(id) || seen[id] {
				t.Errorf("audit id %.20q: %q", a, id)
			}
			seen[id] = true
		}
	}
	if s := "gap:prod-1:ConfigMap/shop/x:12"; Identifier(s) != s {
		t.Error("an identifier the core takes is changed")
	}
}
