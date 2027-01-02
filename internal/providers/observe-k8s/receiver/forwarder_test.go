package receiver

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fwdSetup(t *testing.T, sink *memSink) *env {
	t.Helper()
	serverCA, clientCA := newPKI(t, "server-ca"), newPKI(t, "client-ca")
	r, err := New(Config{Sink: sink, AllowedClients: []string{"log-forwarder"}, Format: FormatForwarder, DedupWindow: 100})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(r)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCA.issue(t, "collector", true)}, ClientCAs: clientCA.pool(),
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &env{srv: srv, apis: clientCA, rcv: r, sink: sink, ca: serverCA}
}

func TestParseForwarderShapes(t *testing.T) {
	a, b := ev("a", "configmaps", ""), ev("b", "configmaps", "")
	wrapped := `{"@timestamp":"2026-12-04T10:00:00Z","log_type":"audit","log_source":"kubeAPI","message":` + mustQuote(b) + `}`
	wrappedObj := `{"log_type":"audit","message":` + b + `}`
	for name, body := range map[string]string{
		"ndjson":         a + "\n" + b + "\n",
		"array":          "[" + a + "," + b + "]",
		"string message": a + "\n" + wrapped,
		"object message": a + "\n" + wrappedObj,
	} {
		raws, err := ParseForwarder([]byte(body))
		if err != nil || len(raws) != 2 {
			t.Fatalf("%s: %d events, %v", name, len(raws), err)
		}
		for i, id := range []string{"a", "b"} {
			if got := EventID(raws[i]); !strings.HasPrefix(got, id+"~") {
				t.Fatalf("%s: event %d is %s", name, i, raws[i])
			}
		}
	}
	for name, body := range map[string]string{
		"empty": "", "not json": "x\n", "no event": `{"log_type":"audit"}`, "message not event": `{"message":"hello"}`,
		"message without id": `{"message":{"verb":"get"}}`,
	} {
		if _, err := ParseForwarder([]byte(body)); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func mustQuote(s string) string { b, _ := json.Marshal(s); return string(b) }

// CI: a replayed batch creates no duplicate (the forwarder delivers at least once).
func TestReplayedForwarderBatchQueuesNothingTwice(t *testing.T) {
	sink := &memSink{}
	e := fwdSetup(t, sink)
	cert := e.apis.issue(t, "log-forwarder", false)
	c := e.client(&cert)
	batch := ev("a", "configmaps", "") + "\n" + ev("b", "configmaps", "") + "\n"
	for i := 0; i < 3; i++ {
		resp, err := post(t, c, e.srv.URL, batch)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("delivery %d: %v %v", i, resp, err)
		}
		resp.Body.Close()
	}
	if n := sink.count(); n != 2 {
		t.Fatalf("%d events queued from three deliveries of two; want 2", n)
	}
	// A batch that repeats one id inside itself, and mixes in a new one.
	resp, _ := post(t, c, e.srv.URL, ev("c", "configmaps", "")+"\n"+ev("c", "configmaps", "")+"\n"+ev("a", "configmaps", ""))
	resp.Body.Close()
	if n := sink.count(); n != 3 {
		t.Fatalf("%d events queued; want 3", n)
	}
	if st := e.rcv.Status(); st.Duplicates != 6 || st.Events != 3 {
		t.Fatalf("status %+v", st)
	}
}

// An id is remembered only once its append returned: a failed append must not make the retry look like a replay.
func TestFailedAppendIsNotRemembered(t *testing.T) {
	sink := &memSink{}
	e := fwdSetup(t, sink)
	cert := e.apis.issue(t, "log-forwarder", false)
	c := e.client(&cert)
	sink.err = http.ErrAbortHandler
	resp, _ := post(t, c, e.srv.URL, ev("a", "configmaps", ""))
	if resp.StatusCode != 503 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	resp.Body.Close()
	sink.mu.Lock()
	sink.err = nil
	sink.mu.Unlock()
	resp, _ = post(t, c, e.srv.URL, ev("a", "configmaps", ""))
	resp.Body.Close()
	if resp.StatusCode != 200 || sink.count() != 1 {
		t.Fatalf("the retry: %d, %d queued", resp.StatusCode, sink.count())
	}
}

// Negative: a client without the forwarder's certificate is refused, and a certificate that chains but names another
// identity is refused.
func TestForwarderNeedsTheRightCertificate(t *testing.T) {
	sink := &memSink{}
	e := fwdSetup(t, sink)
	if resp, err := post(t, e.client(nil), e.srv.URL, ev("a", "configmaps", "")); err == nil {
		resp.Body.Close()
		t.Fatalf("no certificate: answered %d", resp.StatusCode)
	}
	other := newPKI(t, "other-ca").issue(t, "log-forwarder", false)
	if resp, err := post(t, e.client(&other), e.srv.URL, ev("a", "configmaps", "")); err == nil {
		resp.Body.Close()
		t.Fatalf("a certificate from another CA: answered %d", resp.StatusCode)
	}
	wrong := e.apis.issue(t, "someone-else", false)
	resp, err := post(t, e.client(&wrong), e.srv.URL, ev("a", "configmaps", ""))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong identity: %v %v", resp, err)
	}
	resp.Body.Close()
	if sink.count() != 0 {
		t.Fatal("a refused client queued events")
	}
}

// A Secret body in a forwarder record is cut like any other (the forwarder's audit policy is the cluster's own).
func TestForwarderSecretBodiesAreCut(t *testing.T) {
	sink := &memSink{}
	e := fwdSetup(t, sink)
	cert := e.apis.issue(t, "log-forwarder", false)
	body := strings.Replace(ev("s", "secrets", `,"requestObject":{"kind":"Secret","data":{"k":"dmFsdWU="}}`), `"level":"Metadata"`, `"level":"Request"`, 1)
	resp, _ := post(t, e.client(&cert), e.srv.URL, `{"message":`+mustQuote(body)+`}`)
	resp.Body.Close()
	if sink.count() != 1 || strings.Contains(string(sink.items[0]), "dmFsdWU=") {
		t.Fatalf("a Secret body was queued: %s", sink.items)
	}
}

func TestSeenIsBounded(t *testing.T) {
	s := newSeen(3)
	for _, id := range []string{"a", "b", "c", "d"} {
		s.add(id)
	}
	if s.has("a") || !s.has("b") || !s.has("d") || len(s.set) != 3 {
		t.Fatalf("%v", s.set)
	}
}

func FuzzParseForwarder(f *testing.F) {
	f.Add([]byte(ev("a", "configmaps", "") + "\n"))
	f.Add([]byte(`[{"message":"{\"auditID\":\"x\"}"}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		raws, err := ParseForwarder(b)
		if err != nil {
			return
		}
		for _, r := range raws {
			var m map[string]any
			if json.Unmarshal(r, &m) != nil || m["auditID"] == nil {
				t.Fatalf("not an event: %s", r)
			}
		}
	})
}

// One audit id can be on two requests, and on two stages of one: each event is queued, and each one once.
func TestTwoEventsWithOneAuditIDAreBothQueued(t *testing.T) {
	sink := &memSink{}
	e := fwdSetup(t, sink)
	cert := e.apis.issue(t, "log-forwarder", false)
	c := e.client(&cert)
	batch := ev("x", "configmaps", "") + "\n" + ev("x", "deployments", "") + "\n" +
		strings.Replace(ev("x", "deployments", ""), "ResponseComplete", "RequestReceived", 1)
	for range 2 {
		resp, err := post(t, c, e.srv.URL, batch)
		if err != nil || resp.StatusCode != 200 {
			t.Fatal(resp, err)
		}
		resp.Body.Close()
	}
	if n := sink.count(); n != 3 {
		t.Fatalf("%d events queued from two deliveries of three; want 3", n)
	}
}
