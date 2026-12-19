package server_test

// SC-5: POST /v1/records' limit per authenticated sender, through the whole core over HTTP.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/server"
)

// limitedFixture is the observed fixture with the records limit at burst a second's worth and a refill too slow to matter.
func limitedFixture(t *testing.T, lim server.RecordsLimit) *fixture {
	t.Helper()
	f := observedFixture(t)
	cfg := f.core.Config
	cfg.RecordsLimit = lim
	return newFixture(t, cfg)
}

// postRaw posts one record as principal and returns the status, the Retry-After header and the body.
func (f *fixture) postRaw(t *testing.T, principal, provider, kind string, rec map[string]any) (int, string, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"provider": provider, "kind": kind, "record": rec})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", f.srv.URL+"/v1/records", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+principal)
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, resp.Header.Get("Retry-After"), body
}

func (f *fixture) rejectedMetrics(t *testing.T) string {
	t.Helper()
	var m strings.Builder
	if err := f.core.Server.WriteMetrics(&m); err != nil {
		t.Fatal(err)
	}
	return m.String()
}

func TestASenderOverItsBurstIsRefusedWith429AndNothingIsWritten(t *testing.T) {
	f := limitedFixture(t, server.RecordsLimit{PerSecond: 0.001, Burst: 3})
	for i := range 3 {
		if code, _, body := f.postRaw(t, observer, "fake-trail", "observation", observation("ok-"+strconv.Itoa(i), "RunInstances", true)); code != 200 {
			t.Fatalf("write %d within the burst: %d %v", i, code, body)
		}
	}
	before := len(f.records())
	code, retry, body := f.postRaw(t, observer, "fake-trail", "observation", observation("over-1", "RunInstances", true))
	if code != http.StatusTooManyRequests {
		t.Fatalf("over the burst: %d %v", code, body)
	}
	if n, err := strconv.Atoi(retry); err != nil || n < 1 {
		t.Errorf("Retry-After %q is not a whole number of seconds of at least 1", retry)
	}
	if msg, _ := body["error"].(string); !strings.Contains(msg, "rate limit") || !strings.Contains(msg, "burst 3") {
		t.Errorf("the error body does not name the limit: %v", body)
	}
	// The refused record is not in the chain, and nothing else was written for it.
	recs := f.records()
	if len(recs) != before {
		t.Fatalf("a refused write changed the chain from %d to %d records", before, len(recs))
	}
	for _, r := range recs {
		if src, _ := r["source"].(map[string]any); src != nil && src["event_id"] == "over-1" {
			t.Fatal("the refused record is in the chain")
		}
	}
	// The counter moved, under the registered provider's name and the reason.
	if m := f.rejectedMetrics(t); !strings.Contains(m, `clearance_records_rejected_total{source="fake-trail",reason="sender-rate"} 1`+"\n") {
		t.Errorf("counter:\n%s", m)
	}
	f.postRaw(t, observer, "fake-trail", "observation", observation("over-2", "RunInstances", true))
	if m := f.rejectedMetrics(t); !strings.Contains(m, `clearance_records_rejected_total{source="fake-trail",reason="sender-rate"} 2`+"\n") {
		t.Errorf("counter after a second refusal:\n%s", m)
	}
}

func TestAnotherSenderIsUnaffected(t *testing.T) {
	f := limitedFixture(t, server.RecordsLimit{PerSecond: 0.001, Burst: 2})
	for i := range 3 {
		f.postRaw(t, observer, "fake-trail", "observation", observation("a-"+strconv.Itoa(i), "RunInstances", true))
	}
	if code, _, _ := f.postRaw(t, observer, "fake-trail", "observation", observation("a-9", "RunInstances", true)); code != 429 {
		t.Fatalf("the first sender is not limited: %d", code)
	}
	for i := range 2 {
		rec := map[string]any{"session": "s-" + strconv.Itoa(i), "principal": "autopilot-runs/x", "agent": "a", "result": "ok"}
		if code, _, body := f.postRaw(t, gw, "autopilot-gateway", "run.launch", rec); code != 200 {
			t.Fatalf("another sender's write %d: %d %v", i, code, body)
		}
	}
	if m := f.rejectedMetrics(t); strings.Contains(m, `source="autopilot-gateway"`) {
		t.Errorf("the other sender was counted:\n%s", m)
	}
}

func TestARateOfZeroIsNoLimit(t *testing.T) {
	f := limitedFixture(t, server.RecordsLimit{})
	for i := range 30 {
		if code, _, body := f.postRaw(t, observer, "fake-trail", "observation", observation("z-"+strconv.Itoa(i), "RunInstances", true)); code != 200 {
			t.Fatalf("write %d with no limit: %d %v", i, code, body)
		}
	}
	if m := f.rejectedMetrics(t); strings.Contains(m, "clearance_records_rejected_total{") {
		t.Errorf("refusals counted with no limit:\n%s", m)
	}
	l, err := server.ParseRecordsLimit("0", "")
	if err != nil || l.PerSecond != 0 {
		t.Fatalf("CLEARANCE_RECORDS_RATE=0: %+v %v", l, err)
	}
}

// A caller that is not the provider it names is refused 403 as before, and charges no bucket.
func TestOnlyTheRegisteredProviderIsCharged(t *testing.T) {
	f := limitedFixture(t, server.RecordsLimit{PerSecond: 0.001, Burst: 1})
	for range 3 {
		if code, _, _ := f.postRaw(t, gw, "fake-trail", "observation", observation("x", "RunInstances", true)); code != 403 {
			t.Fatalf("a caller naming another provider: %d", code)
		}
	}
	if code, _, body := f.postRaw(t, observer, "fake-trail", "observation", observation("y", "RunInstances", true)); code != 200 {
		t.Fatalf("the real provider's first write: %d %v", code, body)
	}
}

func TestParseRecordsLimit(t *testing.T) {
	if l, err := server.ParseRecordsLimit("", ""); err != nil || l.PerSecond != 50 || l.Burst != 500 {
		t.Errorf("defaults %+v %v, want 50 and 500", l, err)
	}
	if l, err := server.ParseRecordsLimit("2.5", "10"); err != nil || l.PerSecond != 2.5 || l.Burst != 10 {
		t.Errorf("2.5/10: %+v %v", l, err)
	}
	for _, c := range [][2]string{{"-1", ""}, {"x", ""}, {"NaN", ""}, {"Inf", ""}, {"", "-1"}, {"", "1.5"}, {"5", "0"}} {
		if _, err := server.ParseRecordsLimit(c[0], c[1]); err == nil {
			t.Errorf("rate %q burst %q accepted", c[0], c[1])
		}
	}
}
