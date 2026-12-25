package agent_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/token"
)

func (w *world) metrics() string {
	rec := httptest.NewRecorder()
	w.a.ServeMetrics(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body.String()
}

// The feed's reads are counted by what became of them, so a key that is not trusted shows as itself and not as an outage.
func TestTheMetricsSayWhyAFeedWasNotTaken(t *testing.T) {
	w := newWorld(t)
	w.kube.protect("app-a", nil)
	w.feeds.claims = []token.Claims{claim(w.feeds, ch2, "app-a", t0, deploy("web", hex("c")))}
	if !strings.Contains(w.metrics(), "\nclearance_agent_trusted_keys 0\n") {
		t.Errorf("no trusted key:\n%s", w.metrics())
	}
	core := w.feeds.signer
	other, err := newSignerFor(t)
	if err != nil {
		t.Fatal(err)
	}
	w.a = w.pinned(true, core)
	want := func(when string, lines ...string) {
		t.Helper()
		got := w.metrics()
		for _, l := range lines {
			if !strings.Contains(got, "\n"+l) {
				t.Errorf("%s: no %q in\n%s", when, l, got)
			}
		}
	}

	w.feeds.signer = other
	w.feeds.publish()
	if err := w.sync(); err == nil {
		t.Fatal("a feed of another key was taken")
	}
	want("another key", "clearance_agent_trusted_keys 1", `clearance_agent_feed_reads_total{result="untrusted_key"} 1`, `clearance_agent_feed_reads_total{result="verified"} 0`)
	if strings.Contains(w.metrics(), "clearance_agent_feed_verified_timestamp_seconds") {
		t.Error("a last-verified time before any feed verified")
	}

	w.feeds.signer = core
	w.feeds.publish()
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	want("the trusted key", `clearance_agent_feed_reads_total{result="verified"} 1`, "clearance_agent_feed_verified_timestamp_seconds ")

	w.feeds.raw = []byte(`{"feed": 1}`)
	if err := w.sync(); err == nil {
		t.Fatal("a feed that is not one was taken")
	}
	want("not a feed", `clearance_agent_feed_reads_total{result="refused"} 1`, `clearance_agent_feed_reads_total{result="unavailable"} 0`)
}
