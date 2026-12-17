package collector

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/observe/pipeline"
)

func scrape(t *testing.T, c *Collector) string {
	t.Helper()
	rec := httptest.NewRecorder()
	c.MetricsHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
	return rec.Body.String()
}

func wantLines(t *testing.T, body string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains("\n"+body, "\n"+l+"\n") {
			t.Errorf("no %q in\n%s", l, body)
		}
	}
}

// The counters move as events pass: received when queued, filtered by rule when the batch is committed (once, though its
// posting was retried), an exception when the pipeline closes it; the queue's gauges say what waits.
func TestMetricsMoveAsEventsPass(t *testing.T) {
	r := newRig(t)
	wantLines(t, scrape(t, r.c), "clearance_observe_events_received_total 0", "clearance_observe_queue_oldest_seconds 0")
	hpa := func() map[string]any {
		return auditEv("system:serviceaccount:kube-system:horizontal-pod-autoscaler", "kube-controller-manager/v1", "update", "deployments", "shop", "web", 200,
			map[string]any{"objectRef": map[string]any{"resource": "deployments", "namespace": "shop", "name": "web", "subresource": "scale"}})
	}
	r.push(hpa(), hpa(), auditEv(human, "kubectl/v1.36.0", "update", "configmaps", "shop", "web-config", 200,
		map[string]any{"responseObject": configMap("shop", "web-config", "2", map[string]any{"k": "v"})}))
	r.advance(90 * time.Second)
	r.core.fail = errors.New("the core is down")
	if _, err := r.c.ProcessOnce(context.Background()); err == nil {
		t.Fatal("posting did not fail")
	}
	m := scrape(t, r.c)
	wantLines(t, m, "clearance_observe_events_received_total 3", "clearance_observe_queue_oldest_seconds 90")
	if strings.Contains(m, "events_filtered_total{") || strings.Contains(m, "clearance_observe_queue_bytes 0\n") {
		t.Errorf("nothing is committed and the queue is not empty:\n%s", m)
	}
	r.core.fail = nil
	r.drain()
	wantLines(t, scrape(t, r.c), `clearance_observe_events_filtered_total{rule="hpa-scale"} 2`, "clearance_observe_queue_oldest_seconds 0")
	if err := r.c.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantLines(t, scrape(t, r.c), `clearance_observe_exceptions_total{exception="out-of-band",kind="ConfigMap",actor="`+human+`"} 1`)

	// Reporting clears the health record's counts, not these.
	if err := r.c.HealthOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantLines(t, scrape(t, r.c), `clearance_observe_events_filtered_total{rule="hpa-scale"} 2`)
}

// The first 20 actors (and kinds) have their own series; the 21st counts as other, and the first ones keep theirs.
func TestMetricsCapTheActorAndKindLabels(t *testing.T) {
	r := newRig(t)
	for i := 1; i <= 22; i++ {
		r.c.metrics.exception(pipeline.Exception{Kind: "out-of-band", ObjectKind: "ConfigMap", Actor: fmt.Sprintf("actor-%d", i)})
	}
	r.c.metrics.exception(pipeline.Exception{Kind: "out-of-band", ObjectKind: "ConfigMap", Actor: "actor-1"})
	for i := 1; i <= 21; i++ {
		r.c.metrics.exception(pipeline.Exception{Kind: "drift", ObjectKind: fmt.Sprintf("Kind%d", i), Actor: "actor-2"})
	}
	m := scrape(t, r.c)
	wantLines(t, m, `clearance_observe_exceptions_total{exception="out-of-band",kind="ConfigMap",actor="actor-1"} 2`,
		`clearance_observe_exceptions_total{exception="out-of-band",kind="ConfigMap",actor="actor-20"} 1`,
		`clearance_observe_exceptions_total{exception="out-of-band",kind="ConfigMap",actor="other"} 2`,
		`clearance_observe_exceptions_total{exception="drift",kind="Kind19",actor="actor-2"} 1`, // ConfigMap was the first of 20
		`clearance_observe_exceptions_total{exception="drift",kind="other",actor="actor-2"} 2`)
	if strings.Contains(m, "actor-21") || strings.Contains(m, "Kind20") {
		t.Errorf("a value past the limit has its own series:\n%s", m)
	}
}

// An actor is a name from outside: it is escaped as the text format says, made valid UTF-8 and cut.
func TestMetricsEscapeTheActor(t *testing.T) {
	r := newRig(t)
	r.c.metrics.exception(pipeline.Exception{Kind: "drift", ObjectKind: "Role", Actor: "a\"b\\c\nd\x01é\xff"})
	r.c.metrics.exception(pipeline.Exception{Kind: "drift", ObjectKind: "Role", Actor: strings.Repeat("x", 1000)})
	wantLines(t, scrape(t, r.c), `clearance_observe_exceptions_total{exception="drift",kind="Role",actor="a\"b\\c\nd`+"\x01é�"+`"} 1`,
		`clearance_observe_exceptions_total{exception="drift",kind="Role",actor="`+strings.Repeat("x", maxLabel)+`"} 1`)
}

func TestMetricsHandlerServesOnlyMetrics(t *testing.T) {
	h := newRig(t).c.MetricsHandler()
	for _, c := range []struct {
		method, path string
		code         int
	}{{"GET", "/", 404}, {"GET", "/audit", 404}, {"GET", "/healthz", 404}, {"POST", "/metrics", 405}, {"HEAD", "/metrics", 200}} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, rec.Code, c.code)
		}
	}
}
