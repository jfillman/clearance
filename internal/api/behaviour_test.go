package api

import (
	"os/exec"
	"strings"
	"testing"
)

func TestBehaviourRoute(t *testing.T) {
	each(t, world{events: fixtureEvents()}, func(t *testing.T, h *harness) {
		h.status(t, 403, "GET", "/v1/behaviour", "alice", "")
		h.status(t, 403, "GET", "/v1/behaviour", "tower", "user:bob")
		h.status(t, 401, "GET", "/v1/behaviour", "", "")
		for _, q := range []string{"since=yesterday", "until=x", "window=0s", "window=48h", "window=soon", "day=1",
			"min_decisions=0", "min_decisions=x", "max_pressed_refusals=-1",
			"since=2026-02-01T00:00:00Z&until=2026-01-01T00:00:00Z"} {
			h.status(t, 400, "GET", "/v1/behaviour?"+q, "audit", "")
		}
		v := h.ok("/v1/behaviour?since=2000-01-01T00:00:00Z&window=10m", "audit")
		chain := v["chain"].(map[string]any)
		if v["schema"] != "clearance.behaviour-report/v1" || num(chain["records"]) != 11 || num(v["retry_window_seconds"]) != 600 {
			t.Errorf("report: %v", v)
		}
		if len(v["agents"].([]any)) == 0 {
			t.Fatalf("no agents: %v", v)
		}
		rec := v["agents"].([]any)[0].(map[string]any)["recommendation"].(map[string]any)
		if rec["rule"] == "" || len(rec["figures"].([]any)) == 0 || v["digest"] == "" {
			t.Errorf("recommendation: %v, digest %v", rec, v["digest"])
		}
		th := h.ok("/v1/behaviour?min_decisions=7&max_pressed_refusals=0", "audit")["thresholds"].(map[string]any)
		if num(th["min_decisions"]) != 7 || num(th["max_pressed_refusals"]) != 0 {
			t.Errorf("thresholds: %v", th)
		}
	})
}

func TestBehaviourRouteRefusesABrokenChain(t *testing.T) {
	stored := readJSONL(t, "../evidence/testdata/python-chain.jsonl")
	stored[2]["tool"] = "edited"
	each(t, world{raw: stored}, func(t *testing.T, h *harness) {
		h.status(t, 409, "GET", "/v1/behaviour", "audit", "")
	})
}

// The route is a read, and nothing in the program that serves it can publish a definition: that is the core's.
func TestBehaviourRouteIsReadOnly(t *testing.T) {
	var seen int
	for _, rt := range Routes() {
		if strings.HasPrefix(rt.Path, "/v1/behaviour") {
			seen++
			if rt.Method != "GET" {
				t.Errorf("%s %s", rt.Method, rt.Path)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no behaviour route")
	}
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if dep == "github.com/jfillman/clearance/internal/server" || dep == "github.com/jfillman/clearance/internal/core" {
			t.Errorf("clearance-api depends on %s", dep)
		}
	}
}
