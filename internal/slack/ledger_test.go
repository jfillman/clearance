package slack

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func ledgerBlock(state, detail string, chain, witnessed int64, holding bool) map[string]any {
	return map[string]any{"enabled": true, "origin": "example-ledger", "state": state, "detail": detail, "chain": chain, "ledger": chain,
		"witnessed": witnessed, "tier3_wait": true, "holding": holding}
}

func (f *fakeClearance) setLedger(status int, block map[string]any) {
	f.mu.Lock()
	f.readyz, f.ledger = status, block
	f.mu.Unlock()
}

// The ops channel hears of the ledger once when it becomes unhealthy, again each LedgerReminderEvery while it stays so, and
// once when it recovers; a restart repeats nothing and a failed read of /readyz is not a transition.
func TestTheLedgersTroubleIsSaidOnceRemindedAndRecovered(t *testing.T) {
	r := newRig(t, testRoutes)
	n := r.svc.Notifier
	start := r.now
	poll := func(what string, wantErr bool, want ...string) slackCall {
		t.Helper()
		r.slack.reset()
		if err := n.alertLedger(bg); (err != nil) != wantErr {
			t.Fatalf("%s: error %v", what, err)
		}
		calls := r.slack.called("chat.postMessage")
		if got := texts(r.slack, "C_OPS"); strings.Join(got, "|") != strings.Join(want, "|") || len(calls) != len(want) {
			t.Fatalf("%s: ops got %q of %d posts, want %q", what, got, len(calls), want)
		}
		if len(calls) == 0 {
			return slackCall{}
		}
		return calls[0]
	}
	restart := func() {
		n = &Notifier{Cfg: n.Cfg, Routes: n.Routes, Store: r.store, Slack: n.Slack, Clear: n.Clear, Log: n.Log, Now: n.Now}
	}

	poll("the ledger is off", false)
	r.clr.setLedger(0, ledgerBlock("current", "", 9, 9, false))
	poll("healthy from the start", false)
	r.clr.setLedger(0, ledgerBlock("checkpointing", "", 10, 9, false))
	poll("checkpointing", false)

	r.clr.setLedger(0, ledgerBlock("stalled", "3 records have waited 2m0s for a witnessed checkpoint", 12, 9, true))
	first := blocksText(poll("entering stalled", false, "Evidence ledger unhealthy: stalled"))
	for _, want := range []string{"3 records have waited 2m0s", "3 record(s) are not under a witnessed checkpoint", "Tier 3 changes are waiting"} {
		if !strings.Contains(first, want) {
			t.Errorf("the message lacks %q: %s", want, first)
		}
	}
	r.now = start.Add(2 * time.Minute)
	poll("the same state", false)
	restart()
	poll("the same state after a restart", false)
	r.clr.setLedger(503, nil)
	poll("/readyz fails", true)
	r.clr.setLedger(0, ledgerBlock("witness-unavailable", "no witness answered", 12, 9, true))
	poll("another unhealthy state is the same trouble", false)

	r.now = start.Add(6*time.Hour - time.Second)
	poll("before the interval", false)
	r.now = start.Add(6 * time.Hour)
	if b := blocksText(poll("the reminder", false, "Evidence ledger still unhealthy: witness-unavailable")); !strings.Contains(b, "unhealthy for about 6h") {
		t.Errorf("the reminder says how long: %s", b)
	}
	restart()
	r.now = start.Add(7 * time.Hour)
	poll("after the reminder", false)

	r.clr.setLedger(503, nil)
	poll("/readyz fails again", true)
	r.now = start.Add(8*time.Hour + 5*time.Minute)
	r.clr.setLedger(0, ledgerBlock("current", "", 12, 12, false))
	if b := blocksText(poll("recovery", false, "Evidence ledger recovered")); !strings.Contains(b, "unhealthy for about 8h5m") {
		t.Errorf("the recovery says how long it lasted: %s", b)
	}
	poll("recovered already", false)
	restart()
	poll("recovered, after a restart", false)

	// with the knob off nothing waits, and the message does not say so
	r.clr.setLedger(0, ledgerBlock("witness-rejected", "HTTP 403", 13, 12, false))
	if b := blocksText(poll("a new trouble", false, "Evidence ledger unhealthy: witness-rejected")); strings.Contains(b, "Tier 3") {
		t.Errorf("nothing waits: %s", b)
	}
	// a ledger turned off did not recover
	r.clr.setLedger(0, nil)
	poll("turned off", false)
	r.clr.setLedger(0, ledgerBlock("current", "", 13, 13, false))
	poll("turned on again", false)
}

// A move to witness-rejected from another unhealthy state is said at once, across a restart too, and restarts the
// reminder's clock; it is said once, and moves to the other unhealthy states are not said.
func TestAMoveToWitnessRejectedIsSaidAtOnce(t *testing.T) {
	r := newRig(t, testRoutes)
	n := r.svc.Notifier
	start := r.now
	poll := func(after time.Duration, state string, want ...string) {
		t.Helper()
		r.now = start.Add(after)
		r.slack.reset()
		r.clr.setLedger(0, ledgerBlock(state, "x", 12, 9, true))
		if err := n.alertLedger(bg); err != nil {
			t.Fatal(err)
		}
		if got := texts(r.slack, "C_OPS"); strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("%s after %s: %q, want %q", state, after, got, want)
		}
	}
	restart := func() {
		n = &Notifier{Cfg: n.Cfg, Routes: n.Routes, Store: r.store, Slack: n.Slack, Clear: n.Clear, Log: n.Log, Now: n.Now}
	}
	const rejected = "Evidence ledger unhealthy: witness-rejected"
	poll(0, "witness-unavailable", "Evidence ledger unhealthy: witness-unavailable")
	poll(time.Hour, "stalled")
	restart()
	r.slack.failNext["chat.postMessage"] = 503
	r.clr.setLedger(0, ledgerBlock("witness-rejected", "x", 12, 9, true))
	if err := n.alertLedger(bg); err != nil { // Slack is down: the next poll says it
		t.Fatal(err)
	}
	poll(2*time.Hour, "witness-rejected", rejected)
	restart()
	poll(3*time.Hour, "witness-rejected")
	poll(4*time.Hour, "stalled")
	poll(5*time.Hour, "witness-rejected") // it was the last state said: a flap does not repeat it
	poll(6*time.Hour, "witness-rejected") // the first message's clock no longer counts
	poll(8*time.Hour, "witness-rejected", "Evidence ledger still unhealthy: witness-rejected")
	poll(14*time.Hour, "stalled", "Evidence ledger still unhealthy: stalled")
	poll(15*time.Hour, "witness-rejected", rejected)

	n.Cfg.LedgerReminderEvery = 0 // no reminders: the move is still said
	poll(16*time.Hour, "current", "Evidence ledger recovered")
	poll(17*time.Hour, "stalled", "Evidence ledger unhealthy: stalled")
	poll(18*time.Hour, "witness-rejected", rejected)
}

func TestTheLedgerAlertNeedsAnOpsRoute(t *testing.T) {
	r := newRig(t, strings.Replace(testRoutes, "ops: C_OPS\n", "", 1))
	r.clr.setLedger(0, ledgerBlock("stalled", "x", 2, 1, true))
	if err := r.svc.Notifier.alertLedger(bg); err != nil || len(r.slack.called("chat.postMessage")) != 0 {
		t.Fatalf("%v %v", err, r.slack.calls)
	}
}

func TestTheLedgerAlertWaitsForSlackAndReminderZeroIsOff(t *testing.T) {
	r := newRig(t, testRoutes, func(c *Config) { c.LedgerReminderEvery = 0 })
	n := r.svc.Notifier
	r.clr.setLedger(0, ledgerBlock("stalled", "x", 2, 1, true))
	r.slack.failNext["chat.postMessage"] = 503
	n.alertLedger(bg)
	r.slack.reset()
	n.alertLedger(bg) // Slack was down: the next poll says it
	r.now = r.now.Add(48 * time.Hour)
	n.alertLedger(bg)
	if got := texts(r.slack, "C_OPS"); len(got) != 1 {
		t.Fatalf("said once, no reminder: %v", got)
	}
	r.clr.setLedger(0, ledgerBlock("current", "", 2, 2, false))
	r.slack.failNext["chat.postMessage"] = 503
	n.alertLedger(bg)
	r.slack.reset()
	n.alertLedger(bg)
	if got := texts(r.slack, "C_OPS"); len(got) != 1 || got[0] != "Evidence ledger recovered" {
		t.Fatalf("the recovery is retried: %v", got)
	}
}

func waitingChange(t *testing.T) *gate.Change {
	t.Helper()
	c := change("c-9", "web", "prod", 3, "group:default/payments", []string{"group:default/admins"},
		approval("user:ann", "owner", time.Unix(1_700_000_000, 0)), approval("user:ada", "outside", time.Unix(1_700_000_060, 0)))
	c["created_at"], c["updated_at"], c["expires_at"] = "2026-01-02T10:00:00+00:00", "2026-01-02T10:05:00+00:00", "2026-01-05T10:00:00+00:00"
	c["evidence_wait"] = map[string]any{"since": "2026-01-02T10:05:00+00:00", "assurance": gate.AssuranceWaiting,
		"reason": "witness-unavailable: no witness answered the log's last checkpoint request"}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	out, err := gate.FromRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The message of a change that waits only for the evidence ledger (-update rewrites the golden file).
func TestChangeMessageWaitingOnTheLedgerGolden(t *testing.T) {
	text, blocks := RenderChange(waitingChange(t), RenderOpts{ClearMaxTier: 2, WebURL: "https://clearance-web.example/changes/{id}"})
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{"text": text, "blocks": blocks}); err != nil {
		t.Fatal(err)
	}
	const file = "testdata/change-evidence-wait.json"
	if *update {
		if err := os.WriteFile(file, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if b.String() != string(want) {
		t.Errorf("the message changed (go test ./internal/slack -update):\n%s", b.String())
	}
}

func TestAChangeWaitingOnTheLedgerAsksNobody(t *testing.T) {
	c := waitingChange(t)
	if outsideWaiting(c) {
		t.Error("nobody outside is waited for")
	}
	if note := threadNote(c, "holding|1"); note != "user:ada approved (outside). "+ledgerWaitText+"." {
		t.Errorf("note: %q", note)
	}
	// an approval set aside meanwhile reopens its seat: the change waits on people again and says so
	c.Approvals[1].SetAside = "user:ada is a source author of this change since they approved"
	if _, b := RenderChange(c, RenderOpts{ClearMaxTier: 2, WebURL: "https://clearance-web.example/changes/{id}"}); !outsideWaiting(c) ||
		strings.Contains(mustJSON(t, b), ledgerWaitText) || !strings.Contains(mustJSON(t, b), "Open to clear") {
		t.Errorf("a reopened seat: %s", mustJSON(t, b))
	}

	// through a pass: the owner's channel is told, no person gets a DM
	r := newRig(t, testRoutes)
	setupPeople(r)
	r.link("T1", "U5", "user:ada", 0)
	var m map[string]any
	if err := json.Unmarshal([]byte(mustJSON(t, waitingChange(t))), &m); err != nil {
		t.Fatal(err)
	}
	m["expires_at"] = r.now.Add(48 * time.Hour).UTC().Format("2006-01-02T15:04:05+00:00")
	r.clr.setChanges(m)
	if err := r.svc.Notifier.Reconcile(bg); err != nil {
		t.Fatal(err)
	}
	if got := posted(r.slack); len(got) != 1 || len(got["C_PAY"]) != 1 || !strings.Contains(blocksText(got["C_PAY"][0]), ledgerWaitText) {
		t.Errorf("posts: %v", keys(got))
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
