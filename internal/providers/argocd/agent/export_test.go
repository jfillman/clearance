package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"
)

// LiveWaitSpec is the live wait Job's spec, for the scan test in package agent_test.
var LiveWaitSpec = json.RawMessage(liveWaitSpec)

// LiveSyncWaitSpec is the same for the Job that is no hook.
var LiveSyncWaitSpec = func() json.RawMessage {
	var s map[string]any
	if err := json.Unmarshal([]byte(liveWaitSpec), &s); err != nil {
		panic(err)
	}
	readsItsChange(s)
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return b
}()

// TestWaitPin is the pin LiveWaitSpec satisfies.
var TestWaitPin = testPin

// SetActiveGrantsPage sets the list page size for a test and returns the old one.
func SetActiveGrantsPage(n int) int { old := activeGrantsPage; activeGrantsPage = n; return old }

// SetMaxPendingBytes sets the exemption-record queue's byte bound for a test and returns the old one.
func SetMaxPendingBytes(n int) int { old := MaxPendingBytes; MaxPendingBytes = n; return old }

// SetMaxStateBytes sets the serialized-state bound a queued record may reach, for a test, and returns the old one.
func SetMaxStateBytes(n int) int { old := MaxStateBytes; MaxStateBytes = n; return old }

// Today's Hangar names for the three vocabulary settings: the fixtures use them, and the tests that set the Config's
// AppLabel, EnvLabel and ReleaseAnnotation to them show the agent's output on those fixtures is what it was when the
// names were built in.
const (
	LabelAppName = "hangar.io/app"
	LabelAppEnv  = "hangar.io/env"
	AnnRelease   = "hangar.io/release-id"
)

// SetMaxReportPairs sets the report's pair cap for a test and returns the old one.
func SetMaxReportPairs(n int) int { old := maxReportPairs; maxReportPairs = n; return old }

// DefaultMaxReportPairs is the cap the agent assumes the core holds.
const DefaultMaxReportPairs = defaultMaxReportPairs

// NoteCoreCall feeds the agent's answer tracker one call's outcome, and CoreAnswered reads the note, for a test.
func NoteCoreCall(a *Agent, ctx context.Context, err error) { (&answerTracker{a: a}).note(ctx, err) }

func CoreAnswered(a *Agent) bool {
	a.repMu.Lock()
	defer a.repMu.Unlock()
	return a.coreAnswered
}

// GrantDelay is the wait before the next grant pass.
func (a *Agent) GrantDelay() time.Duration { return a.grantDelay() }

// GrantedIDs is grantedIDs, for the test of a namespace with two active grants.
var GrantedIDs = grantedIDs

// SetApprovedMax sets how many objects the remembered clearances may list once they left the feed, for a test, and returns the old number.
func SetApprovedMax(n int) int { old := approvedMax; approvedMax = n; return old }

// SetLog gives a its log, for a test that reads it.
func SetLog(a *Agent, l *slog.Logger) { a.log = l }

// SetProtectsReads sets the limits of the reads that ask whether the core protects a change's environment.
func SetProtectsReads(a *Agent, atOnce int, each, all time.Duration) {
	a.reads = protectsReads{atOnce, each, all}
}
