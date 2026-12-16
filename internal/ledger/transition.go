package ledger

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// ActionState is the action of the audit.event the core appends when the ledger moves into, between or out of the
// unhealthy states (SC-2).
const ActionState = "ledger.state"

// StateUnknown is a ledger.state record's from at a start: what the ledger was before this process is not known to it.
const StateUnknown = "unknown"

// recordStateEvery is the least time between two ledger.state records (or attempts at one): a state that flaps inside it is
// recorded by the state the ledger is in when it has passed.
const recordStateEvery = time.Minute

// maxStateDetail is what an audit.event's detail value may hold, in bytes (pkg/syncverify).
const maxStateDetail = 512

// Recorder appends the ledger's own records to the chain (the core's store).
type Recorder interface {
	Atomic(ctx context.Context, fn func(tx store.Tx) error) error
}

// Healthy says whether state is one the ledger passes through on every checkpoint (current, checkpointing).
func Healthy(state string) bool { return state == StateCurrent || state == StateCheckpointing }

// recordState is the end of a round: it appends one ledger.state record when the ledger's state differs from the last one
// noted, unless both are healthy, and at most one every recordStateEvery. The first round records the state it finds only
// if it is unhealthy. A record that cannot be written (the database down, chain-suspect) is logged and tried again after
// recordStateEvery, with the state of that moment. Only the goroutine that steps the service touches noted, notedAt and
// noteErr.
func (s *Service) recordState(ctx context.Context) {
	if s.cfg.Records == nil || ctx.Err() != nil {
		return
	}
	st := s.Status(ctx)
	if Healthy(st.State) && (s.noted == "" || Healthy(s.noted)) {
		s.noted = st.State
		return
	}
	now := s.clock()
	if st.State == s.noted || (!s.notedAt.IsZero() && now.Sub(s.notedAt) < recordStateEvery) {
		return
	}
	from := s.noted
	if from == "" {
		from = StateUnknown
	}
	s.notedAt = now
	w := evidence.Core(s.cfg.Version)
	w.Verified = stateVerified
	err := s.cfg.Records.Atomic(ctx, func(tx store.Tx) error {
		_, err := tx.Append(ctx, stateEvent(from, st, now, w.Provider.Name), w)
		return err
	})
	if err != nil {
		if ctx.Err() == nil && s.noteErr != err.Error() {
			s.log.Error("ledger: recording the ledger's state failed", "from", from, "to", st.State, "error", err.Error())
			s.noteErr = err.Error()
		}
		return
	}
	s.noted, s.noteErr = st.State, ""
	s.log.Info("ledger: state recorded", "from", from, "to", st.State, "detail", st.Detail)
}

// stateVerified: as for the core's other audit.event (chain.suspect.cleared), the kind's own fields stay claimed.
var stateVerified = map[string]bool{"ts": true, "tool": true, "provider": true}

// stateEvent is the audit.event of one transition. An audit.event's detail is a flat map of strings, so the counts and the
// knob are written as text.
func stateEvent(from string, st Status, now time.Time, core string) store.Event {
	ts := evidence.ISO(now)
	return store.Event{"ts": ts, "tool": evidence.KindAuditEvent, "boundary": "deployment", evidence.AuditField: map[string]any{
		"action":      ActionState,
		"actor":       map[string]any{"type": "service", "id": core},
		"target":      map[string]any{"type": "evidence-ledger", "id": clipDetail(st.Origin, 128)},
		"result":      "ok",
		"occurred_at": ts,
		"detail": map[string]any{
			"from":       from,
			"to":         st.State,
			"detail":     clipDetail(st.Detail, maxStateDetail),
			"pending":    strconv.FormatInt(max(0, st.Chain-st.Witnessed), 10),
			"witnessed":  strconv.FormatInt(st.Witnessed, 10),
			"tier3_wait": fmt.Sprint(st.Tier3Wait),
		},
	}}
}

// clipDetail cuts s to at most n bytes on a rune boundary, without NULs or invalid UTF-8: text the chain can hold.
func clipDetail(s string, n int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
