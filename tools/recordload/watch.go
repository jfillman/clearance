package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jfillman/clearance/internal/ledger"
)

// metrics is one scrape: the value of each series, by its name and labels as written.
type metrics map[string]float64

func parseMetrics(text string) (metrics, error) {
	m := metrics{}
	for _, l := range strings.Split(text, "\n") {
		if l == "" || l[0] == '#' {
			continue
		}
		i := strings.LastIndexByte(l, ' ')
		if i < 0 {
			return nil, fmt.Errorf("metrics: %q is not a sample", l)
		}
		v, err := strconv.ParseFloat(l[i+1:], 64)
		if err != nil {
			return nil, fmt.Errorf("metrics: %q is not a sample", l)
		}
		m[l[:i]] = v
	}
	return m, nil
}

// ledgerState is the state whose clearance_ledger_state is 1, and the pending records. Anything but exactly one state, or a
// series that is missing, is an error: a core that does not report its ledger is never read as current.
func (m metrics) ledgerState() (string, int64, error) {
	state := ""
	for _, s := range ledger.States {
		v, ok := m[fmt.Sprintf("clearance_ledger_state{state=%q}", s)]
		switch {
		case !ok:
			return "", 0, fmt.Errorf("the core's metrics have no clearance_ledger_state for %s", s)
		case v == 1 && state != "":
			return "", 0, fmt.Errorf("the ledger is both %s and %s", state, s)
		case v == 1:
			state = s
		}
	}
	p, ok := m["clearance_ledger_pending_records"]
	if state == "" || !ok {
		return "", 0, errors.New("the core's metrics name no ledger state, or no pending records")
	}
	return state, int64(p), nil
}

// written is the load provider's clearance_records_written_total, by kind (0 before a kind's first record).
func (m metrics) written(kind string) int64 {
	return int64(m[fmt.Sprintf("clearance_records_written_total{kind=%q,source=%q}", kind, providerName)])
}

func (m metrics) witnessFailures() float64 {
	return m[fmt.Sprintf("clearance_ledger_checkpoint_failures_total{reason=%q}", ledger.FailureWitnessUnavailable)]
}

// watcher reads a core's metrics and readiness.
type watcher struct {
	metricsURL, readyURL string
	http                 *http.Client
	// alive is an error once a process the run needs has ended.
	alive func() error
}

func (w *watcher) get(ctx context.Context, url string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := w.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return b, resp.StatusCode, err
}

func (w *watcher) scrape(ctx context.Context) (metrics, error) {
	b, code, err := w.get(ctx, w.metricsURL)
	if err != nil {
		return nil, fmt.Errorf("reading the core's metrics: %w", err)
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("reading the core's metrics: HTTP %d", code)
	}
	return parseMetrics(string(b))
}

// ledgerStatus is the ledger in GET /readyz; an error while the core is not ready.
func (w *watcher) ledgerStatus(ctx context.Context) (ledger.Status, error) {
	var body struct {
		Ledger *ledger.Status `json:"ledger"`
	}
	b, code, err := w.get(ctx, w.readyURL)
	if err != nil {
		return ledger.Status{}, err
	}
	if code != http.StatusOK {
		return ledger.Status{}, fmt.Errorf("/readyz answered %d: %.200s", code, b)
	}
	if err := json.Unmarshal(b, &body); err != nil {
		return ledger.Status{}, fmt.Errorf("/readyz: %w", err)
	}
	if body.Ledger == nil {
		return ledger.Status{}, errors.New("/readyz reports no ledger")
	}
	return *body.Ledger, nil
}

// until calls ok every step until it is true, and fails when ok does, when a process has ended or after timeout.
func (w *watcher) until(ctx context.Context, what string, step, timeout time.Duration, ok func() (bool, string, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		if err := w.alive(); err != nil {
			return fmt.Errorf("waiting for %s: %w", what, err)
		}
		done, now, err := ok()
		if err != nil {
			return fmt.Errorf("waiting for %s: %w", what, err)
		}
		if done {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: not after %s (%s)", what, short(timeout), now)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %s: %w", what, ctx.Err())
		case <-time.After(step):
		}
	}
}

// current waits until clearance_ledger_state{state="current"} is 1 with at least want records under a witnessed checkpoint.
// The second half matters: the ledger reads the chain's length once a second, so just after a write it can still say
// current about a shorter chain.
func (w *watcher) current(ctx context.Context, want int64, timeout time.Duration) error {
	return w.until(ctx, fmt.Sprintf("the ledger to be current at %d records", want), 250*time.Millisecond, timeout, func() (bool, string, error) {
		m, err := w.scrape(ctx)
		if err != nil {
			return false, "", err
		}
		state, pending, err := m.ledgerState()
		if err != nil {
			return false, "", err
		}
		now := fmt.Sprintf("%s, %d pending", state, pending)
		if state != ledger.StateCurrent {
			return false, now, nil
		}
		st, err := w.ledgerStatus(ctx)
		if err != nil {
			return false, "", err
		}
		return st.Witnessed >= want, fmt.Sprintf("%s, %d records witnessed", now, st.Witnessed), nil
	})
}

// sampler records the ledger's state once a second until stopped.
type sampler struct {
	mu         sync.Mutex
	start      time.Time
	timeline   []stateAt
	maxPending int64
	err        error
	cancel     context.CancelFunc
	done       chan struct{}
}

func (w *watcher) sample(ctx context.Context) *sampler {
	ctx, cancel := context.WithCancel(ctx)
	s := &sampler{start: time.Now(), cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			m, err := w.scrape(ctx)
			var state string
			var pending int64
			if err == nil {
				state, pending, err = m.ledgerState()
			}
			if ctx.Err() != nil {
				return
			}
			s.add(time.Since(s.start), state, pending, err)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return s
}

// add records one sample; the harness adds the moment it saw current itself, which the next sample may come too late for.
func (s *sampler) add(at time.Duration, state string, pending int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if s.err == nil {
			s.err = err
		}
		return
	}
	s.maxPending = max(s.maxPending, pending)
	if n := len(s.timeline); n == 0 || s.timeline[n-1].State != state {
		s.timeline = append(s.timeline, stateAt{At: at.Seconds(), State: state, Pending: pending})
	}
}

// stop ends the sampling. A sample that could not be read is an error: the timeline has a hole.
func (s *sampler) stop() ([]stateAt, int64, error) {
	s.cancel()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.timeline, s.maxPending, s.err
}

// checkOutage says what is wrong when the witness was stopped for long enough that the core must have asked it (two
// checkpoint intervals and a margin) and the ledger never said so: the run did not measure an outage.
func checkOutage(m rateResult, stopped, interval time.Duration) string {
	if stopped < 2*interval+10*time.Second {
		return ""
	}
	for _, x := range m.Timeline {
		if x.State == ledger.StateWitnessUnavailable {
			return ""
		}
	}
	return fmt.Sprintf("%d records/s: the witness was stopped for %s and the ledger never said %s", m.Rate, short(stopped), ledger.StateWitnessUnavailable)
}
