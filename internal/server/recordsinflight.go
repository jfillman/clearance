package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

// RecordsInflight bounds the writes of POST /v1/records in flight (SC-9, CLEARANCE_RECORDS_INFLIGHT and
// CLEARANCE_RECORDS_INFLIGHT_WAIT): at most Max requests are in the duplicate lookup and the append at once, and a
// request waits at most Wait for a slot (less when its context ends first). Max 0 (the zero value) is no bound.
type RecordsInflight struct {
	Max  int
	Wait time.Duration
}

// The core's defaults: slots enough for the core's write rate on one 4-core runner, and a wait that sheds load well
// inside the handler's deadline (HandlerTimeout) instead of after it.
const (
	DefaultRecordsInflight     = 64
	DefaultRecordsInflightWait = 2 * time.Second
	// maxRecordsInflight and maxRecordsInflightWait are the largest values taken: the wait stays under HandlerTimeout,
	// so a refusal is always answered before the handler's own deadline.
	maxRecordsInflight     = 100000
	maxRecordsInflightWait = 20 * time.Second
)

// Check refuses a bound that cannot work: a negative count, or a wait that is negative or not under the handler
// deadline.
func (b RecordsInflight) Check() error {
	if b.Max < 0 || b.Max > maxRecordsInflight {
		return fmt.Errorf("the concurrent records writes are a whole number from 0 (no bound) to %d", maxRecordsInflight)
	}
	if b.Wait < 0 || b.Wait > maxRecordsInflightWait {
		return fmt.Errorf("the wait for a records write slot is a duration from 0 to %s", maxRecordsInflightWait)
	}
	return nil
}

// ParseRecordsInflight reads CLEARANCE_RECORDS_INFLIGHT and CLEARANCE_RECORDS_INFLIGHT_WAIT: "" is the default of each;
// a count of 0 turns the bound off.
func ParseRecordsInflight(slots, wait string) (RecordsInflight, error) {
	b := RecordsInflight{Max: DefaultRecordsInflight, Wait: DefaultRecordsInflightWait}
	if slots != "" {
		v, err := strconv.Atoi(slots)
		if err != nil {
			return b, fmt.Errorf("CLEARANCE_RECORDS_INFLIGHT %q is not a whole number of writes", slots)
		}
		b.Max = v
	}
	if wait != "" {
		d, err := time.ParseDuration(wait)
		if err != nil {
			return b, fmt.Errorf("CLEARANCE_RECORDS_INFLIGHT_WAIT %q is not a Go duration", wait)
		}
		b.Wait = d
	}
	if err := b.Check(); err != nil {
		return b, fmt.Errorf("CLEARANCE_RECORDS_INFLIGHT, CLEARANCE_RECORDS_INFLIGHT_WAIT: %w", err)
	}
	return b, nil
}

// RejectBusy is a write refused because the core's writes in flight were full (503 with Retry-After).
const RejectBusy = "busy"

// busyRetryAfter is the Retry-After of a busy refusal, in seconds.
const busyRetryAfter = 1

// admission is the counting gate in front of the duplicate lookup and the append. slots is nil when there is no bound;
// inflight counts the writes past the gate either way (the gauge clearance_records_inflight).
type admission struct {
	slots    chan struct{}
	wait     time.Duration
	inflight atomic.Int64
}

func newAdmission(b RecordsInflight) *admission {
	a := &admission{wait: b.Wait}
	if b.Max > 0 {
		a.slots = make(chan struct{}, b.Max)
	}
	return a
}

// errBusy is a slot not found within the wait.
var errBusy = errors.New("no write slot within the wait")

// enter takes a slot, waiting at most the gate's wait and never past ctx. The release it returns gives the slot back;
// it is called once.
func (a *admission) enter(ctx context.Context) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if a.slots != nil {
		select {
		case a.slots <- struct{}{}:
		default:
			if a.wait <= 0 {
				return nil, errBusy
			}
			t := time.NewTimer(a.wait)
			select {
			case a.slots <- struct{}{}:
				t.Stop()
			case <-t.C:
				return nil, errBusy
			case <-ctx.Done():
				t.Stop()
				return nil, ctx.Err()
			}
		}
	}
	a.inflight.Add(1)
	return func() {
		a.inflight.Add(-1)
		if a.slots != nil {
			<-a.slots
		}
	}, nil
}

// admitRecord takes a write slot for a POST /v1/records request from source. Without one it answers 503 with
// Retry-After and the usual error body saying the core is busy, counts the refusal, and returns ok false: nothing is
// written.
func (s *Server) admitRecord(w http.ResponseWriter, r *http.Request, source string) (release func(), ok bool) {
	release, err := s.admission.enter(r.Context())
	if errors.Is(err, errBusy) {
		s.busy(w, source, "no write slot came free within "+s.admission.wait.String())
		return nil, false
	}
	if err != nil {
		gaveUp(w)
		return nil, false
	}
	return release, true
}

// gaveUp answers a write whose own request context ended while it waited (the client went away, or the handler's deadline
// passed): nothing was written. It is not load, so it is not counted as busy and carries no busy body; its Retry-After
// says only that the same record may be sent again.
func gaveUp(w http.ResponseWriter) {
	w.Header().Set("Retry-After", strconv.Itoa(busyRetryAfter))
	w.Header().Set("Cache-Control", "no-store")
	writeError(w, http.StatusServiceUnavailable, "the request ended before the record was written; nothing was written")
}

// busy answers a write the core refused for load: 503 with Retry-After, nothing written, counted as reason busy.
func (s *Server) busy(w http.ResponseWriter, source, why string) {
	s.rejected.add(source, RejectBusy)
	w.Header().Set("Retry-After", strconv.Itoa(busyRetryAfter))
	w.Header().Set("Cache-Control", "no-store")
	writeError(w, http.StatusServiceUnavailable, fmt.Sprintf("the core is busy: %s; nothing was written: retry after %d s", why, busyRetryAfter))
}
