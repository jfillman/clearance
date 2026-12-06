package syncrecv

import "sync/atomic"

// Stats are the receiver's counters (docs/sync.md, Reporting): counts by route and result, the size of batches and the
// queue. There is no label for an entry, a key, a principal or a provider, so the number of series is fixed.
type Stats struct {
	Entries     RouteStats
	Records     RouteStats // POST /v1/sync/records
	Checkpoints RouteStats // POST /v1/sync/checkpoints
	Streams     RouteStats // PUT /v1/sync/streams/{id}
	queue       atomic.Int64
	limit       int
	refusals    atomic.Int64 // sync.refused records written
	held        atomic.Int64 // refusals not recorded because one was written in the interval (counted in the next record)

	witnessOK, witnessRefused, witnessFailing atomic.Int64 // C-25a
}

// WitnessChecked counts a checkpoint note whose cosignatures satisfied the configured witness keys.
func (s *Stats) WitnessChecked() { s.witnessOK.Add(1) }

// WitnessRefused counts a checkpoint note refused for its cosignatures.
func (s *Stats) WitnessRefused() { s.witnessRefused.Add(1) }

// WitnessCounters are the verified and refused counts and the stored-failing gauge.
func (s *Stats) WitnessCounters() (verified, refused, failing int64) {
	return s.witnessOK.Load(), s.witnessRefused.Load(), s.witnessFailing.Load()
}

// SetWitnessFailing sets how many stored notes, over every stream read so far, fail the witness keys.
func (s *Stats) SetWitnessFailing(n int64) { s.witnessFailing.Store(n) }

// RouteStats is one route's counters.
type RouteStats struct {
	ok, stopped, badRequest, tooLarge, unsupported atomic.Int64
	forbidden, unauthenticated, rateLimited, busy  atomic.Int64
	unavailable                                    atomic.Int64
	acked, duplicates                              atomic.Int64
	batches, batchEntries, lastBatch, maxBatch     atomic.Int64
}

// Result names the outcome of one request, for Count.
type Result string

// The results a request has. Every request has exactly one.
const (
	ResultOK              Result = "ok"              // every entry acked
	ResultStopped         Result = "stopped"         // a prefix acked, an entry named
	ResultBadRequest      Result = "bad-request"     // 400
	ResultTooLarge        Result = "too-large"       // 413
	ResultUnsupported     Result = "unsupported"     // 415
	ResultForbidden       Result = "forbidden"       // 403
	ResultUnauthenticated Result = "unauthenticated" // 401
	ResultRateLimited     Result = "rate-limited"    // 429, over the principal's rate
	ResultBusy            Result = "busy"            // 429, the writer queue is full
	ResultUnavailable     Result = "unavailable"     // 503
)

// NewStats makes the counters of a receiver whose writer queue holds limit requests.
func NewStats(limit int) *Stats { return &Stats{limit: limit} }

// Count counts one request's result.
func (s *RouteStats) Count(r Result) {
	switch r {
	case ResultOK:
		s.ok.Add(1)
	case ResultStopped:
		s.stopped.Add(1)
	case ResultBadRequest:
		s.badRequest.Add(1)
	case ResultTooLarge:
		s.tooLarge.Add(1)
	case ResultUnsupported:
		s.unsupported.Add(1)
	case ResultForbidden:
		s.forbidden.Add(1)
	case ResultUnauthenticated:
		s.unauthenticated.Add(1)
	case ResultRateLimited:
		s.rateLimited.Add(1)
	case ResultBusy:
		s.busy.Add(1)
	case ResultUnavailable:
		s.unavailable.Add(1)
	}
}

// Batch counts a batch that got as far as a decision: its size, and how many entries were acked and how many of those
// were already held.
func (s *RouteStats) Batch(size, acked, duplicates int) {
	s.batches.Add(1)
	s.batchEntries.Add(int64(size))
	s.lastBatch.Store(int64(size))
	for {
		m := s.maxBatch.Load()
		if int64(size) <= m || s.maxBatch.CompareAndSwap(m, int64(size)) {
			break
		}
	}
	s.acked.Add(int64(acked))
	s.duplicates.Add(int64(duplicates))
}

func (s *RouteStats) results() Results {
	return Results{OK: s.ok.Load(), Stopped: s.stopped.Load(), BadRequest: s.badRequest.Load(), TooLarge: s.tooLarge.Load(),
		Unsupported: s.unsupported.Load(), Forbidden: s.forbidden.Load(), Unauthenticated: s.unauthenticated.Load(),
		RateLimited: s.rateLimited.Load(), Busy: s.busy.Load(), Unavailable: s.unavailable.Load()}
}

// Enter takes a place in the writer queue; false means it is full (nothing was taken).
func (s *Stats) Enter() bool {
	if s.queue.Add(1) > int64(s.limit) {
		s.queue.Add(-1)
		return false
	}
	return true
}

// Leave gives the place back.
func (s *Stats) Leave() { s.queue.Add(-1) }

// Refusal counts a sync.refused record written and the repeats it carried.
func (s *Stats) Refusal(suppressed int) {
	s.refusals.Add(1)
	s.held.Add(int64(suppressed))
}

// Status is what GET /readyz reports under sync_receive: counters since start, never a label of an entry, a key, a
// principal or a provider.
type Status struct {
	Entries SyncRoute `json:"entries"`
	// Records, Checkpoints and Streams are the mirrored-stream routes' requests by result (C-25): POST /v1/sync/records,
	// POST /v1/sync/checkpoints and PUT /v1/sync/streams/{id}.
	Records     StreamRoute `json:"records"`
	Checkpoints StreamRoute `json:"checkpoints"`
	Streams     StreamRoute `json:"streams"`
	Queue       Queue       `json:"queue"`
	// RefusalRecords is how many sync.refused records this process has written; RefusalsSuppressed how many further
	// refusals it counted into them instead of writing one each.
	RefusalRecords     int64 `json:"refusal_records"`
	RefusalsSuppressed int64 `json:"refusals_suppressed"`
	// Witness is present only when witness keys are configured (C-25a).
	Witness *WitnessStatus `json:"witness,omitempty"`
}

// WitnessStatus is the witness-cosignature check's counters since start: checkpoint notes that satisfied the keys, notes
// refused, and how many stored notes (of the streams read since start) fail them now.
type WitnessStatus struct {
	Required      int      `json:"required"`
	Witnesses     []string `json:"witnesses"`
	Verified      int64    `json:"verified"`
	Refused       int64    `json:"refused"`
	StoredFailing int64    `json:"stored_failing"`
}

// SyncRoute is POST /v1/sync/entries's counters.
type SyncRoute struct {
	// Requests counts requests by result.
	Requests  Results   `json:"requests"`
	Acked     int64     `json:"acked"`
	Duplicate int64     `json:"duplicate"`
	BatchSize BatchSize `json:"batch_size"`
}

// StreamRoute is a mirrored-stream route's counters.
type StreamRoute struct {
	Requests Results `json:"requests"`
}

// Results are the requests of a route by result; the sum is every request the route has had.
type Results struct {
	OK              int64 `json:"ok"`
	Stopped         int64 `json:"stopped"`
	BadRequest      int64 `json:"bad_request"`
	TooLarge        int64 `json:"too_large"`
	Unsupported     int64 `json:"unsupported"`
	Forbidden       int64 `json:"forbidden"`
	Unauthenticated int64 `json:"unauthenticated"`
	RateLimited     int64 `json:"rate_limited"`
	Busy            int64 `json:"busy"`
	Unavailable     int64 `json:"unavailable"`
}

// BatchSize is the entries per batch, of the batches that got as far as a decision.
type BatchSize struct {
	Batches int64 `json:"batches"`
	Entries int64 `json:"entries"`
	Last    int64 `json:"last"`
	Max     int64 `json:"max"`
}

// Queue is the writer queue: the entries requests in the receiver now, and the most it takes.
type Queue struct {
	Depth int64 `json:"depth"`
	Limit int   `json:"limit"`
}

// Status reads the counters.
func (s *Stats) Status() Status {
	e := &s.Entries
	return Status{
		Records: StreamRoute{s.Records.results()}, Checkpoints: StreamRoute{s.Checkpoints.results()}, Streams: StreamRoute{s.Streams.results()},
		Entries: SyncRoute{Requests: Results{OK: e.ok.Load(), Stopped: e.stopped.Load(), BadRequest: e.badRequest.Load(),
			TooLarge: e.tooLarge.Load(), Unsupported: e.unsupported.Load(), Forbidden: e.forbidden.Load(),
			Unauthenticated: e.unauthenticated.Load(), RateLimited: e.rateLimited.Load(), Busy: e.busy.Load(),
			Unavailable: e.unavailable.Load()},
			Acked: e.acked.Load(), Duplicate: e.duplicates.Load(),
			BatchSize: BatchSize{Batches: e.batches.Load(), Entries: e.batchEntries.Load(), Last: e.lastBatch.Load(), Max: e.maxBatch.Load()}},
		Queue:          Queue{Depth: s.queue.Load(), Limit: s.limit},
		RefusalRecords: s.refusals.Load(), RefusalsSuppressed: s.held.Load(),
	}
}
