// Package collector is the Kubernetes audit collector's engine (O-3). One Collector is one audit source for one
// cluster: it drains a durable queue of audit events, normalizes and attributes each through the observation pipeline
// (internal/observe/pipeline), posts the observation and its assessment to the core, keeps the health record the core
// reads coverage from, and finds what the audit feed missed.
//
// The pieces, each testable alone: the queue and the receiver (sibling packages) make sure nothing the API server was
// told arrived is lost; Lookups backs attribution with the cluster's grants and the core's break-glass windows; Cache
// and Gaps are the watch stream, which supplies the object before a change and notices a change with no audit event;
// health.go is what the collector claims about its own feed.
package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/observe/pipeline"
	"github.com/jfillman/clearance/internal/providers/observe-k8s/queue"
	"github.com/jfillman/clearance/internal/providers/observe-k8s/receiver"
)

// Core is the part of the core's client the collector uses.
type Core interface {
	Record(ctx context.Context, req *client.RecordRequest) (*client.RecordRef, error)
}

// Config is one collector's settings.
type Config struct {
	Cluster string // the scope of every record: the cluster's name (the Argo CD agent's CLEARANCE_CLUSTER)
	Source  string // source.name; the health record is per (scope, source). Default k8s-audit-webhook
	// Webhook: the source is the API server's webhook backend, which has a heartbeat, a canary and a receiver to
	// check. A managed-cluster reader sets it false.
	Webhook bool
	// CompletenessClaimed is what each observation says about its feed (the core still checks it against health).
	CompletenessClaimed bool
	// Relayed: the feed is a relay (a cluster log forwarder), not the API server itself. Each observation then says
	// sourceVerified false: the hop is authenticated, but the event is not vouched for by the API server, and whoever
	// holds the relay's client certificate could post one. Method is integrity.method (default: the webhook's).
	Relayed bool
	Method  string

	Namespace      string // the collector's own namespace
	ServiceAccount string // the collector's own service account name (its heartbeat writes are recognised by it)
	HeartbeatCM    string // the ConfigMap the collector patches to prove the audit path end to end
	CanarySecret   string // optional: a Secret the collector patches to prove Secrets are recorded at Metadata
	PolicyCM       string // optional namespace/name of a mirror of the live audit policy the pod may read

	HealthInterval    time.Duration // default 60s
	HeartbeatInterval time.Duration // default 30s
	GapGrace          time.Duration // default 3m
	GapHold           time.Duration // how long a gap keeps the feed degraded; default 15m
	SecretHold        time.Duration // how long a Secret body keeps the feed degraded; default 15m
	FlushInterval     time.Duration // default 20m
	MaxQueueAge       time.Duration // the queue is not draining past this; default 5m
	BatchSize         int           // default 200
	// GrantSettle: a write that names a grant the collector's lookups do not know is held this long, the lookups are
	// re-read, and only then is it decided. A grant is cleared a moment before Argo CD stamps and applies its objects, and
	// the Argo CD agent writes the ClearanceGrant up to its --grant-interval (30s) later; the collector's own snapshot is
	// re-read every health interval (1m) and on a miss. Default 3m, past both. Negative: decide at once.
	GrantSettle time.Duration
	// ArgoIndexTimeout: a platform Argo CD controller's write is held until the Application index has synced (every
	// Application watch has listed once), and for at most this long; past it the write is decided as it stands and the
	// argo-applications-synced check says the index is still not synced. Default 5m. Negative: never hold.
	ArgoIndexTimeout time.Duration
	// MaxHeld bounds how many events wait at once (default 1000); past it an event is decided at once.
	MaxHeld int
	// Latency is how far behind the source this reader is by design (CloudWatch, Log Analytics): a watch change waits
	// this much longer for its audit event. Webhook: 0.
	Latency time.Duration
	// MetricsLabelLimit is how many distinct object kinds, and how many actors, get their own series in
	// clearance_observe_exceptions_total; later ones count as other. Default DefaultMetricsLabelLimit.
	MetricsLabelLimit int
	// DetailNS are the namespaces the audit policy must record with their content (the protected ones and Argo CD's): the
	// writes there that arrive without it are counted. Exact names; one with a glob character is skipped. Empty: none is judged.
	DetailNS []string
	// LevelInferred: the source's events carry no audit level of their own; the reader made it up from the bodies (the GKE
	// reader). A delete with no body is then not proof of a Metadata rule.
	LevelInferred bool

	Watches []WatchSpec
	WatchNS []string // namespaces the namespaced watches cover
	Log     *slog.Logger
	Now     func() time.Time
}

func (c *Config) defaults() {
	if c.Source == "" {
		c.Source = "k8s-audit-webhook"
	}
	for _, d := range []struct {
		v *time.Duration
		d time.Duration
	}{{&c.HealthInterval, time.Minute}, {&c.HeartbeatInterval, 30 * time.Second}, {&c.GapGrace, 3 * time.Minute},
		{&c.GapHold, 15 * time.Minute}, {&c.SecretHold, 15 * time.Minute}, {&c.FlushInterval, 20 * time.Minute},
		{&c.MaxQueueAge, 5 * time.Minute}} {
		if *d.v <= 0 {
			*d.v = d.d
		}
	}
	if c.BatchSize <= 0 {
		c.BatchSize = 200
	}
	if c.GrantSettle == 0 {
		c.GrantSettle = 3 * time.Minute
	}
	if c.ArgoIndexTimeout == 0 {
		c.ArgoIndexTimeout = 5 * time.Minute
	}
	if c.MaxHeld <= 0 {
		c.MaxHeld = 1000
	}
	if c.MetricsLabelLimit <= 0 {
		c.MetricsLabelLimit = DefaultMetricsLabelLimit
	}
	if c.Log == nil {
		c.Log = slog.New(slog.NewTextHandler(discard{}, nil))
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// Deps are what the collector reads and writes.
type Deps struct {
	Queue    *queue.Queue
	Pipeline *pipeline.Pipeline
	Core     Core
	Lookups  *Lookups // optional (nil: nothing is known, nothing is cleared; used by tests)
	Kube     Kube     // optional: the heartbeat, the watches and the policy mirror need it
	// Delivery is the receiver's status (the time of the last accepted batch), for the check a heartbeat cannot make.
	Delivery func() (lastBatch time.Time)
	// Policy checks a mirror of the live audit policy (auditpolicy parse and check); nil: no such check.
	Policy func(raw []byte) (violations []string, err error)
	// PolicyDetail names the namespaces that mirror records without their content (auditpolicy.Undetailed); nil: not judged.
	PolicyDetail func(raw []byte, namespaces []string) (missing []string, err error)
}

// Counters are the pipeline's per-rule counts the packet prints ("filtered: N events under rule X") and the
// coverage population is built from. They are committed to the queue's cursor file with the cursor, so a batch is
// counted once however many times it is retried, and they are reported (in the health record) and cleared together.
type Counters struct {
	Events     int            `json:"events"`
	Assessed   int            `json:"assessed"`
	NotWrites  int            `json:"not_writes"`
	Malformed  int            `json:"malformed"`
	Taps       int            `json:"collector_own_events"`
	Filtered   map[string]int `json:"filtered,omitempty"`
	OutOfScope map[string]int `json:"out_of_scope,omitempty"`
	Since      time.Time      `json:"since"`
}

func (c *Counters) empty() bool {
	return c.Events == 0 && c.Malformed == 0
}

type meta struct {
	Counters Counters `json:"counters"`
	// Held are the events waiting out the grant settle window. They are past the queue's cursor, so they are kept here,
	// committed with it: a restart decides them when they fall due, and none is lost.
	Held []heldEvent `json:"held,omitempty"`
	// Undetailed is when the last undetailed write in each of Config.DetailNS reached the queue. It is committed with the
	// cursor, so a restart neither forgets one nor makes it younger.
	Undetailed map[string]time.Time `json:"undetailed,omitempty"`
}

// heldEvent is an audit event whose write names a grant the lookups did not know when it arrived.
type heldEvent struct {
	ID    string `json:"id"` // receiver.EventID of Payload
	Grant string `json:"grant,omitempty"`
	// Reason is why it waits: "" (the grant is not known yet: due after the settle window) or heldArgoIndex (a platform Argo
	// CD controller's write, and the Application index has not synced: due when it has, or at the timeout).
	Reason  string          `json:"reason,omitempty"`
	Payload json.RawMessage `json:"payload"`
	Before  json.RawMessage `json:"before,omitempty"` // the object before the change, kept when small
	At      time.Time       `json:"at"`               // when the queue received it
	Due     time.Time       `json:"due"`
}

// heldArgoIndex is heldEvent.Reason for a write waiting on the Application index.
const heldArgoIndex = "argo-index"

// maxHeldBefore is the largest before-image kept with a held event (the cursor file is rewritten at every commit).
const maxHeldBefore = 32 << 10

// Collector is one source's engine.
type Collector struct {
	cfg  Config
	d    Deps
	pipe *pipeline.Pipeline

	cache *Cache
	gaps  *Gaps

	metrics *metrics

	detailTimeout time.Duration

	commitMu  sync.Mutex // serializes meta + cursor writes (the processor's and the health loop's)
	mu        sync.Mutex
	meta      meta
	inflight  *batch
	seqs      map[string]int64 // event id -> the observation's seq (for resolutions)
	hb        heartbeatState
	lastAlert time.Time
	lastGap   time.Time
	lastBody  time.Time // the last time an event showed a Secret recorded above Metadata
	postErrs  int
	// refusedAll: the core's last answer to a record with nothing from an event in it was a refusal (refused)
	refusedAll bool
	// gapsUnrecorded is how many gaps the last pass found and could not record
	gapsUnrecorded int
	shared         sharedIDs // the audit ids of recent writes, used by the processor only
	lastPost       time.Time
	watchOK        map[string]time.Time
	watchWant      int
	hbErr          error
	lkErr          error
	appSynced      map[string]bool // the Application watches (resource/namespace) that have listed at least once
	idxLate        int             // writes decided at the timeout with the Application index still not synced
	lastLate       time.Time
	detail         detailState // the audit detail: the mirror's last answer, and what is logged
	held           []heldEvent // events waiting out the settle window; the committed copy is meta.Held
}

type heartbeatState struct {
	seen, canarySeen   time.Time
	level, canaryLevel string
	sent, canarySent   time.Time
	canaryBody         bool
}

// New builds a Collector and loads the counters the queue's cursor file holds.
func New(cfg Config, d Deps) (*Collector, error) {
	cfg.defaults()
	if cfg.Cluster == "" || d.Queue == nil || d.Pipeline == nil || d.Core == nil {
		return nil, errors.New("collector: a cluster, a queue, a pipeline and a core are required")
	}
	seen := map[string]bool{}
	cfg.DetailNS = slices.DeleteFunc(slices.Clone(cfg.DetailNS), func(ns string) bool {
		if seen[ns] {
			return true
		}
		seen[ns] = true
		pattern := strings.ContainsAny(ns, "*?[]")
		if pattern {
			cfg.Log.Warn("a detail namespace is an exact name, not a pattern; skipped: whether its writes are recorded with their content is not judged", "namespace", ns)
		}
		return pattern
	})
	c := &Collector{cfg: cfg, d: d, pipe: d.Pipeline, cache: NewCache(d.Pipeline.CanonicalHash),
		gaps: NewGaps(cfg.GapGrace + cfg.Latency), seqs: map[string]int64{}, watchOK: map[string]time.Time{}, appSynced: map[string]bool{},
		metrics: newMetrics(cfg.MetricsLabelLimit, cfg.DetailNS), detailTimeout: detailTimeout}
	if m := d.Queue.Meta(); len(m) > 0 {
		if err := json.Unmarshal(m, &c.meta); err != nil {
			return nil, fmt.Errorf("collector: the queue's meta: %w", err)
		}
	}
	for i := range c.meta.Held { // an older version kept the audit id alone here
		c.meta.Held[i].ID = receiver.EventID(c.meta.Held[i].Payload)
	}
	c.held = append(c.held, c.meta.Held...)
	c.shared.max = 10000
	d.Pipeline.HoldUnknownGrants(cfg.GrantSettle > 0)
	d.Pipeline.HoldUnsyncedApplications(cfg.ArgoIndexTimeout > 0)
	if d.Lookups != nil {
		d.Lookups.AppsSynced = c.applicationsSynced
	}
	if c.meta.Counters.Since.IsZero() {
		c.meta.Counters.Since = cfg.Now().UTC()
	}
	d.Pipeline.OnAlert = func(a pipeline.Alert) {
		c.mu.Lock()
		c.lastAlert = cfg.Now()
		c.mu.Unlock()
		cfg.Log.Error("operation on the controls that watch this cluster", "scope", a.Scope, "health", a.Health, "detail", a.Detail)
	}
	d.Pipeline.OnScopeError = func(s pipeline.ScopeError) { cfg.Log.Error("observe rules: "+s.String(), "scope", cfg.Cluster) }
	return c, nil
}

// auditEvent is the slice of an audit event the collector reads before the pipeline.
type auditEvent struct {
	AuditID        string `json:"auditID"`
	Level          string `json:"level"`
	RequestURI     string `json:"requestURI"`
	Stage          string `json:"stage"`
	Verb           string `json:"verb"`
	StageTimestamp string `json:"stageTimestamp"`
	User           struct {
		Username string `json:"username"`
	} `json:"user"`
	ObjectRef struct {
		APIGroup    string `json:"apiGroup"` // empty: core
		Resource    string `json:"resource"`
		Subresource string `json:"subresource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
	} `json:"objectRef"`
	ResponseStatus struct {
		Code int `json:"code"`
	} `json:"responseStatus"`
	Annotations    map[string]string `json:"annotations"`
	ResponseObject struct {
		Kind     string `json:"kind"`
		Metadata struct {
			ResourceVersion   string `json:"resourceVersion"`
			DeletionTimestamp string `json:"deletionTimestamp"`
		} `json:"metadata"`
	} `json:"responseObject"`
	// RequestObject is kept raw: it is any request body (a JSON Patch is an array). dryRunAll decodes a DELETE's
	// DeleteOptions from it.
	RequestObject json.RawMessage `json:"requestObject"`
}

func (e *auditEvent) time(def time.Time) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, e.StageTimestamp); err == nil {
		return t.UTC()
	}
	return def
}

// dryRunAll: the request asked for dryRun=All, so it was validated and admitted and never persisted. It changed nothing a
// watch can see, and must not account for a change that one did see. A dryRun parameter with no value persists.
// A DELETE may carry it in its DeleteOptions body instead of the query (the event's requestObject, at Request level and above).
func (e *auditEvent) dryRunAll() bool {
	var opts []string
	if e.Verb == "delete" && len(e.RequestObject) > 0 {
		var o struct {
			Kind   string   `json:"kind"`
			DryRun []string `json:"dryRun"`
		}
		if json.Unmarshal(e.RequestObject, &o) == nil && o.Kind == "DeleteOptions" {
			opts = o.DryRun
		}
	}
	if u, err := url.Parse(e.RequestURI); err == nil {
		opts = append(opts, u.Query()["dryRun"]...)
	}
	for _, v := range opts {
		if v == "All" {
			return true
		}
	}
	return false
}

// marked: whether the response object carries deletionTimestamp, nil when the event has no response object (Metadata).
func (e *auditEvent) marked() *bool {
	if e.ResponseObject.Kind == "" && e.ResponseObject.Metadata.ResourceVersion == "" {
		return nil
	}
	m := e.ResponseObject.Metadata.DeletionTimestamp != ""
	return &m
}

func (e *auditEvent) write() bool {
	switch e.Verb {
	case "create", "update", "patch", "delete", "deletecollection":
		return e.Stage == "" || e.Stage == "ResponseComplete"
	}
	return false
}

// batch is a batch whose events have been through the pipeline and whose records are to be posted.
type batch struct {
	upTo  uint64
	items []item
	delta Counters
	// newHeld are the events this batch put on hold, and released the ones it decided (by id): applied to the held list
	// and to the committed meta together.
	newHeld  []heldEvent
	released map[string]bool
	// undetailed counts the writes recorded without their content, by namespace; undetailedAt is the last of each.
	undetailed   map[string]int
	undetailedAt map[string]time.Time
}

type item struct {
	a     *pipeline.Assessment
	level string
}

// ProcessOnce reads one batch from the queue, runs it through the pipeline, posts its records and commits. It returns
// how many events it handled. A batch whose posting failed is kept and posted again on the next call, without going
// through the pipeline twice; nothing is committed (so nothing is lost) until every record is posted.
func (c *Collector) ProcessOnce(ctx context.Context) (int, error) {
	if c.inflight == nil {
		es, err := c.d.Queue.Next(c.cfg.BatchSize)
		if err != nil {
			return 0, err
		}
		due := c.dueHeld(c.cfg.Now())
		if len(es) == 0 && len(due) == 0 {
			return 0, nil
		}
		b := &batch{upTo: c.d.Queue.Cursor(), released: map[string]bool{}, undetailed: map[string]int{}, undetailedAt: map[string]time.Time{}}
		if len(es) > 0 {
			b.upTo = es[len(es)-1].Seq + 1
		}
		b.delta.Filtered, b.delta.OutOfScope = map[string]int{}, map[string]int{}
		if len(due) > 0 && c.d.Lookups != nil {
			// the settle window is over: ask the grants again before deciding, not on the miss throttle's say-so
			if err := c.d.Lookups.Refresh(ctx); err != nil {
				c.cfg.Log.Warn("grants not re-read after the settle window; deciding on the last snapshot", "err", err)
			}
		}
		for _, h := range due {
			c.release(h, b)
		}
		for _, e := range es {
			c.handle(e.Payload, e.At, b)
		}
		c.inflight = b
	}
	b := c.inflight
	if err := c.post(ctx, b); err != nil {
		c.mu.Lock()
		c.postErrs++
		c.mu.Unlock()
		return 0, err
	}
	c.commitMu.Lock()
	c.mu.Lock()
	c.postErrs = 0
	c.lastPost = c.cfg.Now()
	// The counters are committed with the cursor: marshal a copy with the batch applied, and apply it to the live
	// meta only once the commit succeeded, so a failed commit retried from inflight counts the batch once.
	next := c.meta
	next.Counters.Filtered, next.Counters.OutOfScope = copyMap(c.meta.Counters.Filtered), copyMap(c.meta.Counters.OutOfScope)
	merge(&next.Counters, b.delta)
	next.Held = c.heldAfter(b)
	next.Undetailed = c.undetailedAfter(b, c.cfg.Now())
	m, _ := json.Marshal(next)
	c.mu.Unlock()
	err := c.d.Queue.Commit(b.upTo, m)
	if err == nil {
		c.mu.Lock()
		c.meta = next
		c.held = append([]heldEvent(nil), next.Held...)
		c.mu.Unlock()
	}
	c.commitMu.Unlock()
	if err != nil {
		return 0, err
	}
	c.metrics.committed(b.delta, b.undetailed)
	c.inflight = nil
	return int(b.delta.Events), nil
}

func merge(dst *Counters, s Counters) {
	dst.Events += s.Events
	dst.Assessed += s.Assessed
	dst.NotWrites += s.NotWrites
	dst.Malformed += s.Malformed
	dst.Taps += s.Taps
	for k, v := range s.Filtered {
		if dst.Filtered == nil {
			dst.Filtered = map[string]int{}
		}
		dst.Filtered[k] += v
	}
	for k, v := range s.OutOfScope {
		if dst.OutOfScope == nil {
			dst.OutOfScope = map[string]int{}
		}
		dst.OutOfScope[k] += v
	}
}

// handle runs one queued event. A payload the pipeline cannot read is counted (malformed) and skipped: one bad event
// must not hold the whole queue.
func (c *Collector) handle(payload []byte, at time.Time, b *batch) {
	b.delta.Events++
	var ev auditEvent
	if err := json.Unmarshal(payload, &ev); err != nil {
		b.delta.Malformed++
		c.cfg.Log.Warn("an audit event is not JSON; skipped", "err", err)
		return
	}
	when := ev.time(at)
	if c.tap(&ev, when) {
		b.delta.Taps++
		return
	}
	c.noteCredentialLevel(&ev, when)
	kind := ""
	if ev.write() && ev.ObjectRef.Resource != "" {
		kind = c.kindOf(ev.ObjectRef.Resource)
		if !ev.dryRunAll() {
			c.gaps.AuditedWrite(kind, ev.ObjectRef.Namespace, ev.ObjectRef.Name, ev.ResponseObject.Metadata.ResourceVersion, ev.Verb, ev.marked(), when, c.cfg.Now())
		}
	}
	raw := pipeline.RawEvent{Provider: pipeline.Kubernetes, Scope: c.cfg.Cluster, Raw: payload, ID: receiver.EventID(payload)}
	if ev.write() && c.shared.other(ev.AuditID, raw.ID) {
		c.metrics.sharedID()
		c.cfg.Log.Info("one audit id is on two events: the client chose it, or an aggregated API server reported the same request; each is observed",
			"event_id", raw.ID, "user", cut(ev.User.Username, 200))
	}
	if kind != "" && ev.ObjectRef.Resource != "secrets" {
		deleted := ev.Verb == "delete"
		raw.Before = JSON(c.cache.Before(kind, ev.ObjectRef.Namespace, ev.ObjectRef.Name, ev.ResponseObject.Metadata.ResourceVersion, when, deleted))
	}
	c.decide(&ev, raw, at, b)
}

// decide runs the event through the pipeline and files the outcome in the batch. An event the pipeline holds (it names
// a grant not yet known) is put on the held list, due after the settle window, unless the list is full.
func (c *Collector) decide(ev *auditEvent, raw pipeline.RawEvent, at time.Time, b *batch) {
	a, disp, detail, err := c.pipe.Process(raw)
	if err != nil {
		b.delta.Malformed++
		c.cfg.Log.Warn("an audit event could not be normalized; skipped", "event_id", raw.ID, "err", err)
		return
	}
	if (disp == pipeline.Assessed || disp == pipeline.Filtered) && c.undetailed(ev) {
		// decided, so a held write counts once; one the pipeline counts out of scope does not
		ns := ev.ObjectRef.Namespace
		b.undetailed[ns]++
		if at.After(b.undetailedAt[ns]) {
			b.undetailedAt[ns] = at.UTC()
		}
	}
	switch disp {
	case pipeline.Assessed:
		b.delta.Assessed++
		b.items = append(b.items, item{a, levelOf(map[string]any{"level": ev.Level})})
	case pipeline.Held, pipeline.HeldIndex:
		c.mu.Lock()
		full := len(c.held)+len(b.newHeld) >= c.cfg.MaxHeld
		c.mu.Unlock()
		if full {
			if disp == pipeline.HeldIndex {
				c.mu.Lock()
				c.idxLate++
				c.lastLate = c.cfg.Now()
				c.mu.Unlock()
			}
			raw.Final = true // no room to wait: decide it as it stands (out-of-band, the cautious answer)
			c.decide(ev, raw, at, b)
			return
		}
		h := heldEvent{ID: raw.ID, Grant: detail, Payload: raw.Raw, At: at, Due: c.cfg.Now().Add(c.cfg.GrantSettle)}
		if disp == pipeline.HeldIndex {
			h.Grant, h.Reason, h.Due = "", heldArgoIndex, c.cfg.Now().Add(c.cfg.ArgoIndexTimeout)
		}
		if len(raw.Before) <= maxHeldBefore {
			h.Before = raw.Before
		}
		b.newHeld = append(b.newHeld, h)
		c.cfg.Log.Debug("held", "event_id", raw.ID, "grant", detail, "reason", h.Reason, "due", h.Due)
	case pipeline.Filtered:
		b.delta.Filtered[detail]++
	case pipeline.OutOfScope:
		b.delta.OutOfScope[detail]++
	case pipeline.NotWrite:
		b.delta.NotWrites++
	}
}

// dueHeld is the held events that are due: a grant-settle one when its window is over, an Application-index one as soon as
// the index has synced or at its timeout.
func (c *Collector) dueHeld(now time.Time) []heldEvent {
	synced := c.applicationsSynced()
	c.mu.Lock()
	defer c.mu.Unlock()
	var due []heldEvent
	for _, h := range c.held {
		switch {
		case h.Reason == heldArgoIndex && synced, !now.Before(h.Due):
			due = append(due, h)
		}
	}
	return due
}

// release decides a held event for good: the lookups were re-read, so a grant that became known attributes it
// normally, and one that did not is the unknown grant it looked like.
func (c *Collector) release(h heldEvent, b *batch) {
	b.released[h.ID+"|"+h.At.UTC().Format(time.RFC3339Nano)] = true
	var ev auditEvent
	if err := json.Unmarshal(h.Payload, &ev); err != nil {
		b.delta.Malformed++
		return
	}
	raw := pipeline.RawEvent{Provider: pipeline.Kubernetes, Scope: c.cfg.Cluster, Raw: h.Payload, Before: h.Before, Final: true, ID: h.ID}
	if h.Reason == heldArgoIndex && !c.applicationsSynced() {
		// the timeout: decided as it stands (the index is empty, so out-of-band), and the check says why
		c.mu.Lock()
		c.idxLate++
		c.lastLate = c.cfg.Now()
		c.mu.Unlock()
		c.cfg.Log.Warn("a platform Argo CD write was decided with the Application index still not synced", "event_id", h.ID, "held_for", c.cfg.Now().Sub(h.At).Round(time.Second))
	}
	c.decide(&ev, raw, h.At, b)
}

// heldAfter is the held list once b is committed: what was held, less what b released, plus what b put on hold.
func (c *Collector) heldAfter(b *batch) []heldEvent {
	var out []heldEvent
	for _, h := range c.held {
		if !b.released[h.ID+"|"+h.At.UTC().Format(time.RFC3339Nano)] {
			out = append(out, h)
		}
	}
	return append(out, b.newHeld...)
}

// kindOf is the Kind of a resource the watches know (so the cache key matches), else the pipeline's own guess is used
// downstream and the cache simply has nothing for it.
func (c *Collector) kindOf(resource string) string {
	for _, w := range c.cfg.Watches {
		if w.Resource == resource {
			return w.Kind
		}
	}
	return ""
}

// tap recognises the collector's own heartbeat and canary writes, by its exact identity and the exact objects, takes
// what they prove (the audit path works, at which level) and keeps them out of the pipeline: they are not changes to
// anything. The count of them is in the health record, so nothing is hidden.
func (c *Collector) tap(ev *auditEvent, when time.Time) bool {
	if !c.cfg.Webhook || c.cfg.ServiceAccount == "" || c.cfg.Namespace == "" {
		return false
	}
	self := "system:serviceaccount:" + c.cfg.Namespace + ":" + c.cfg.ServiceAccount
	if ev.User.Username != self || ev.ObjectRef.Namespace != c.cfg.Namespace || (ev.Verb != "patch" && ev.Verb != "update") {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case ev.ObjectRef.Resource == "configmaps" && c.cfg.HeartbeatCM != "" && ev.ObjectRef.Name == c.cfg.HeartbeatCM:
		if when.After(c.hb.seen) {
			c.hb.seen, c.hb.level = when, levelOr(ev.Level)
		}
		return true
	case ev.ObjectRef.Resource == "secrets" && c.cfg.CanarySecret != "" && ev.ObjectRef.Name == c.cfg.CanarySecret:
		if when.After(c.hb.canarySeen) {
			c.hb.canarySeen, c.hb.canaryLevel = when, levelOr(ev.Level)
			c.hb.canaryBody = receiver.Marked(ev.Annotations, receiver.NameStripped)
		}
		if c.hb.canaryBody || ev.Level == "Request" || ev.Level == "RequestResponse" {
			c.lastBody = when
		}
		return true
	}
	return false
}

func levelOr(l string) string {
	if l == "" {
		return "Metadata"
	}
	return l
}

// noteCredentialLevel: a Secret (or token) event the receiver had to cut, or one at a level above Metadata, means the
// live audit policy records Secret bodies. The receiver already dropped them; this is the signal that it happened.
func (c *Collector) noteCredentialLevel(ev *auditEvent, when time.Time) {
	about := ev.ObjectRef.Resource == "secrets" || (ev.ObjectRef.Resource == "serviceaccounts" && ev.ObjectRef.Subresource == "token")
	if !about {
		return
	}
	if receiver.Marked(ev.Annotations, receiver.NameStripped) || ev.Level == "Request" || ev.Level == "RequestResponse" {
		c.mu.Lock()
		c.lastBody = when
		c.mu.Unlock()
	}
}

// post writes each item's observation and assessment. The core de-duplicates the observation on source.event_id, so a
// retry (or a replay of a queue after a crash) does not write it twice; a repeated assessment is harmless (the latest
// wins), and it is always posted so a crash between the two never leaves an observation unassessed. A record the core
// refuses is posted shorter (shorten.go), so no event holds the ones behind it.
func (c *Collector) post(ctx context.Context, b *batch) error {
	for i := range b.items {
		it := &b.items[i]
		e := it.a.Event()
		object := e.Key()
		ref, err := c.recordObservation(ctx, object, observation(c.cfg.Source, it.level, c.cfg.CompletenessClaimed, !c.cfg.Relayed, c.cfg.Method, it.a, c.cfg.Now()),
			e.BeforeHash, e.AfterHash)
		if err != nil {
			return fmt.Errorf("posting the observation of %s: %w", e.ID, err)
		}
		if _, err := c.recordAssessment(ctx, object, assessment(it.a, ref.Seq), it.a.Severity); err != nil {
			return fmt.Errorf("posting the assessment of %s: %w", e.ID, err)
		}
		c.mu.Lock()
		if len(c.seqs) > 50000 {
			c.seqs = map[string]int64{}
		}
		c.seqs[e.ID] = ref.Seq
		c.mu.Unlock()
	}
	return nil
}

// Flush closes the pipeline's open transactions: each apply-and-revert it folded into one exception gets a `reverted`
// resolution on the observation of the change that was undone, and each observation of any other change that landed gets
// `still-live` (a person can set a later one). Called on a timer and at shutdown.
func (c *Collector) Flush(ctx context.Context) error {
	txs, excs := c.pipe.Flush()
	var errs []error
	for _, x := range excs {
		c.cfg.Log.Info("exception", "id", x.ID, "kind", x.Kind, "actor", x.Actor, "resources", x.Resources, "severity", x.Severity, "resolution", x.Resolution)
		c.metrics.exception(x)
		if len(x.Events) == 0 {
			continue
		}
		if x.Reverted {
			// Every change it folds but the last (the undo) is a change that was put back; those of earlier passes too.
			for _, ev := range x.Events[:len(x.Events)-1] {
				seq, ok := c.seqOf(ev)
				if !ok {
					continue // not posted in this run (a restart in between): no resolution is recorded, the cautious answer
				}
				if _, err := c.d.Core.Record(ctx, resolutionReverted(x.Scope, seq, fmt.Sprintf("applied and put back within the revert window (events %s)", strings.Join(x.Events, ", ")))); err != nil {
					errs = append(errs, err)
				}
			}
			continue
		}
		for _, ev := range x.Landed {
			seq, ok := c.seqOf(ev)
			if !ok {
				continue
			}
			if _, err := c.d.Core.Record(ctx, resolutionStillLive(x.Scope, seq)); err != nil {
				errs = append(errs, err)
			}
		}
	}
	c.cfg.Log.Info("transactions closed", "count", len(txs), "exceptions", len(excs))
	return errors.Join(errs...)
}

// seqOf is the core's seq of the observation posted for an audit event, if this run posted it.
func (c *Collector) seqOf(event string) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	seq, ok := c.seqs[event]
	return seq, ok
}

// Run drains the queue until ctx ends: it waits for an append, processes batches, and backs off on an error. The
// health, flush, heartbeat and watch loops are separate (RunHealth, RunHeartbeat, RunWatches, RunFlush).
func (c *Collector) Run(ctx context.Context) {
	if c.d.Lookups != nil { // attribute against the grants as they are now, not an empty snapshot
		if err := c.d.Lookups.Refresh(ctx); err != nil {
			c.cfg.Log.Warn("grants or break-glass windows not read at start", "err", err)
		}
	}
	backoff := time.Second
	for ctx.Err() == nil {
		n, err := c.ProcessOnce(ctx)
		switch {
		case err != nil:
			c.cfg.Log.Error("processing the audit queue", "err", err, "retry_in", backoff)
			if !sleep(ctx, backoff) {
				return
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
		case n == 0:
			backoff = time.Second
			select {
			case <-ctx.Done():
				return
			case <-c.d.Queue.Wait():
			case <-time.After(5 * time.Second):
			}
		default:
			backoff = time.Second
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// RunFlush flushes on a timer, and once more when ctx ends.
func (c *Collector) RunFlush(ctx context.Context) {
	t := time.NewTicker(c.cfg.FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := c.Flush(fctx); err != nil {
				c.cfg.Log.Error("flush at shutdown", "err", err)
			}
			return
		case <-t.C:
			if err := c.Flush(ctx); err != nil {
				c.cfg.Log.Error("flush", "err", err)
			}
		}
	}
}

// Counters is a copy of the counters not yet reported.
func (c *Collector) Counters() Counters {
	c.mu.Lock()
	defer c.mu.Unlock()
	cc := c.meta.Counters
	cc.Filtered, cc.OutOfScope = copyMap(cc.Filtered), copyMap(cc.OutOfScope)
	return cc
}

func copyMap(m map[string]int) map[string]int {
	if m == nil {
		return nil
	}
	o := make(map[string]int, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}
