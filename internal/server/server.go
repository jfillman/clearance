// Package server is the Go core's HTTP API: one http.Server serving the runtime decision
// (POST /access/v1/evaluation), the call's outcome (POST /v1/decisions/{id}/outcome), a registered provider's own
// records (POST /v1/records), and the gate, review, provenance and GitHub App routes at their Python paths.
// Routes is the route table; the contract (contract/clearance-core.json, OpenAPI 3.1) is generated from it and the
// Go request and response types (Contract), and a test fails when the committed file drifts.
//
// Every request: a body cap per route (MaxBytesReader, and Content-Length checked first), strict JSON decoding on
// this package's own routes, JSON errors {"error": ...}, a structured access log line without bodies, headers or
// tokens, panics recovered to a bare 500. Every route but /healthz, /readyz and the GitHub webhook (authenticated by
// its HMAC signature) needs a bearer token the Authenticator accepts; the decision, outcome and record routes also
// need the caller to be a registered provider (CLEARANCE_PROVIDERS, Provider).
//
// # Decision ids
//
// A recorded decision's id is its evidence record's seq, as a decimal string: unique, stable, and found again in
// one indexed read (store.Reader.Records(seq, 1)). The decision record names its caller (`caller`: {provider,
// principal}, verified: the core authenticated it), so an outcome is accepted only from the provider that asked
// for the decision. Which decisions already have an outcome is an index the server builds from the chain at start
// (the outcome records' `outcome_of.seq`) and keeps while it is the one writer (store.LockKey), so a second outcome
// is refused without a scan. A decision with no record (a model call to a deployment without model routes) has
// decision_id null and takes no outcome.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	dirfile "github.com/jfillman/clearance/internal/directory/file"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/correlation"
	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/definitions"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/githubapp"
	"github.com/jfillman/clearance/internal/hcprun"
	"github.com/jfillman/clearance/internal/httpjson"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/provenance"
	"github.com/jfillman/clearance/internal/review"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncrecv"
	"github.com/jfillman/clearance/internal/syncsend"
)

// Server timeouts. Reads allow the largest body (a 25 MiB webhook) over a slow link; handlers are cut at
// HandlerTimeout so a stuck store call cannot hold a connection past WriteTimeout.
const (
	ReadHeaderTimeout = 5 * time.Second
	ReadTimeout       = 30 * time.Second
	WriteTimeout      = 30 * time.Second
	IdleTimeout       = 120 * time.Second
	HandlerTimeout    = 25 * time.Second
	ReadyTimeout      = 2 * time.Second
	// DefaultMaxClockSkew is how far an evaluation's context.now may be from the core's clock: the record's ts is
	// the decision's now and is verified, so a caller may not move it.
	DefaultMaxClockSkew = 5 * time.Minute
)

// Options are what the server serves. Store, Engine and Auth are required; a nil Gate, Review or Provenance is a
// core without those routes (they answer 404), a nil App answers the webhook 404 (githubapp.Handler).
type Options struct {
	// Mode is the core's CLEARANCE_MODE (C-21): "" or "standard", or "hosted-recorder", where the clearance token routes answer
	// 501 not-in-this-mode and /readyz reports the mode.
	Mode      string
	Store     store.Store
	Engine    *decide.Engine
	Auth      authn.Authenticator
	Providers []Provider
	// Version is the core's build version: the provider version of the core's own records.
	Version string
	Clock   func() time.Time
	Log     *slog.Logger
	// OnOutcome is called with each deploy.outcome record a provider wrote, after its commit (the attestation signer's
	// trigger, C-2). nil: none.
	OnOutcome func(store.Record)
	// Attestation is what /readyz says of the change attestation signer (C-2).
	Attestation Attestation
	// TokenSigning is what /readyz says of the clearance token signing key (SDK-18).
	TokenSigning TokenSigning
	// Ledger is the evidence ledger (C-3), whose status /readyz reports; nil: the ledger is off.
	Ledger interface {
		Status(context.Context) ledger.Status
	}
	// Sync is the sync sender (C-26), whose status /readyz reports; nil: the sender is off.
	Sync interface {
		Status() syncsend.Status
	}
	// Directory is the group directory file's status (OS-13), reported by /readyz; nil: no file directory.
	Directory interface {
		Status() dirfile.Status
	}
	// SyncReceive turns on the receiver (C-24): POST /v1/sync/entries, with these limits. nil: off, and the route is a 404.
	// The core starts with it only if a provider's routes list sync.entries (a registered appender, which applies to
	// POST /v1/sync/entries only) or CLEARANCE_ADMINS or
	// CLEARANCE_SYNC_REGISTRARS names someone (who registers mirrored streams); the core checks at start.
	SyncReceive *syncrecv.Config
	// SyncAdmins are the principal globs (CLEARANCE_ADMINS) that register mirrored streams and read any of them (C-25).
	SyncAdmins []string
	// LedgerKeys serves GET /v1/ledger/keys and /v1/ledger/vkeys from the store's key table: the ledger's log key is
	// minted by the core (C-19). Off, both answer 404.
	LedgerKeys bool
	// LedgerRotator rotates that minted key (POST /v1/ledger/keys/rotate, C-20); nil answers the route 404 (the key is not
	// minted: a key read from a file is rotated by hand).
	LedgerRotator LedgerRotator
	// AuthzenPublicURL is the https base URL (no path) GET /.well-known/authzen-configuration names as the PDP
	// (CLEARANCE_AUTHZEN_PUBLIC_URL). Empty: the route answers 404. It is never taken from a request.
	AuthzenPublicURL string
	// CorrelationBusinessKey is the one baggage key (CLEARANCE_CORRELATION_BUSINESS_KEY, core.correlation.businessKey)
	// whose value an evaluation's record keeps as business_ref (OC-1). Empty (the default): no baggage is read.
	CorrelationBusinessKey string
	// CorrelationHMACKey is the key business_ref is hashed with (CLEARANCE_CORRELATION_HMAC_KEY_FILE, OC-3). Required
	// with CorrelationBusinessKey.
	CorrelationHMACKey []byte
	// MaxClockSkew bounds |context.now - Clock()| on an evaluation; 0 is DefaultMaxClockSkew, negative is off.
	MaxClockSkew time.Duration
	// PacketReadsPerHour caps the allowed reads of one packet delivery an hour (each is a record and a read of up to 64
	// MiB): 0 is DefaultPacketReadsPerHour, negative is unlimited. Past it a read is 429 and writes no record.
	PacketReadsPerHour int
	// RecordsLimit is POST /v1/records' per-sender rate (SC-5); the zero value is no limit. Over it a write is 429 with
	// Retry-After and writes nothing.
	RecordsLimit RecordsLimit
	// RecordsInflight bounds POST /v1/records' writes in flight (SC-9); the zero value is no bound. With the slots full
	// past its wait, a write is 503 with Retry-After and writes nothing.
	RecordsInflight RecordsInflight
	// DevRecords serves GET /v1/dev/records (DevRecordsPath): the chain, for another package's tests to read what
	// the core recorded. `clearance core --memory --insecure-dev-auth` only; not in the contract (clearance-api is
	// the reader of a kept chain).
	DevRecords bool

	// Definitions keeps the cluster-pinned definitions a provider publishes (PUT /v1/definitions), parsed with
	// ParseDefinition; nil answers the route 404.
	Definitions     *definitions.Service
	ParseDefinition definitions.Parser

	Gate       *gate.Service
	Review     *review.Handler
	Provenance *provenance.Service
	App        *githubapp.App
	// RunTask is the HCP Terraform run task adapter (G-TF-6); nil answers the route 404.
	RunTask *hcprun.Service
	// Statements are the verification statement's settings (P-3): the independent witnesses, the trust inputs of the page's
	// checks and the public listener's limits. The zero value is the safe default: no witness independent.
	Statements StatementOptions
}

// Server is the HTTP API. Build it with New.
type Server struct {
	opt     Options
	log     *slog.Logger
	mux     *http.ServeMux
	handler http.Handler

	// outcomeMu serializes outcomes in this process; the has-an-outcome check (store.Reader.HasOutcome) runs in the same
	// transaction as the append it guards.
	outcomeMu sync.Mutex

	// afterForeignGuard, when set (a test's hook, nil otherwise), runs between a foreign evaluation's truncation guard
	// and its decision.
	afterForeignGuard func()

	// eventMu serializes the records that name the provider's own event (source.event_id), so the has-it-already
	// check and the write it guards are one step (O-1: POST /v1/records de-duplicates).
	// Its wait ends with the request's context (SC-9): a request that gave up leaves without a lookup.
	eventMu ctxMutex
	// admission bounds the POST /v1/records writes in the lookup and the append at once (SC-9).
	admission *admission
	// recordsLimit is the per-sender bucket of POST /v1/records (nil: no limit); rejected counts its refusals.
	recordsLimit *senderLimiter
	rejected     recordsRejected
	// ignored counts the reports recorded and not acted on (reportscope.go).
	ignored reportsIgnored

	// refused limits how many refusals of one packet delivery are written to the chain an hour (P-1).
	refused hourly
	reads   hourly
	bundles bundles

	// receiptMu serializes receipt submissions and guards receipts, the index of receipts already recorded (by packet id
	// and payload digest), so a resubmitted receipt writes nothing.
	receiptMu ctxMutex
	receipts  map[string]ReceiptRecorded
	// receiptsReady is closed once the receipt index has been read (in the background, from start).
	receiptsReady     chan struct{}
	receiptsReadyOnce sync.Once
	// receiptsPart and receiptsNext are the receipt index's scan so far (guarded by receiptMu): a failed read resumes there.
	receiptsPart map[string]ReceiptRecorded
	receiptsNext int64
	// warmFails counts the failed attempts to read the revocation and receipt indexes; warmSince is when New started reading them.
	warmFails atomic.Int64
	warmSince time.Time

	// sampleMu serializes samplings (P-2) and guards sampled, the index of samplings the chain already holds, so asking for a
	// sample already drawn writes nothing. samplers keeps the checked sampling frame of the last few packets.
	sampleMu sync.Mutex
	sampled  *sampleIndex
	samplers samplers
	// sampleMax caps the encoded sample (0: sampling.MaxDocument); a test lowers it.
	sampleMax int

	// stmts is the statement records of the chain (P-3), stmtRes the kept result of each statement's checks 1 to 6. The index's
	// mutex serializes issue and revoke.
	stmts   stmtIndex
	stmtRes stmtResults
	// compares are the comparisons of published packets with the chain, which come before a statement is signed.
	compares chainCompares
	// life ends for good when StopStatements is called (the core is closing): nothing starts the statement loop after it. stmtSeen
	// is true once the chain is known to hold a statement.issue record of the core's own (read in the startup pass, or set by an
	// issue): until then GET /v1/statement-keys touches no index and no store, and no goroutine runs for statements.
	life      context.Context
	lifeStop  context.CancelFunc
	stmtSeen  atomic.Bool
	envelopes envelopeCache
	keyMu     sync.Mutex
	kidKeys   map[string]json.RawMessage
	// revokedKids are the token keys revoked (read with their JWK, or marked by this process's revocation): not statement keys any more.
	revokedKids map[string]bool

	// rev is the revocations of deliveries and recipient keys the chain holds (see revocation.go).
	rev revIndex

	// targetsMu serializes target publishes: the held-digest check and the write it guards are one step.
	targetsMu sync.Mutex
	// sync is the receiver (C-24); nil: off.
	sync *syncReceiver

	// protectionRefused remembers the refused protection reports already recorded (protection.go), per server.
	protectionRefused refusedSet

	// grantReports is the change ids each cluster's agent reports as granted (grantreports.go).
	grantReports grantReports
}

// New builds the server. It does not read the chain (the store verified it when it opened): the start-up pass is one
// indexed lookup.
func New(ctx context.Context, opt Options) (*Server, error) {
	if opt.Store == nil || opt.Engine == nil || opt.Auth == nil {
		return nil, errors.New("server: Store, Engine and Auth are required")
	}
	if opt.Clock == nil {
		opt.Clock = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.MaxClockSkew == 0 {
		opt.MaxClockSkew = DefaultMaxClockSkew
	}
	if opt.CorrelationBusinessKey != "" && len(opt.CorrelationHMACKey) == 0 {
		return nil, fmt.Errorf("server: %w", correlation.ErrNoKey)
	}
	s := &Server{opt: opt, log: opt.Log, mux: http.NewServeMux()}
	if err := opt.RecordsLimit.Check(); err != nil {
		return nil, fmt.Errorf("server: RecordsLimit: %w", err)
	}
	if opt.RecordsLimit.PerSecond > 0 {
		s.recordsLimit = newSenderLimiter(opt.RecordsLimit.PerSecond, opt.RecordsLimit.Burst)
	}
	if err := opt.RecordsInflight.Check(); err != nil {
		return nil, fmt.Errorf("server: RecordsInflight: %w", err)
	}
	s.admission = newAdmission(opt.RecordsInflight)
	var err error
	if opt.SyncReceive != nil { // before anything that starts a goroutine: a refused setting leaves nothing running
		if s.sync, err = newSyncReceiver(*opt.SyncReceive); err != nil {
			return nil, err
		}

	}
	s.life, s.lifeStop = context.WithCancel(context.Background())
	if err = s.startupPass(ctx); err != nil {
		s.lifeStop()
		return nil, err
	}
	for _, rt := range Routes() {
		if rt.serve != nil {
			s.mux.HandleFunc(rt.Pattern(), rt.serve(s))
		}
	}
	s.mountServices()
	s.warnUnscopedReporters()
	if s.sync != nil {
		s.mux.HandleFunc("POST "+SyncEntriesPath, s.syncEntries)
		if _, ok := opt.Store.(store.SyncReader); ok { // a store that does not hold mirrored streams serves the entries route only
			s.mux.HandleFunc("POST "+SyncRecordsPath, s.syncRecords)
			s.mux.HandleFunc("POST "+SyncCheckpointsPath, s.syncCheckpoints)
			s.mux.HandleFunc("PUT "+SyncStreamPattern, s.syncRegisterStream)
			s.mux.HandleFunc("GET "+SyncStreamPattern, s.syncGetStream)
		}
	}
	s.warmSince = time.Now()
	s.startWarm()
	if opt.DevRecords {
		s.mux.HandleFunc("GET "+DevRecordsPath, s.devRecords)
	}
	s.handler = s.recoverer(s.accessLog(s.writesHeld(s.providerVersion(s.bodyCap(authn.Middleware(opt.Auth, unauthenticated)(notePrincipal(s.modeGate(s.mux))))))))
	return s, nil
}

// mountServices registers the R-1c handlers on the mux with their own Routes.
func (s *Server) mountServices() {
	if s.opt.Gate != nil {
		(&gate.Handler{Svc: s.opt.Gate, Log: s.log}).Routes(s.mux)
	}
	if s.opt.Review != nil {
		s.opt.Review.Routes(s.mux)
	}
	if s.opt.Provenance != nil {
		(&provenance.Handler{Svc: s.opt.Provenance, Log: s.log}).Routes(s.mux)
	}
	(&githubapp.Handler{App: s.opt.App}).Routes(s.mux)
	(&hcprun.Handler{Svc: s.opt.RunTask}).Routes(s.mux)
}

// unauthenticated are the requests no bearer token is asked of.
func unauthenticated(r *http.Request) bool {
	switch {
	case r.Method == http.MethodGet && (r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || r.URL.Path == "/v1/keys" || r.URL.Path == "/v1/statement-keys" ||
		r.URL.Path == "/v1/ledger/keys" || r.URL.Path == "/v1/ledger/vkeys" || r.URL.Path == "/.well-known/authzen-configuration"):
		return true
	case r.Method == http.MethodPost && r.URL.Path == "/v1/github/webhook":
		return true // the payload's HMAC signature authenticates it (githubapp.App.Accept)
	case r.Method == http.MethodPost && r.URL.Path == hcprun.Path:
		return true // the payload's HMAC signature authenticates it (hcprun.Service.Accept)
	}
	// The recipient's two packet routes: the credential the delivery minted, or the receipt's own signature, is what
	// authenticates them (assurance.go); no bearer token of the authenticator's is asked of a recipient.
	for _, rt := range Routes() {
		if (rt.Auth == AuthCredential || rt.Auth == AuthRecipientKey) && rt.Method == r.Method && rt.matches(r.URL.Path) {
			return true
		}
	}
	return false
}

// Handler is the whole API with its middleware.
func (s *Server) Handler() http.Handler { return s.handler }

// HTTPServer is an http.Server on addr with every timeout set.
func (s *Server) HTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr: addr, Handler: s.handler,
		ReadHeaderTimeout: ReadHeaderTimeout, ReadTimeout: ReadTimeout, WriteTimeout: WriteTimeout,
		IdleTimeout: IdleTimeout, MaxHeaderBytes: 64 << 10,
		ErrorLog: slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
}

// startupPass sets what the core needs to know before it serves: whether any statement the core issued exists (then the statement
// index is kept in the background from the start; otherwise nothing runs for statements until an admin issues one or the verify
// listener is enabled). It is one indexed query, not a read of the chain.
func (s *Server) startupPass(ctx context.Context) error {
	seen, err := s.opt.Store.HasCoreStatement(ctx)
	if err != nil {
		return fmt.Errorf("server: looking for an issued statement: %w", err)
	}
	s.stmtSeen.Store(seen)
	if seen {
		s.StartStatements()
	}
	return nil
}

// -- middleware ---------------------------------------------------------------------------------------------------

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.ErrorContext(r.Context(), "panic serving request", "method", r.Method, "path", r.URL.Path,
					"panic", fmt.Sprint(v))
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the connection (Flush, and a long poll's or a stream's deadlines).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// principalBox lets the access log name the principal the auth middleware (inside it) found.
type principalBox struct{ id string }

type boxKey struct{}

// accessLog writes one line per request: method, path (never the query), status, bytes, duration and the
// principal. No body, no header, no token.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t0 := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		box := &principalBox{}
		ctx, cancel := context.WithTimeout(store.FromRequest(context.WithValue(r.Context(), boxKey{}, box)), handlerTimeout(r))
		defer cancel()
		next.ServeHTTP(sw, r.WithContext(ctx))
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		if s.sync != nil && sw.status == http.StatusUnauthorized {
			if st := s.syncRoute(r); st != nil {
				st.Count(syncrecv.ResultUnauthenticated) // refused before the handler: counted, never recorded
			}
		}
		s.log.LogAttrs(r.Context(), slog.LevelInfo, "http",
			slog.String("method", r.Method), slog.String("path", r.URL.Path), slog.Int("status", sw.status),
			slog.Int64("bytes", sw.bytes), slog.Int64("ms", time.Since(t0).Milliseconds()),
			slog.String("principal", box.id))
	})
}

// syncRoute is the counters of the sync write route r is, or nil: each route counts its own requests.
func (s *Server) syncRoute(r *http.Request) *syncrecv.RouteStats {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == SyncEntriesPath:
		return &s.sync.stats.Entries
	case r.Method == http.MethodPost && r.URL.Path == SyncRecordsPath:
		return &s.sync.stats.Records
	case r.Method == http.MethodPost && r.URL.Path == SyncCheckpointsPath:
		return &s.sync.stats.Checkpoints
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/sync/streams/"):
		return &s.sync.stats.Streams
	}
	return nil
}

// handlerTimeout is HandlerTimeout, or MaxWait past it for a long-poll route.
func handlerTimeout(r *http.Request) time.Duration {
	for _, rt := range Routes() {
		if rt.LongPoll && rt.Method == r.Method && rt.matches(r.URL.Path) {
			return MaxWait + HandlerTimeout
		}
	}
	return HandlerTimeout
}

// notePrincipal records the authenticated principal (inside the auth middleware) for the access log (outside it).
func notePrincipal(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if box, ok := r.Context().Value(boxKey{}).(*principalBox); ok {
			if p, ok := authn.From(r.Context()); ok {
				box.id = p.ID
			}
		}
		next.ServeHTTP(w, r)
	})
}

// bodyCap caps every request body at its route's limit: a declared Content-Length over it is 413 at once, and the
// body reader stops one byte past it (the R-1c handlers read cap+1 and answer 413 themselves; this package's
// handlers see *http.MaxBytesError).
func (s *Server) bodyCap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit, mounted := capFor(r)
		// The entries route answers its own declared-length refusal once the caller is authenticated (413 with max_body,
		// counted); the read below is still capped at the ceiling.
		own := s.sync != nil && s.syncRoute(r) != nil
		if r.ContentLength > limit && !own {
			writeError(w, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		if mounted {
			limit++ // the handler reads cap+1 and answers 413 itself
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

// capFor is the body cap of the route r matches (DefaultMaxBody for anything else), and whether the route is a
// mounted R-1c handler.
func capFor(r *http.Request) (int64, bool) {
	if r.Method == http.MethodPost && r.URL.Path == SyncEntriesPath {
		return syncrecv.CeilingMaxBody, false // the route holds the configured limit, and answers 413 with it
	}
	if r.Method == http.MethodPost && (r.URL.Path == SyncRecordsPath || r.URL.Path == SyncCheckpointsPath) {
		return syncrecv.CeilingMaxStreamBody, false
	}
	if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/sync/streams/") { // the handler holds the configured limit and answers with max_body
		return syncrecv.CeilingMaxBody, false
	}
	for _, rt := range Routes() {
		if rt.Method == r.Method && rt.matches(r.URL.Path) {
			return rt.MaxBody, rt.serve == nil
		}
	}
	return DefaultMaxBody, false
}

// -- the operational routes ---------------------------------------------------------------------------------------

// DevRecordsPath is the dev-only chain read (Options.DevRecords): ?from=<seq>&limit=<n, at most 10000>, the
// records in seq order as stored.
const DevRecordsPath = "/v1/dev/records"

func (s *Server) devRecords(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, limit := int64(0), int64(1000)
	if v := q.Get("from"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "from is a seq")
			return
		}
		from = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 || n > 10000 {
			writeError(w, http.StatusBadRequest, "limit is 1 to 10000")
			return
		}
		limit = n
	}
	recs, err := s.opt.Store.Records(r.Context(), from, int(limit))
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "the store could not be read")
		return
	}
	if recs == nil {
		recs = []store.Record{}
	}
	writeJSON(w, http.StatusOK, recs)
}

// keySets is the state of the authenticator's key sets, for /readyz.
func (s *Server) keySets() []authn.KeySetStatus {
	if k, ok := s.opt.Auth.(authn.KeySetReporter); ok {
		return k.KeySets()
	}
	return nil
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, Health{OK: true})
}

// readyz: the store answers (its head, under ReadyTimeout) and the policy is loaded.
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), ReadyTimeout)
	defer cancel()
	// A full verification of the chain found a bad record (FS-5): the core refuses every write (a restart does not clear it), so it is
	// not ready, and says which record and why.
	if cs, ok := s.opt.Store.(store.ChainSuspecter); ok {
		if sp := cs.ChainSuspect(); sp != nil {
			s.log.ErrorContext(r.Context(), "readyz: the evidence chain is suspect", "seq", sp.Seq, "reason", sp.Reason)
			writeJSON(w, http.StatusServiceUnavailable, Suspect{State: "chain-suspect", Seq: sp.Seq, Reason: sp.Reason})
			return
		}
	}
	// The core waits for its witnesses (CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START): it refuses every write until they have answered.
	if h, ok := s.opt.Store.(store.WriteHolder); ok {
		body := Ready{Mode: s.mode(), Policy: s.opt.Engine.Policy(), Error: "waiting for the ledger's witnesses to answer: " + strings.Join(h.WritesHeld(), ", ")}
		if s.opt.Ledger != nil {
			st := s.opt.Ledger.Status(ctx)
			body.Ledger = &st
		}
		writeJSON(w, http.StatusServiceUnavailable, body)
		return
	}
	seq, _, err := s.opt.Store.Head(ctx)
	pol := s.opt.Engine.Policy()
	if err != nil {
		s.log.WarnContext(r.Context(), "readyz: store unreachable", "error", err.Error())
		writeJSON(w, http.StatusServiceUnavailable, Ready{OK: false, Mode: s.mode(), Error: "store unreachable", Policy: pol})
		return
	}
	if pol.Bundle == "" {
		writeJSON(w, http.StatusServiceUnavailable, Ready{OK: false, Mode: s.mode(), Error: "no policy loaded", Policy: pol})
		return
	}
	// jwks workload authentication refuses every caller until the cluster's issuer is checked: not ready, never open.
	if rd, ok := s.opt.Auth.(authn.Readier); ok {
		if err := rd.Ready(ctx); err != nil {
			s.log.WarnContext(r.Context(), "readyz: workload authentication", "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, Ready{OK: false, Mode: s.mode(), Error: "workload authentication not ready", Policy: pol, KeySets: s.keySets()})
			return
		}
	}
	// A degraded policy bundle does not make the core unready: the core is one replica that also serves the gate,
	// records and the GitHub App, and a 503 would take it out of its Service. The bundle's own calls are denied
	// (R000) instead; readyz names it.
	var degraded []string
	for _, b := range pol.Bundles {
		if b.Status == "unavailable" {
			degraded = append(degraded, b.Name)
		}
	}
	ts := s.opt.TokenSigning
	ready := Ready{OK: true, Mode: s.mode(), Policy: pol, Head: seq, Degraded: degraded, Attestation: s.opt.Attestation, TokenSigning: &ts, Indexes: s.indexStatus(), KeySets: s.keySets()}
	if s.opt.Ledger != nil {
		st := s.opt.Ledger.Status(ctx)
		ready.Ledger = &st
	}
	if s.opt.Sync != nil {
		st := s.opt.Sync.Status()
		ready.Sync = &st
	}
	if s.opt.Directory != nil {
		st := s.opt.Directory.Status()
		ready.Directory = &st
	}
	if s.sync != nil {
		st := s.syncStatus()
		ready.SyncReceive = &st
	}
	writeJSON(w, http.StatusOK, ready)
}

// ModeHostedRecorder is Options.Mode for a core that records and does not decide (internal/core.ModeHostedRecorder).
const ModeHostedRecorder = "hosted-recorder"

// CodeNotInThisMode is the code of the 501 a route answers when the core's mode does not serve it.
const CodeNotInThisMode = "not-in-this-mode"

// decides is the set of route patterns that make or record a decision, register a change or issue a clearance token
// (Route.Decides): one table, one gate (modeGate), so a route cannot be added without being classified.
var decides = func() map[string]bool {
	m := map[string]bool{}
	for _, rt := range Routes() {
		if rt.Decides {
			m[rt.Pattern()] = true
		}
	}
	return m
}()

// modeGate answers every Decides route with 501 in hosted-recorder mode, after authentication (an anonymous caller is a 401).
func (s *Server) modeGate(next *http.ServeMux) http.Handler {
	if s.opt.Mode != ModeHostedRecorder {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := next.Handler(r); decides[pattern] {
			s.notInThisMode(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// writesHeld refuses every request but a GET or a HEAD while the core waits for its witnesses (store.WriteHolder). The store
// refuses the writes themselves, those behind a GET included; this gives them all one answer that a client retries, and lets
// no webhook be taken in and then forgotten.
func (s *Server) writesHeld(next http.Handler) http.Handler {
	if _, ok := s.opt.Store.(store.WriteHolder); !ok {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, "the core waits for the ledger's witnesses to answer after its start and refuses writes until then; GET /readyz names them")
	})
}

// notInThisMode is the answer of a route the mode does not serve.
func (s *Server) notInThisMode(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusNotImplemented, ErrorResponse{Error: "this route is not served in " + s.opt.Mode + " mode: the core records and makes no decisions", Code: CodeNotInThisMode})
}

// mode is the mode /readyz reports: standard unless one is set.
func (s *Server) mode() string {
	if s.opt.Mode == "" {
		return "standard"
	}
	return s.opt.Mode
}

// Health is GET /healthz's answer.
type Health struct {
	OK bool `json:"ok"`
}

// Starting is the 503 GET /readyz answers while the core is starting, before this server exists (it has none of Ready's
// fields). state is "verifying" while the stored chain is re-hashed from genesis, with verified of the chain's of records
// done, and "starting" for the rest of the start.
type Starting struct {
	State    string `json:"state" enum:"verifying,starting"`
	Verified *int64 `json:"verified,omitempty"`
	Of       *int64 `json:"of,omitempty"`
}

// Suspect is the 503 GET /readyz answers once a full verification of the evidence chain found a bad record (FS-5): state is
// "chain-suspect", seq the first bad record and reason what is wrong with it. The core refuses every write; a restart does not clear it (CF-7: the finding is kept in the database until an operator runs clearance chain clear-suspect).
type Suspect struct {
	State  string `json:"state" enum:"chain-suspect"`
	Seq    int64  `json:"seq"`
	Reason string `json:"reason"`
}

// Ready is GET /readyz's answer: the policy bundle and the chain's head seq (-1 empty).
type Ready struct {
	OK bool `json:"ok"`
	// Mode is the core's CLEARANCE_MODE: standard or hosted-recorder. A core that predates the mode leaves it out: absent means standard.
	Mode   string           `json:"mode,omitempty"`
	Error  string           `json:"error,omitempty"`
	Policy decide.PolicyRef `json:"policy"`
	Head   int64            `json:"head"`
	// Degraded names the policy bundles whose sources could not be read (still 200: see readyz).
	Degraded []string `json:"degraded,omitempty"`
	// Attestation says whether the change attestation signer (C-2) runs. Off is not unready: nothing else depends on it.
	Attestation Attestation `json:"attestation"`
	// TokenSigning says whether the core signs clearance tokens and with which key (SDK-18): keyId is the RFC 7638 thumbprint of the
	// active public key, the kid GET /v1/keys serves for it. Off (no key, or none published) is not unready. A core that predates SDK-18 leaves it out.
	TokenSigning *TokenSigning `json:"tokenSigning,omitempty"`
	// Ledger is the evidence ledger's status (C-3): its state, how many records are under a witnessed checkpoint, and
	// whether a tier 3 change would wait. Absent when the ledger is off. Never unready: an outage of the ledger holds
	// tier 3 changes, it does not take the core out of service. The one exception is a core told to wait for its witnesses
	// after a start (CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START): 503 until all have answered, with their names in comparison.
	Ledger *ledger.Status `json:"ledger,omitempty"`
	// Sync is the sync sender's progress and errors (C-26): the receiver's head against this chain's, the lag, the
	// counters, and why it stopped if it did. Absent when the sender is off. Never unready: a receiver that is down leaves
	// decisions and records as they are.
	Sync *syncsend.Status `json:"sync,omitempty"`
	// Directory is the group directory file in force and, when the file on disk was refused, why (OS-13). Absent when
	// the directory is not a file. Never unready: the last good file stays in force.
	Directory *dirfile.Status `json:"directory,omitempty"`
	// SyncReceive is the receiver's counters (C-24): requests by result, batch sizes and the writer queue, never a label of an
	// entry, a key, a principal or a provider. Absent when the receiver is off.
	SyncReceive *syncrecv.Status `json:"sync_receive,omitempty"`
	// Indexes says whether the revocation and receipt indexes the packet routes rely on have been read. Until they have, those routes answer
	// 503 with Retry-After, but the core stays ready (it is one replica and serves everything else); a warm-up that never finishes shows
	// here as warm false and a growing failed_attempts, and in the log at error level after the first minute.
	Indexes *IndexStatus `json:"indexes,omitempty"`
	// KeySets is the state of every signing key set the authenticator reads (workload, people-oidc, github-actions,
	// foreign-<cluster>): ok, stale (past its refresh, still trusted) or expired (past its limit: that issuer's tokens are
	// refused). Only the workload set's expiry makes the service unready; another set expiring refuses its own issuer's tokens
	// and nothing else, so it shows here and in the log while the service stays in rotation for everyone else.
	KeySets []authn.KeySetStatus `json:"key_sets,omitempty"`
}

// IndexStatus is the state of the indexes the core reads in the background at start.
type IndexStatus struct {
	Warm           bool  `json:"warm"`
	Revocations    bool  `json:"revocations"`
	Receipts       bool  `json:"receipts"`
	FailedAttempts int64 `json:"failed_attempts"`
}

func (s *Server) indexStatus() *IndexStatus {
	isWarm := func(ch chan struct{}) bool {
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}
	st := &IndexStatus{Revocations: isWarm(s.rev.warmChan()), Receipts: isWarm(s.receiptWarm()), FailedAttempts: s.warmFails.Load()}
	st.Warm = st.Revocations && st.Receipts
	return st
}

// Attestation is the change attestation signer's status: whether it runs, with which backend, or why it is off.
type Attestation struct {
	Enabled bool   `json:"enabled"`
	Backend string `json:"backend,omitempty"` // keyless | static
	Detail  string `json:"detail,omitempty"`
}

// TokenSigning is /readyz's tokenSigning: whether clearance tokens are signed and the thumbprint to pin.
type TokenSigning struct {
	Enabled bool   `json:"enabled"`
	KeyID   string `json:"keyId,omitempty"`
}

// ErrorResponse is every refusal of this package's routes.
type ErrorResponse struct {
	Error string `json:"error"`
	// Code names the refusal when it has a stable name (provider_version_unsupported); absent otherwise.
	Code string `json:"code,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) { httpjson.Write(w, status, v) }

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, ErrorResponse{Error: msg})
}

// caller is the authenticated principal and the registered provider it is, or a written refusal (401, 403).
func (s *Server) caller(w http.ResponseWriter, r *http.Request) (authn.Principal, *Provider, bool) {
	p, ok := authn.From(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "a bearer token is required")
		return p, nil, false
	}
	prov := providerFor(s.opt.Providers, p.ID)
	if prov == nil {
		writeError(w, http.StatusForbidden, p.ID+" is not a registered provider")
		return p, nil, false
	}
	if prov.appenderOnly() {
		writeError(w, http.StatusForbidden, "provider "+prov.Name+" is an appender: it may use POST "+SyncEntriesPath+" only")
		return p, nil, false
	}
	return p, prov, true
}

// bodyError maps a decode error to its answer: 413 for an oversized body, else 400.
func bodyError(w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) || errors.Is(err, decide.ErrTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}
	writeError(w, http.StatusBadRequest, "bad request: "+err.Error())
}

func seqString(n int64) string { return strconv.FormatInt(n, 10) }
