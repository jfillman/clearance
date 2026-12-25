package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/observe"
)

// The observation reads (O-1): clearance.evidence/v1.1's observation records by scope, the health of the feeds
// behind them, and the coverage statement GET /v1/coverage builds from both. They are reads for any signed-in person
// (owner decision O-5, 2026-11-12) and for a delegate acting for one: an observation is about an account or a cluster,
// not an agent or an app, so there is no narrower scope to give a person, and the per-person evidence scope (which would
// show a person none of them) does not apply. What a person reads is redacted (redactForPerson); an auditor reads the
// records as stored.

// ObservationKinds are listObservations's `kind`.
var ObservationKinds = []string{evidence.KindObservation, evidence.KindAssessment, evidence.KindResolution, evidence.KindVerification}

var scopeParam = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)

const (
	// MaxCoverageRecords caps the records of each kind one statement reads; past it the statement says truncated
	// and is never clean.
	MaxCoverageRecords = 10000
	// MaxCoverageWindow is the longest window one statement speaks for.
	MaxCoverageWindow = 92 * 24 * time.Hour
	// DefaultCoverageWindow is the window of a statement with no from.
	DefaultCoverageWindow = 24 * time.Hour
)

// readerOf is the viewer the store is read as for an observation read: every record of the scope, whoever asks.
func readerOf(v *Viewer) *Viewer {
	if v.All() {
		return v
	}
	return &Viewer{Role: RoleAuditor, Person: v.Person}
}

func scopeOf(q map[string]string) (string, *apiError) {
	sc := q["scope"]
	if !scopeParam.MatchString(sc) {
		return "", errorf(400, "scope is required: the account, cluster or workspace observed")
	}
	return sc, nil
}

func sourceOf(q map[string]string) (string, *apiError) {
	src := q["source"]
	if src != "" && !regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`).MatchString(src) {
		return "", errorf(400, "source is a lowercase source name")
	}
	return src, nil
}

func (s *Server) listObservations(w http.ResponseWriter, r *http.Request, v *Viewer) {
	q := query(r)
	f, aerr := evidenceFilter(map[string]string{"since": q["since"], "until": q["until"]}, OutcomesInclude)
	if aerr != nil {
		aerr.write(w)
		return
	}
	if f.Scope, aerr = scopeOf(q); aerr != nil {
		aerr.write(w)
		return
	}
	if f.Source, aerr = sourceOf(q); aerr != nil {
		aerr.write(w)
		return
	}
	kind := q["kind"]
	if kind == "" {
		kind = evidence.KindObservation
	}
	if !in(ObservationKinds, kind) {
		writeError(w, 400, "kind is one of "+strings.Join(ObservationKinds, ", "))
		return
	}
	f.Tools = []string{kind}
	s.observationPage(w, r, v, q, f)
}

func (s *Server) listObservationHealth(w http.ResponseWriter, r *http.Request, v *Viewer) {
	q := query(r)
	f, aerr := evidenceFilter(map[string]string{"since": q["since"], "until": q["until"]}, OutcomesInclude)
	if aerr != nil {
		aerr.write(w)
		return
	}
	if f.Scope, aerr = scopeOf(q); aerr != nil {
		aerr.write(w)
		return
	}
	if f.Source, aerr = sourceOf(q); aerr != nil {
		aerr.write(w)
		return
	}
	f.Tools = []string{evidence.KindHealth, evidence.KindAuditGap}
	s.observationPage(w, r, v, q, f)
}

// observationPage is evidencePage for the observation kinds: the store is read as an auditor (readerOf) and a person
// is given each record with its state_change redacted (redactForPerson).
func (s *Server) observationPage(w http.ResponseWriter, r *http.Request, v *Viewer, q map[string]string, f EvidenceFilter) {
	s.evidencePageAs(w, r, readerOf(v), q, f, !v.All())
}

// collectPage is how many records one read of collect asks for. Each page is an index range scan
// (clearance_evidence_obs_page), so a page costs its own rows; a larger one is fewer round trips (200 made a
// 10000-record kind 50 of them). It divides MaxCoverageRecords, so the cap is met exactly.
const collectPage = 1000

// collect reads every record matching f, newest first, up to max; truncated says there were more.
func (s *Server) collect(ctx context.Context, f EvidenceFilter, v *Viewer, max int) (out []Record, truncated bool, err error) {
	var after *int64
	for len(out) < max {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		page := min(collectPage, max-len(out)) // never read past the cap
		rs, err := s.opt.Store.Evidence(ctx, f, readerOf(v), page, after)
		if err != nil {
			return nil, false, err
		}
		if f.Slim { // a statement: keep only what observe.Build reads, so the page's full parse is freed
			for _, r := range rs {
				out = append(out, observe.Project(r))
			}
		} else {
			out = append(out, rs...)
		}
		if len(rs) < page {
			return out, false, nil
		}
		n, ok := seqOf(rs[len(rs)-1])
		if !ok {
			return out, true, nil
		}
		after = &n
	}
	return out, true, nil
}

// ScopeStatements is GET /v1/coverage with no scope: the statement of every scope observed, in scope order.
type ScopeStatements struct {
	From   string              `json:"from"`
	To     string              `json:"to"`
	Scopes []observe.Statement `json:"scopes"`
	// Truncated: more scopes were observed than MaxCoverageScopes, or a read of the scope list was cut.
	Truncated bool `json:"truncated"`
}

// ScopeNames is GET /v1/coverage?names=only: the scope list alone, {scope} objects with no statements.
type ScopeNames struct {
	From      string      `json:"from"`
	To        string      `json:"to"`
	Scopes    []ScopeName `json:"scopes"`
	Truncated bool        `json:"truncated"`
	NamesOnly bool        `json:"names_only"`
}

// ScopeName is one scope in a names-only coverage answer.
type ScopeName struct {
	Scope string `json:"scope"`
}

// MaxCoverageScopes caps the scopes one unscoped coverage answer carries.
const MaxCoverageScopes = 100

// getCoverage is GET /v1/coverage: the three-part statement of a scope's window (observe.Statement), or with no scope
// the statements of every scope observed in it ({from, to, scopes: [...]}).
func (s *Server) getCoverage(w http.ResponseWriter, r *http.Request, v *Viewer) {
	q := query(r)
	scope := ""
	if _, ok := r.URL.Query()["names"]; ok {
		switch {
		case q["names"] != "only":
			writeError(w, 400, "names is only")
			return
		case q["scope"] != "":
			writeError(w, 400, "names=only lists scopes: it takes no scope")
			return
		}
	}
	if q["scope"] != "" {
		var aerr *apiError
		if scope, aerr = scopeOf(q); aerr != nil {
			aerr.write(w)
			return
		}
	}
	now := s.opt.Clock().UTC()
	from, to, aerr := coverageWindow(q, now)
	if aerr != nil {
		aerr.write(w)
		return
	}
	s.serveCoverage(w, r, covKey{scope: scope, names: q["names"], from: q["from"], to: q["to"]}, now, func(ctx context.Context) (any, error) {
		return s.coverageAnswer(ctx, v, q, scope, from, to, now)
	})
}

// coverageWindow is a coverage read's window, from its from and to: the last 24 hours by default, at most 92 days, and
// never past now.
func coverageWindow(q map[string]string, now time.Time) (from, to time.Time, aerr *apiError) {
	to = now
	var err error
	if x := q["to"]; x != "" {
		if to, err = time.Parse(time.RFC3339, x); err != nil {
			return from, to, errorf(400, "to is an RFC 3339 time")
		}
	}
	if x := q["from"]; x != "" {
		if from, err = time.Parse(time.RFC3339, x); err != nil {
			return from, to, errorf(400, "from is an RFC 3339 time")
		}
	} else {
		from = to.Add(-DefaultCoverageWindow)
	}
	to, from = to.UTC(), from.UTC()
	switch {
	case !from.Before(to):
		return from, to, errorf(400, "from is before to")
	case to.Sub(from) > MaxCoverageWindow:
		return from, to, errorf(400, "the window is at most 92 days")
	}
	if to.After(now) {
		to = now // a statement cannot speak for the future
		if !from.Before(to) {
			return from, to, errorf(400, "from is before now")
		}
	}
	return from, to, nil
}

// serveCoverage answers a coverage read: from the cache, or computed under one of the coverage slots.
func (s *Server) serveCoverage(w http.ResponseWriter, r *http.Request, key covKey, now time.Time, compute func(context.Context) (any, error)) {
	if e, ok := s.covC.get(key, now); ok {
		age := now.Sub(e.at)
		w.Header().Set("Age", strconv.Itoa(int(age/time.Second)))
		w.Header().Set("Cache-Control", "private, max-age="+strconv.Itoa(int((s.covC.ttl-age)/time.Second)))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write(e.body)
		return
	}
	if !s.acquireCoverage(w, r) {
		return
	}
	defer s.releaseCoverage()
	out, err := compute(r.Context())
	if err != nil {
		s.readFailed(w, r, err)
		return
	}
	if s.covC.ttl > 0 {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf) // as httpjson.Write encodes
		enc.SetEscapeHTML(false)
		if enc.Encode(out) == nil {
			s.covC.put(key, buf.Bytes(), now)
			w.Header().Set("Age", "0")
			w.Header().Set("Cache-Control", "private, max-age="+strconv.Itoa(int(s.covC.ttl/time.Second)))
		}
	}
	writeJSON(w, 200, out)
}

// coverageAnswer computes the body of GET /v1/coverage: one scope's statement, the scope names, or every scope's
// statement.
func (s *Server) coverageAnswer(ctx context.Context, v *Viewer, q map[string]string, scope string, from, to, now time.Time) (any, error) {
	if scope != "" {
		return s.statement(ctx, v, scope, from, to, now)
	}
	scopes, cut, err := s.scopesIn(ctx, v, from, to)
	if err != nil {
		return nil, err
	}
	if q["names"] == "only" { // the scope list straight from the one distinct-names read: no statement is built
		if len(scopes) > MaxScopeNames { // scopesIn read one past the cap only to learn it was cut
			scopes = scopes[:MaxScopeNames]
		}
		return scopeNames(scopes, cut, from, to), nil
	}
	out := ScopeStatements{From: evidence.ISO(from), To: evidence.ISO(to), Scopes: []observe.Statement{}, Truncated: cut}
	if len(scopes) > MaxCoverageScopes {
		scopes, out.Truncated = scopes[:MaxCoverageScopes], true
	}
	seq, err := s.opt.Store.SeqBounds(ctx, from, to) // the window is every scope's: one read for all
	if err != nil {
		return nil, err
	}
	for _, sc := range scopes {
		if err := ctx.Err(); err != nil { // the client left or the deadline passed: no more scopes
			return nil, err
		}
		st, err := s.statementWithin(ctx, v, sc, from, to, now, seq)
		if err != nil {
			return nil, err
		}
		out.Scopes = append(out.Scopes, st)
	}
	return out, nil
}

func scopeNames(scopes []string, cut bool, from, to time.Time) ScopeNames {
	names := ScopeNames{From: evidence.ISO(from), To: evidence.ISO(to), Scopes: []ScopeName{}, Truncated: cut, NamesOnly: true}
	for _, sc := range scopes {
		names.Scopes = append(names.Scopes, ScopeName{Scope: sc})
	}
	return names
}

// MaxScopeNames caps the scope names one unscoped coverage answer reads; past it the answer says truncated.
const MaxScopeNames = 1000

// scopesIn is the scopes with an observation or audit gap in the window, or a health record before its end (a scope
// whose feed went quiet is still a scope), sorted. The store reads the distinct names, never the records; cut says
// there were more than MaxScopeNames.
func (s *Server) scopesIn(ctx context.Context, v *Viewer, from, to time.Time) ([]string, bool, error) {
	names, err := s.opt.Store.Scopes(ctx, readerOf(v), evidence.ISO(from), evidence.ISO(to), MaxScopeNames+1)
	if err != nil {
		return nil, false, err
	}
	cut := len(names) > MaxScopeNames
	out := make([]string, 0, len(names))
	for _, sc := range names {
		if scopeParam.MatchString(sc) {
			out = append(out, sc)
		}
	}
	sort.Strings(out)
	return out, cut, nil
}

// statement is the coverage statement of one scope and window. Health is read bounded: the records in the window, and
// (Store.HealthBefore) what observe.Build needs of the time before it, not the scope's whole history.
func (s *Server) statement(ctx context.Context, v *Viewer, scope string, from, to, now time.Time) (observe.Statement, error) {
	seq, err := s.opt.Store.SeqBounds(ctx, from, to)
	if err != nil {
		return observe.Statement{}, err
	}
	return s.statementWithin(ctx, v, scope, from, to, now, seq)
}

// statementWithin is statement with the window's Store.SeqBounds already read. The floor bounds the six paged reads, all of
// records with ts >= from, and the ceiling those that end at to (an assessment, a resolution or a verification may come
// later). HealthBefore reads the time before the window, bounded above by its own seq ceiling at from (see there).
func (s *Server) statementWithin(ctx context.Context, v *Viewer, scope string, from, to, now time.Time, seq *SeqBounds) (observe.Statement, error) {
	return buildStatement(ctx, chainCoverage{s: s, v: v, seq: seq}, scope, from, to, now)
}

// coverageReader is where a statement's records come from: the core's own chain, or one mirrored stream (syncsearch.go).
type coverageReader interface {
	// window is the scope's records of one kind with since <= ts < until (no end when until is ""), at most
	// MaxCoverageRecords; cut says there were more.
	window(ctx context.Context, scope, kind, since, until string) (rs []Record, cut bool, err error)
	// healthBefore is what observe.Build needs of the time before the window (Store.HealthBefore).
	healthBefore(ctx context.Context, scope, before string) (rs []Record, cut bool, err error)
}

// chainCoverage reads the core's own chain, as an auditor whoever asks (readerOf).
type chainCoverage struct {
	s   *Server
	v   *Viewer
	seq *SeqBounds
}

func (c chainCoverage) window(ctx context.Context, scope, kind, since, until string) ([]Record, bool, error) {
	return c.s.collect(ctx, EvidenceFilter{Scope: scope, Outcomes: OutcomesInclude, Seq: c.seq, Slim: true, Tools: []string{kind},
		Since: since, Until: until}, c.v, MaxCoverageRecords)
}

func (c chainCoverage) healthBefore(ctx context.Context, scope, before string) ([]Record, bool, error) {
	rs, err := c.s.opt.Store.HealthBefore(ctx, readerOf(c.v), scope, before)
	return rs, false, err
}

// buildStatement reads what a scope's statement is made of from rd, and builds it.
func buildStatement(ctx context.Context, rd coverageReader, scope string, from, to, now time.Time) (observe.Statement, error) {
	var err error
	input := observe.Input{Scope: scope, Window: observe.Window{From: from, To: to}}
	read := func(kind, since, until string) []Record {
		if err != nil {
			return nil
		}
		var rs []Record
		var cut bool
		if rs, cut, err = rd.window(ctx, scope, kind, since, until); err == nil && cut {
			input.Truncated = true
		}
		return rs
	}
	f, t := evidence.ISO(from), evidence.ISO(to)
	input.Observations = read(evidence.KindObservation, f, t)
	input.Assessments = read(evidence.KindAssessment, f, "")
	input.Resolutions = read(evidence.KindResolution, f, "")
	input.Verifications = read(evidence.KindVerification, f, "")
	input.Health = read(evidence.KindHealth, f, t)
	input.Gaps = read(evidence.KindAuditGap, f, t)
	if err != nil {
		return observe.Statement{}, err
	}
	before, cut, err := rd.healthBefore(ctx, scope, f)
	if err != nil {
		return observe.Statement{}, err
	}
	input.Health = append(before, input.Health...)
	input.Truncated = input.Truncated || cut
	return observe.Build(input, now), nil
}

// Redaction for a person. The providers keep secrets out of an observation at the source (observe-k8s records a Secret at
// Metadata with no state_change, the core refuses a Secret observation that carries one, observe-aws strips
// secret-bearing request keys), but a state_change is a provider's object as it was and a non-Secret object can still
// carry a value (a ConfigMap, a pod's env, an AWS Config property). A person reads the record with the value of every
// secret-bearing key under state_change replaced, so what they read never depends on a provider having got it right.
// The record's stored hash is of the unredacted record: redacted says so, and an auditor reads it as stored.
const redactedValue = "[redacted]"

var secretKeyNames = map[string]bool{
	"password": true, "masteruserpassword": true, "adminpassword": true, "newpassword": true, "oldpassword": true,
	"secretstring": true, "secretbinary": true, "secretaccesskey": true, "sessiontoken": true, "securitytoken": true,
	"userdata": true, "privatekey": true, "keymaterial": true, "keymaterialwithprivate": true, "plaintext": true,
	"ciphertextblob": true, "ciphertext": true, "importedkeymaterial": true, "clientsecret": true, "authtoken": true,
	"authorizationtoken": true, "apikey": true, "credentials": true, "connectionpassword": true, "kmsdatakey": true,
	"certificatechain": true, "pfx": true, "token": true, "accesstoken": true, "refreshtoken": true, "idtoken": true,
	"environment": true, "variables": true, "stringdata": true, "binarydata": true,
}

var secretNameParts = []string{"password", "secret", "privatekey", "passphrase", "credential", "token", "apikey"}

func secretName(k string) bool {
	n := strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(k))
	if secretKeyNames[n] {
		return true
	}
	for _, p := range secretNameParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// redactValue copies v with the value of every secret-bearing key replaced; in a {name, value} pair (a container's env
// entry) the value is replaced when the name is secret-bearing. Past depth 12 the rest is replaced.
func redactValue(v any, depth int) any {
	if depth > 12 {
		return redactedValue
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		named := false
		if n, ok := x["name"].(string); ok && secretName(n) {
			named = true
		}
		for k, e := range x {
			if secretName(k) || (named && k == "value") {
				out[k] = redactedValue
				continue
			}
			out[k] = redactValue(e, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = redactValue(e, depth+1)
		}
		return out
	}
	return v
}

// redactForPerson returns r with its state_change and exception objects redacted, naming them in redacted (r is not changed); a record with none is returned as is.
func redactForPerson(r Record) Record {
	var done []any
	out := r
	for _, k := range []string{"state_change", "exception"} {
		x, ok := r[k]
		if !ok || x == nil {
			continue
		}
		if done == nil {
			out = make(Record, len(r)+1)
			for kk, vv := range r {
				out[kk] = vv
			}
		}
		out[k] = redactValue(x, 0)
		done = append(done, k)
	}
	if done != nil {
		out["redacted"] = done
	}
	return out
}
