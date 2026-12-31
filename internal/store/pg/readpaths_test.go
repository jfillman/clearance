package pg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// The conformance suite (TestConformance) reads through the Store, which reads through its Reader, and through a
// transaction only where a case happens to. These tests cover the rest of the read surface: every read inside a
// transaction, every read on the read-only Reader that clearance-api opens, and the mirrored-stream (sync) reads and
// writes, none of which the suite touches.

var (
	readT0   = time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	syncHash = func(c byte) string { return strings.Repeat(string(c), 64) }
)

func readToken(id, cluster string, exp time.Duration) store.Token {
	return store.Token{ChangeID: id, Cluster: cluster, Nonce: "n-" + id, KeyID: "k1", IssuedAt: readT0, ExpiresAt: readT0.Add(exp),
		Envelope: json.RawMessage(`{"payloadType":"x","payload":"e30=","signatures":[]}`), JWT: "a.b.c"}
}

// seedEverything writes one or more rows of every kind the Reader interfaces read.
func seedEverything(t *testing.T, s *Store) {
	t.Helper()
	core := evidence.Writer{Provider: evidence.Provider{Name: evidence.CoreProviderName, Version: "0.0.0-test"},
		Verified: map[string]bool{"provider": true, "tool": true, "statement": true}}
	pr := map[string]any{"repo": "o/r", "pr": 7}
	if err := s.Atomic(bg, func(tx store.Tx) error {
		for _, ev := range []store.Event{
			{"tool": "repo.pr.open", "effect": pr},
			{"tool": "observation.health", "scope": "a", "source": map[string]any{"name": "trail"}, "health": map[string]any{"state": "healthy"}},
			{"tool": "deploy.config", "principal": "p", "enforcement": "enforce"},
			{"tool": "observation", "source": map[string]any{"name": "cloudtrail", "event_id": "e-1"}},
			{"tool": "decision"},
			{"tool": "outcome", "outcome_of": map[string]any{"seq": json.Number("4"), "hash": "x"}},
			{"tool": "statement.issue", "boundary": "deployment", "statement": map[string]any{"id": "s1"}},
		} {
			if _, err := tx.Append(bg, ev, core); err != nil {
				return err
			}
		}
		for _, c := range []store.Change{
			{ID: "c1", App: "app", Env: "prod", State: "cleared", Repo: "o/r", PR: 7, Head: "h1", ExpiresAt: readT0, Record: json.RawMessage(`{"id":"c1"}`)},
			{ID: "c2", App: "app", Env: "prod", State: "holding", Repo: "o/r", PR: 7, Head: "h2", ExpiresAt: readT0, Record: json.RawMessage(`{"id":"c2"}`)},
			{ID: "c3", App: "app", Env: "prod", State: "cleared", Repo: "o/r", PR: 8, Head: "h3", ExpiresAt: readT0,
				Record: json.RawMessage(`{"id":"c3","deployments":[{"answer":true,"delivered":false}]}`)},
			{ID: "c4", App: "app", Env: "prod", State: "cleared", Repo: "o/r", PR: 9, Head: "h4", ExpiresAt: readT0,
				Record: json.RawMessage(`{"id":"c4","cluster":"k1","outcome":{"seq":4,"applied":true,"at":"2026-11-03T12:00:00Z"}}`)},
		} {
			if err := tx.PutChange(bg, c); err != nil {
				return err
			}
		}
		// The change its target runs, whose token lapsed.
		yes, lapsed := true, readToken("c5", "k1", time.Hour)
		lapsed.RevokedAt = &readT0
		if err := tx.PutChange(bg, store.Change{ID: "c5", App: "last", Env: "prod", State: "cleared", Repo: "o/r", PR: 10, Head: "h5", ExpiresAt: readT0, Record: json.RawMessage(`{"id":"c5"}`)}); err != nil {
			return err
		}
		if err := tx.PutToken(bg, lapsed); err != nil {
			return err
		}
		if err := tx.PutLastApplied(bg, store.LastApplied{Cluster: "k1", Env: "prod", App: "last", ChangeID: "c5", Seq: 4, At: readT0, InTime: &yes}); err != nil {
			return err
		}
		if err := tx.PutCommitChange(bg, store.CommitChange{Repo: "o/r", Head: "h9", Env: "prod", App: "app", Cluster: "k1", Target: `["manifest-tree"]`, ChangeID: "c1", At: readT0}); err != nil {
			return err
		}
		if err := tx.PutDeploymentRequest(bg, store.DeploymentRequest{Repo: "o/r", RunID: 5, Environment: "prod", DeploymentID: 7, Head: "h9", ChangeID: "c1", At: readT0}); err != nil {
			return err
		}
		if err := tx.PutGrantUse(bg, store.GrantUse{ChangeID: "c1", Cluster: "k1", Env: "prod", App: "app", Horizon: readT0, Waited: time.Minute, ReportedAt: &readT0}); err != nil {
			return err
		}
		if err := tx.PutGrantAnswers(bg, "k1", true); err != nil {
			return err
		}
		if err := tx.PutTreePeople(bg, store.TreePeople{Key: "t|1", Target: "t", UpdatedAt: readT0, HasSource: true, Record: json.RawMessage(`{"proposers":["user:a"]}`)}); err != nil {
			return err
		}
		if err := tx.ReplaceDefinitions(bg, []store.Definition{{Name: "d", State: "active", Record: json.RawMessage(`{"name":"d"}`)}}); err != nil {
			return err
		}
		if err := tx.PutTargets(bg, store.TargetSet{Source: "src", Digest: "d1", Doc: json.RawMessage(`[]`)}); err != nil {
			return err
		}
		if err := tx.PutProtection(bg, store.ProtectionSet{Cluster: "prod-1", Digest: "d1", Doc: json.RawMessage(`[]`)}); err != nil {
			return err
		}
		for _, tk := range []store.Token{readToken("t1", "prod-1", time.Hour), readToken("t2", "prod-1", time.Minute), readToken("t3", "prod-2", time.Hour)} {
			if err := tx.PutToken(bg, tk); err != nil {
				return err
			}
		}
		if err := tx.UseSigningKey(bg, store.SigningKey{KeyID: "k1", JWK: json.RawMessage(`{"kid":"k1"}`)}, readT0); err != nil {
			return err
		}
		if err := tx.PutFeed(bg, store.Feed{Cluster: "prod-1", Seq: 1, KeyID: "k1", IssuedAt: readT0, ExpiresAt: readT0.Add(time.Hour),
			Envelope: json.RawMessage(`{"payloadType":"f","payload":"e30=","signatures":[]}`), Tokens: json.RawMessage(`[]`)}); err != nil {
			return err
		}
		if err := tx.PutBreakglass(bg, store.Breakglass{ID: "bg-1", Cluster: "prod-1", Env: "prod", State: "open", ExpiresAt: readT0.Add(time.Hour),
			Record: json.RawMessage(`{"id":"bg-1"}`)}); err != nil {
			return err
		}
		if err := tx.PutAttestation(bg, store.Attestation{ChangeID: "c1", Digest: "sha256:aa", Backend: "static", KeyID: "k", OutcomeSeq: 1, RecordSeq: 2,
			CreatedAt: readT0, Bundle: json.RawMessage(`{}`)}); err != nil {
			return err
		}
		if err := tx.PutPacket(bg, store.Packet{ID: "pk-0123456789abcdef0123456789abcdef", Digest: strings.Repeat("ab", 32),
			Meta: json.RawMessage(`{"view":"packet"}`), Bundle: []byte(`{"schema":"x"}`)}); err != nil {
			return err
		}
		return tx.(store.LedgerKeyWriter).AddLedgerKey(bg, store.LedgerKey{KeyID: "lk1", Origin: "log-a", Generation: 1,
			PublicKey: bytes.Repeat([]byte{1}, 32), NotBefore: readT0})
	}); err != nil {
		t.Fatal(err)
	}
	seedSync(t, s)
}

func seedSync(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Atomic(bg, func(tx store.Tx) error {
		w := tx.(store.SyncWriter)
		if err := w.RegisterSyncStream(bg, store.SyncStream{ID: "s1", Origin: "o", VKeys: []string{"vk"}, Principals: []string{"p*"},
			Binding: store.SyncBindingCheckpoint, AnchorHash: syncverify.Genesis}); err != nil {
			return err
		}
		return w.AppendSyncBatch(bg, store.SyncBatch{Stream: "s1", WasHash: syncverify.Genesis,
			Records:   []store.SyncRecord{{Seq: 0, Hash: syncHash('a'), Tool: "t", Raw: []byte(`{"a":1}`)}, {Seq: 1, Hash: syncHash('b'), Tool: "t", Raw: []byte(`{"b":1}`)}},
			HeadCount: 2, HeadHash: syncHash('b'), Frontier: []string{syncHash('c')}, AttestedCount: 2,
			Attestation: &store.SyncAttestation{N: 1, Note: "att", Proof: []string{syncHash('d')}},
			Checkpoint:  &store.SyncCheckpoint{Size: 2, Root: syncHash('c'), Note: "cp"}})
	}); err != nil {
		t.Fatal(err)
	}
}

// snapshot calls every read of the three read interfaces and renders each answer (value or error) as text, so two readers
// of the same data can be compared.
func snapshot(t *testing.T, r store.Reader) map[string]string {
	t.Helper()
	out := map[string]string{}
	put := func(name string, v any, err error) {
		b, jerr := json.Marshal(v)
		if jerr != nil {
			t.Fatalf("%s: %v", name, jerr)
		}
		out[name] = fmt.Sprintf("%s | %v", b, err)
	}
	var v any
	var err error
	call := func(name string, f func() (any, error)) { v, err = f(); put(name, v, err) }
	call("Head", func() (any, error) { s, h, e := r.Head(bg); return []any{s, h}, e })
	call("Records", func() (any, error) { return r.Records(bg, 0, 100) })
	call("Receipts", func() (any, error) { return r.Receipts(bg, "o/r", 7, []string{"repo.pr.open"}) })
	call("EventRecord", func() (any, error) { return r.EventRecord(bg, "clearance", "observation", "cloudtrail", "e-1", false) })
	call("EventRecordNone", func() (any, error) { return r.EventRecord(bg, "clearance", "observation", "cloudtrail", "e-9", false) })
	call("LatestHealth", func() (any, error) { return r.LatestHealth(bg, "a", "trail") })
	call("LatestHealthNone", func() (any, error) { return r.LatestHealth(bg, "a", "nobody") })
	call("LatestConfig", func() (any, error) { return r.LatestConfig(bg, "p") })
	call("LatestConfigNone", func() (any, error) { return r.LatestConfig(bg, "nobody") })
	call("HasOutcome", func() (any, error) { return r.HasOutcome(bg, 4) })
	call("HasOutcomeNone", func() (any, error) { return r.HasOutcome(bg, 3) })
	call("HasCoreStatement", func() (any, error) { return r.HasCoreStatement(bg) })
	call("Assurance", func() (any, error) { return r.Assurance(bg, 0) })
	call("AssuranceNone", func() (any, error) { return r.Assurance(bg, 99) })
	call("Change", func() (any, error) { return r.Change(bg, "c1") })
	call("ChangesForPR", func() (any, error) { return r.ChangesForPR(bg, "o/r", 7) })
	call("ChangesForHead", func() (any, error) { return r.ChangesForHead(bg, "o/r", "h2") })
	call("ChangesCleared", func() (any, error) { return r.ChangesCleared(bg, "app", "prod") })
	call("ChangesHolding", func() (any, error) { return r.ChangesHolding(bg) })
	call("ChangesApplied", func() (any, error) {
		return r.ChangesApplied(bg, "k1", "prod", readT0.Add(-time.Hour), readT0.Add(time.Hour), 10)
	})
	call("ChangesUndelivered", func() (any, error) { return r.ChangesUndelivered(bg) })
	call("TreePeople", func() (any, error) { return r.TreePeople(bg, "t|1") })
	call("TreePeopleNone", func() (any, error) { return r.TreePeople(bg, "nope") })
	call("TreePeopleForTarget", func() (any, error) { return r.TreePeopleForTarget(bg, "t", readT0.Add(-time.Hour), 10) })
	call("LastApplied", func() (any, error) { return r.LastApplied(bg, "k1", "prod", "last") })
	call("LastAppliedNone", func() (any, error) { return r.LastApplied(bg, "k1", "prod", "nope") })
	call("LapsedRunning", func() (any, error) { return r.LapsedRunning(bg, 10) })
	call("CommitChanges", func() (any, error) { return r.CommitChanges(bg, "o/r", "h9") })
	call("DeploymentRequests", func() (any, error) { return r.DeploymentRequests(bg, "o/r", 5, "prod") })
	call("GrantUse", func() (any, error) { return r.GrantUse(bg, "c1") })
	call("GrantUseNone", func() (any, error) { return r.GrantUse(bg, "nope") })
	call("GrantUsesOpen", func() (any, error) { return r.GrantUsesOpen(bg, "k1") })
	call("GrantUsesOf", func() (any, error) { return r.GrantUsesOf(bg, "k1", "prod", "app") })
	call("GrantAnswers", func() (any, error) { return r.GrantAnswers(bg, "k1") })
	call("Definitions", func() (any, error) { return r.Definitions(bg) })
	call("Targets", func() (any, error) { return r.Targets(bg) })
	call("Protections", func() (any, error) { return r.Protections(bg) })
	call("Token", func() (any, error) { return r.Token(bg, "t1") })
	call("TokensDue", func() (any, error) { return r.TokensDue(bg, readT0.Add(30*time.Minute), "k1", 10) })
	call("SigningKeys", func() (any, error) { return r.SigningKeys(bg, readT0.Add(-time.Hour)) })
	call("LiveTokens", func() (any, error) { return r.LiveTokens(bg, "prod-1", readT0, 10) })
	call("Feed", func() (any, error) { return r.Feed(bg, "prod-1") })
	call("FeedNone", func() (any, error) { return r.Feed(bg, "nope") })
	call("FeedClusters", func() (any, error) { return r.FeedClusters(bg) })
	call("Attestation", func() (any, error) { return r.Attestation(bg, "c1") })
	call("Packet", func() (any, error) { return r.Packet(bg, "pk-0123456789abcdef0123456789abcdef") })
	call("Breakglass", func() (any, error) { return r.Breakglass(bg, "bg-1") })
	call("BreakglassOpen", func() (any, error) { return r.BreakglassOpen(bg) })

	lk, ok := r.(store.LedgerKeyReader)
	if !ok {
		t.Fatalf("%T reads no ledger keys", r)
	}
	call("LedgerKeys", func() (any, error) { return lk.LedgerKeys(bg) })
	sr, ok := r.(store.SyncReader)
	if !ok {
		t.Fatalf("%T reads no sync streams", r)
	}
	call("SyncStream", func() (any, error) { return sr.SyncStream(bg, "s1") })
	call("SyncStreamNone", func() (any, error) { return sr.SyncStream(bg, "nope") })
	call("SyncHashes", func() (any, error) { return sr.SyncHashes(bg, "s1", 0, 5) })
	call("SyncRecords", func() (any, error) { return sr.SyncRecords(bg, "s1", 1, 5) })
	call("SyncCheckpoints", func() (any, error) { return sr.SyncCheckpoints(bg, "s1", -1, 1000) })
	call("LatestSyncCheckpoint", func() (any, error) { return sr.LatestSyncCheckpoint(bg, "s1") })
	call("LatestSyncCheckpointNone", func() (any, error) { return sr.LatestSyncCheckpoint(bg, "nope") })
	call("SyncNoteCounts", func() (any, error) { c, a, e := sr.SyncNoteCounts(bg, "s1"); return []int64{c, a}, e })
	call("SyncNotesCheckpoint", func() (any, error) { return sr.SyncNotes(bg, "s1", store.SyncNoteCheckpoint, 0, 10, 5) })
	call("SyncNotesAttestation", func() (any, error) { return sr.SyncNotes(bg, "s1", store.SyncNoteAttestation, 0, 10, 5) })
	call("SyncAttestations", func() (any, error) { return sr.SyncAttestations(bg, "s1", -1, 1000) })
	return out
}

// Every read answers the same on the writer's store, inside a transaction and on the read-only Reader, and the answers are
// not vacuous: the ones that must find something do, the ones that must not report not-found.
func TestEveryReadAgreesAcrossStoreTransactionAndReader(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	seedEverything(t, s)

	rd, err := OpenReader(bg, dsn, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	viaStore := snapshot(t, s)
	viaReader := snapshot(t, rd)
	var viaTx map[string]string
	if err := s.Atomic(bg, func(tx store.Tx) error { viaTx = snapshot(t, tx); return nil }); err != nil {
		t.Fatal(err)
	}

	for name, want := range viaStore {
		if viaReader[name] != want {
			t.Errorf("%s: reader %q, store %q", name, viaReader[name], want)
		}
		if viaTx[name] != want {
			t.Errorf("%s: transaction %q, store %q", name, viaTx[name], want)
		}
	}
	if len(viaReader) != len(viaStore) || len(viaTx) != len(viaStore) {
		t.Fatalf("the snapshots differ in size: %d %d %d", len(viaStore), len(viaReader), len(viaTx))
	}
	// Not vacuous: what was seeded is found (no error, a non-empty answer), what was not is ErrNotFound.
	for _, name := range []string{"Receipts", "EventRecord", "LatestHealth", "LatestConfig", "HasCoreStatement", "Change", "ChangesForPR", "ChangesForHead",
		"ChangesCleared", "ChangesHolding", "ChangesApplied", "ChangesUndelivered", "TreePeople", "TreePeopleForTarget", "LastApplied", "LapsedRunning", "CommitChanges", "DeploymentRequests", "GrantUse", "GrantUsesOpen", "GrantUsesOf", "GrantAnswers", "Definitions", "Targets", "Protections", "Token",
		"TokensDue", "SigningKeys", "LiveTokens", "Feed", "FeedClusters", "Attestation", "Packet", "Breakglass", "BreakglassOpen", "LedgerKeys",
		"SyncStream", "SyncHashes", "SyncRecords", "SyncCheckpoints", "LatestSyncCheckpoint", "SyncNotesCheckpoint", "SyncNotesAttestation", "SyncAttestations"} {
		got := viaStore[name]
		if !strings.HasSuffix(got, "| <nil>") || strings.HasPrefix(got, "null") || strings.HasPrefix(got, "[] ") || strings.HasPrefix(got, "false") {
			t.Errorf("%s found nothing: %s", name, got)
		}
	}
	for _, name := range []string{"HasOutcome"} {
		if !strings.HasPrefix(viaStore[name], "true ") || !strings.HasPrefix(viaStore[name+"None"], "false ") {
			t.Errorf("%s: %s / %s", name, viaStore[name], viaStore[name+"None"])
		}
	}
	for _, name := range []string{"EventRecordNone", "LatestHealthNone", "LatestConfigNone", "AssuranceNone", "TreePeopleNone", "LastAppliedNone", "FeedNone", "SyncStreamNone", "LatestSyncCheckpointNone"} {
		if !strings.HasSuffix(viaStore[name], "| "+store.ErrNotFound.Error()) {
			t.Errorf("%s: %s, want not found", name, viaStore[name])
		}
	}
	// A pinned few: the statement the core wrote counts, the undelivered change is the one with delivered false, and
	// the due token is the soonest one.
	if !strings.Contains(viaStore["ChangesUndelivered"], `"c3"`) || strings.Contains(viaStore["ChangesUndelivered"], `"c1"`) {
		t.Errorf("ChangesUndelivered: %s", viaStore["ChangesUndelivered"])
	}
	if !strings.HasPrefix(viaStore["HasCoreStatement"], "true ") {
		t.Errorf("HasCoreStatement: %s", viaStore["HasCoreStatement"])
	}
}

// Reader.Query is clearance-api's own read: a statement runs on the read-only pool and a write is refused by Postgres.
func TestReaderQueryRunsReadsAndRefusesWrites(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, 3)
	rd, err := OpenReader(bg, dsn, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	rows, done, err := rd.Query(bg, "SELECT count(*) FROM clearance_evidence WHERE seq >= $1", 1)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() { rows.Close(); done() }() // release the pooled connection even if the count check fails
		var n int
		if !rows.Next() || rows.Scan(&n) != nil || n != 2 {
			t.Fatalf("count = %d", n)
		}
	}()

	// pgx reports a statement's error on the rows, not on the call: drain, then read Err.
	wantCode := map[string]string{"a write": "25006" /* read_only_sql_transaction */, "a bad statement": "42P01" /* undefined_table */}
	for name, sql := range map[string]string{"a write": "DELETE FROM clearance_evidence", "a bad statement": "SELECT nope FROM nowhere"} {
		rows, done, err := rd.Query(bg, sql)
		if err == nil {
			for rows.Next() {
			}
			err = rows.Err()
			rows.Close()
			done()
		}
		if err == nil {
			t.Errorf("%s through Query was accepted", name)
			continue
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) {
			t.Errorf("%s through Query: %v is not a Postgres error", name, err)
			continue
		}
		// The write is refused because the transaction is read-only; the bad statement is refused as an undefined column.
		if want := wantCode[name]; pgErr.Code != want {
			t.Errorf("%s through Query: SQLSTATE %s (%s), want %s", name, pgErr.Code, pgErr.Message, want)
		}
	}
	if seq, _, err := s.Head(bg); err != nil || seq != 2 {
		t.Fatalf("the chain changed: %d %v", seq, err)
	}
}

// The mirrored-stream writes: each refusal the store makes, and that a refused write leaves the stream as it was.
func TestSyncStreamWritesAndTheirRefusals(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	reg := store.SyncStream{ID: "s1", Origin: "o", Principals: []string{"p"}, Binding: store.SyncBindingNone, AnchorHash: syncverify.Genesis}
	write := func(fn func(w store.SyncWriter) error) error {
		return s.Atomic(bg, func(tx store.Tx) error { return fn(tx.(store.SyncWriter)) })
	}

	// nil slices are stored as empty arrays and read back empty, not null (nonNil).
	if err := write(func(w store.SyncWriter) error { return w.RegisterSyncStream(bg, reg) }); err != nil {
		t.Fatal(err)
	}
	got, err := s.SyncStream(bg, "s1")
	if err != nil || got.VKeys == nil || len(got.VKeys) != 0 || got.AnchorFrontier == nil || got.Frontier == nil || got.HeadCount != 0 ||
		got.HeadHash != syncverify.Genesis || got.Diverged || got.CreatedAt.IsZero() || got.CreatedAt.Location() != time.UTC {
		t.Fatalf("registered stream = %+v, %v", got, err)
	}
	if err := write(func(w store.SyncWriter) error { return w.RegisterSyncStream(bg, reg) }); !errors.Is(err, store.ErrSyncStreamExists) {
		t.Fatalf("registering twice: %v", err)
	}

	// ReplaceSyncRegistration: the keys and principals move, an unknown stream is not found.
	if err := write(func(w store.SyncWriter) error {
		return w.ReplaceSyncRegistration(bg, "s1", []string{"k2"}, []string{"q"}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.SyncStream(bg, "s1"); len(got.VKeys) != 1 || got.VKeys[0] != "k2" || got.Principals[0] != "q" {
		t.Fatalf("after replace: %+v", got)
	}
	if err := write(func(w store.SyncWriter) error { return w.ReplaceSyncRegistration(bg, "nope", nil, nil, nil) }); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("replace on an unknown stream: %v", err)
	}
	if err := write(func(w store.SyncWriter) error { return w.MarkSyncDiverged(bg, "nope") }); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("diverge on an unknown stream: %v", err)
	}
	if err := write(func(w store.SyncWriter) error { return w.AppendSyncBatch(bg, store.SyncBatch{Stream: "nope"}) }); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a batch to an unknown stream: %v", err)
	}
	if _, err := s.SyncStream(bg, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}

	rec := func(seq int64, c byte) store.SyncRecord {
		return store.SyncRecord{Seq: seq, Hash: syncHash(c), Tool: "t", Raw: []byte(fmt.Sprintf(`{"seq":%d}`, seq))}
	}
	batch := func(wasCount int64, wasHash string, recs ...store.SyncRecord) store.SyncBatch {
		b := store.SyncBatch{Stream: "s1", WasCount: wasCount, WasHash: wasHash, Records: recs, HeadCount: wasCount + int64(len(recs)), HeadHash: wasHash}
		if len(recs) > 0 {
			b.HeadHash = recs[len(recs)-1].Hash
		}
		return b
	}
	att := func(b store.SyncBatch, n int64) store.SyncBatch { b.AttestedCount = n; return b }
	if err := write(func(w store.SyncWriter) error {
		return w.AppendSyncBatch(bg, batch(0, syncverify.Genesis, rec(0, 'a'), rec(1, 'b'), rec(2, 'c')))
	}); err != nil {
		t.Fatal(err)
	}
	// An empty batch (no records) with a checkpoint row moves nothing but the attested count.
	cp := batch(3, syncHash('c'))
	cp.AttestedCount, cp.Checkpoint = 3, &store.SyncCheckpoint{Size: 3, Root: syncHash('e'), Note: "cp3"}
	if err := write(func(w store.SyncWriter) error { return w.AppendSyncBatch(bg, cp) }); err != nil {
		t.Fatal(err)
	}
	// The same checkpoint size again is left as it is (ON CONFLICT DO NOTHING).
	if err := write(func(w store.SyncWriter) error { return w.AppendSyncBatch(bg, cp) }); err != nil {
		t.Fatal(err)
	}

	for name, c := range map[string]struct {
		b    store.SyncBatch
		want error
	}{
		"stale head":       {att(batch(2, syncHash('b'), rec(2, 'c')), 3), store.ErrSyncStale},
		"head count":       {func() store.SyncBatch { b := att(batch(3, syncHash('c'), rec(3, 'd')), 3); b.HeadCount = 9; return b }(), store.ErrSyncBackward},
		"attested lowered": {att(batch(3, syncHash('c'), rec(3, 'd')), 1), store.ErrSyncBackward},
		"attested past":    {att(batch(3, syncHash('c'), rec(3, 'd')), 9), store.ErrSyncBackward},
		"not contiguous":   {att(batch(3, syncHash('c'), rec(7, 'd')), 3), store.ErrSyncBackward},
	} {
		if err := write(func(w store.SyncWriter) error { return w.AppendSyncBatch(bg, c.b) }); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if got, _ := s.SyncStream(bg, "s1"); got.HeadCount != 3 || got.HeadHash != syncHash('c') || got.AttestedCount != 3 {
		t.Fatalf("a refused batch moved the head: %+v", got)
	}
	if hs, err := s.SyncHashes(bg, "s1", 1, 3); err != nil || len(hs) != 2 || hs[0] != syncHash('b') || hs[1] != syncHash('c') {
		t.Fatalf("hashes [1,3) = %v, %v", hs, err)
	}
	if rs, err := s.SyncRecords(bg, "s1", 0, 2); err != nil || len(rs) != 2 || string(rs[1].Raw) != `{"seq":1}` || rs[0].ReceivedAt.Location() != time.UTC {
		t.Fatalf("records limit 2 = %+v, %v", rs, err)
	}

	// AddSyncCheckpoint: new, then already held; an attested count past the head is refused; a lower one never lowers it.
	added := func(c store.SyncCheckpoint, attested int64) (bool, error) {
		var ok bool
		err := write(func(w store.SyncWriter) (err error) { ok, err = w.AddSyncCheckpoint(bg, c, attested); return err })
		return ok, err
	}
	if ok, err := added(store.SyncCheckpoint{Stream: "s1", Size: 2, Root: syncHash('f'), Note: "cp2"}, 2); err != nil || !ok {
		t.Fatalf("a new checkpoint: %v %v", ok, err)
	}
	if got, _ := s.SyncStream(bg, "s1"); got.AttestedCount != 3 {
		t.Fatalf("a lower attested count lowered it: %d", got.AttestedCount)
	}
	if ok, err := added(store.SyncCheckpoint{Stream: "s1", Size: 2, Root: syncHash('f'), Note: "again"}, 2); err != nil || ok {
		t.Fatalf("a held checkpoint: %v %v", ok, err)
	}
	if ok, err := added(store.SyncCheckpoint{Stream: "s1", Size: 4, Root: syncHash('f'), Note: "past"}, 4); !errors.Is(err, store.ErrSyncBackward) || ok {
		t.Fatalf("an attested count past the head: %v %v", ok, err)
	}
	if _, err := added(store.SyncCheckpoint{Stream: "nope", Size: 1, Root: syncHash('f'), Note: "x"}, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a checkpoint of an unknown stream: %v", err)
	}
	if cps, err := s.SyncCheckpoints(bg, "s1", -1, 1000); err != nil || len(cps) != 2 || cps[0].Size != 2 || cps[1].Size != 3 || cps[0].Note != "cp2" {
		t.Fatalf("checkpoints = %+v, %v", cps, err)
	}
	if last, err := s.LatestSyncCheckpoint(bg, "s1"); err != nil || last.Size != 3 || last.Note != "cp3" {
		t.Fatalf("latest = %+v, %v", last, err)
	}

	// A diverged stream takes no more writes, of any kind.
	if err := write(func(w store.SyncWriter) error { return w.MarkSyncDiverged(bg, "s1") }); err != nil {
		t.Fatal(err)
	}
	if err := write(func(w store.SyncWriter) error {
		return w.AppendSyncBatch(bg, att(batch(3, syncHash('c'), rec(3, 'd')), 3))
	}); !errors.Is(err, store.ErrSyncDiverged) {
		t.Fatalf("a batch to a diverged stream: %v", err)
	}
	if _, err := added(store.SyncCheckpoint{Stream: "s1", Size: 1, Root: syncHash('f'), Note: "x"}, 1); !errors.Is(err, store.ErrSyncDiverged) {
		t.Fatalf("a checkpoint to a diverged stream: %v", err)
	}
	if got, _ := s.SyncStream(bg, "s1"); !got.Diverged || got.HeadCount != 3 {
		t.Fatalf("diverged stream = %+v", got)
	}
}

// The ledger-key writes that the rules refuse before the unique indexes are reached, in the transaction that reads and
// row-locks the keys.
func TestLedgerKeyRefusalsInATransaction(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	key := func(id string, seed byte, nb time.Time) store.LedgerKey {
		return store.LedgerKey{KeyID: id, Origin: "log-a", Generation: int(seed), PublicKey: bytes.Repeat([]byte{seed}, 32), NotBefore: nb}
	}
	write := func(fn func(w store.LedgerKeyWriter) error) error {
		return s.Atomic(bg, func(tx store.Tx) error { return fn(tx.(store.LedgerKeyWriter)) })
	}
	if err := write(func(w store.LedgerKeyWriter) error { return w.AddLedgerKey(bg, key("k1", 1, readT0)) }); err != nil {
		t.Fatal(err)
	}
	// Rotation with nothing pending to supersede, and a supersede with no pending key, are refused by the shared rules.
	if err := write(func(w store.LedgerKeyWriter) error {
		return w.SupersedeLedgerKey(bg, key("k2", 2, readT0.Add(time.Hour)), readT0.Add(time.Minute))
	}); !errors.Is(err, store.ErrLedgerNoPending) {
		t.Fatalf("a supersede with no pending rotation: %v, want ErrLedgerNoPending", err)
	}
	if err := write(func(w store.LedgerKeyWriter) error {
		return w.RotateLedgerKey(bg, key("k1", 3, readT0.Add(time.Hour)), readT0.Add(time.Minute))
	}); !errors.Is(err, store.ErrLedgerKeyExists) {
		t.Fatalf("a rotation to a key id that exists: %v, want ErrLedgerKeyExists", err)
	}
	if err := write(func(w store.LedgerKeyWriter) error {
		return w.RotateLedgerKey(bg, key("k2", 2, readT0.Add(time.Hour)), readT0.Add(time.Minute))
	}); err != nil {
		t.Fatal(err)
	}
	// Superseding the pending rotation, and then the supersede's own key is the one in use.
	if err := write(func(w store.LedgerKeyWriter) error {
		return w.SupersedeLedgerKey(bg, key("k3", 3, readT0.Add(2*time.Minute)), readT0.Add(time.Minute))
	}); err != nil {
		t.Fatal(err)
	}
	ks, err := s.LedgerKeys(bg)
	if err != nil || len(ks) != 3 {
		t.Fatalf("keys = %+v, %v", ks, err)
	}
	var open []string
	for _, k := range ks {
		if k.NotAfter == nil {
			open = append(open, k.KeyID)
		}
	}
	if len(open) != 1 || open[0] != "k3" {
		t.Fatalf("open keys = %v, want k3 only", open)
	}
}
