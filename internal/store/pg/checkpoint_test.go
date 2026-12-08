package pg

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/storetest"
)

// edKey is a throwaway Ed25519 key made by the test: a stand-in for the ledger log key.
type edKey struct {
	id, origin string
	priv       ed25519.PrivateKey
}

func newEd(t testing.TB, id, origin string) edKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return edKey{id: id, origin: origin, priv: priv}
}

func (k edKey) Origin() string { return k.origin }
func (k edKey) Sign(_ context.Context, msg []byte) (string, []byte, error) {
	return k.id, ed25519.Sign(k.priv, msg), nil
}
func (k edKey) verifier() CheckpointVerifier {
	pub := k.priv.Public().(ed25519.PublicKey)
	return CheckpointVerifier{KeyID: k.id, Origin: k.origin, Verify: func(m, s []byte) bool { return ed25519.Verify(pub, m, s) }}
}

// ecKey is a throwaway P-256 key: a stand-in for CLEARANCE_SIGNING_KEY_FILE's.
type ecKey struct {
	id  string
	key *ecdsa.PrivateKey
}

func newEC(t testing.TB, id string) ecKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return ecKey{id: id, key: k}
}

func (k ecKey) Origin() string { return k.id }
func (k ecKey) Sign(_ context.Context, msg []byte) (string, []byte, error) {
	d := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, d[:])
	return k.id, sig, err
}
func (k ecKey) verifier() CheckpointVerifier {
	return CheckpointVerifier{KeyID: k.id, Origin: k.id, Verify: func(m, s []byte) bool {
		d := sha256.Sum256(m)
		return ecdsa.VerifyASN1(&k.key.PublicKey, d[:], s)
	}}
}

func keysOf(vs ...CheckpointVerifier) func(context.Context) ([]CheckpointVerifier, error) {
	return func(context.Context) ([]CheckpointVerifier, error) { return vs, nil }
}

// openWith opens dsn with checkpoint keys and a counter of the chain rows the verification read.
func openWith(t *testing.T, dsn string, keys func(context.Context) ([]CheckpointVerifier, error)) (*Store, *int, error) {
	t.Helper()
	rows := new(int)
	s, err := Open(bg, dsn, Options{VerifyBatch: 3, CheckpointKeys: keys, rowRead: func() { *rows++ }})
	if err == nil {
		t.Cleanup(s.Close)
	}
	return s, rows, err
}

// chainOf makes a database holding n records and returns its dsn and each record's hash.
func chainOf(t *testing.T, n int) (string, []string) {
	t.Helper()
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, n)
	s.Close()
	return dsn, hashes(t, dsn)
}

func hashes(t *testing.T, dsn string) []string {
	t.Helper()
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	rows, err := conn.Query(bg, "SELECT hash FROM clearance_evidence ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		out = append(out, h)
	}
	return out
}

func sqlOn(t *testing.T, dsn, sql string, args ...any) {
	t.Helper()
	conn, err := pgx.Connect(bg, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(bg)
	if _, err := conn.Exec(bg, sql, args...); err != nil {
		t.Fatal(err)
	}
}

// checkpoint stores a checkpoint of the first count records, signed by sg, through a store opened for the purpose.
func checkpoint(t *testing.T, dsn string, hs []string, count int, sg CheckpointSigner) {
	t.Helper()
	s := open(t, dsn)
	defer s.Close()
	if err := s.WriteCheckpoint(bg, evidence.Checkpoint{Count: int64(count), Head: hs[count-1]}, sg); err != nil {
		t.Fatal(err)
	}
}

func TestAStartFromACheckpointReadsOnlyTheRecordsAfterIt(t *testing.T) {
	dsn, hs := chainOf(t, 10)
	k := newEd(t, "k1", "origin-a")
	checkpoint(t, dsn, hs, 6, k)

	s, rows, err := openWith(t, dsn, keysOf(k.verifier()))
	if err != nil {
		t.Fatal(err)
	}
	if *rows != 4 {
		t.Fatalf("read %d chain rows, want the 4 after the checkpoint", *rows)
	}
	if from := s.StartedFrom(); !from.FromCheckpoint || from.Count != 6 {
		t.Fatalf("StartedFrom = %+v", from)
	}
	if cp := s.committedHead(); cp.Count != 10 || cp.Head != hs[9] {
		t.Fatalf("head = %+v", cp)
	}
	// A start from a checkpoint writes none: only a pass over the whole chain does.
	if wrote, err := s.WriteStartCheckpoint(bg, k); wrote || err != nil {
		t.Fatalf("WriteStartCheckpoint after a checkpoint start = %v %v", wrote, err)
	}
	// A record changed after the checkpoint is still caught.
	s.Close()
	sqlOn(t, dsn, `UPDATE clearance_evidence SET record = jsonb_set(record, '{i}', '99') WHERE seq = 8`)
	_, _, err = openWith(t, dsn, keysOf(k.verifier()))
	var bad *evidence.BadRecord
	if !errors.As(err, &bad) || bad.Seq != 8 {
		t.Fatalf("Open = %v, want a broken chain at 8", err)
	}
}

func TestAFullVerificationWritesTheFirstCheckpointAndTheNextStartUsesIt(t *testing.T) {
	dsn, hs := chainOf(t, 7)
	k := ecKey{}
	k = newEC(t, "sigkey")
	s, rows, err := openWith(t, dsn, keysOf(k.verifier()))
	if err != nil {
		t.Fatal(err)
	}
	if *rows != 7 || s.StartedFrom().FromCheckpoint || s.StartedFrom().Why == "" {
		t.Fatalf("the first start: rows %d, %+v", *rows, s.StartedFrom())
	}
	if wrote, err := s.WriteStartCheckpoint(bg, k); !wrote || err != nil {
		t.Fatalf("WriteStartCheckpoint = %v %v", wrote, err)
	}
	s.Close()
	s2, rows, err := openWith(t, dsn, keysOf(k.verifier()))
	if err != nil {
		t.Fatal(err)
	}
	if *rows != 0 || s2.StartedFrom().Count != 7 {
		t.Fatalf("the second start read %d rows: %+v", *rows, s2.StartedFrom())
	}
	_ = hs
}

func TestATruncatedChainIsRefusedAtStart(t *testing.T) {
	dsn, hs := chainOf(t, 10)
	k := newEd(t, "k1", "origin-a")
	checkpoint(t, dsn, hs, 9, k)
	sqlOn(t, dsn, `DELETE FROM clearance_evidence WHERE seq >= 6`)
	_, _, err := openWith(t, dsn, keysOf(k.verifier()))
	if !errors.Is(err, ErrCheckpointChainShort) {
		t.Fatalf("Open = %v, want ErrCheckpointChainShort", err)
	}
	// Without the checkpoint the shorter chain is a valid chain: the checkpoint is what catches it.
	sqlOn(t, dsn, `DELETE FROM clearance_verified_checkpoints`)
	if _, _, err := openWith(t, dsn, keysOf(k.verifier())); err != nil {
		t.Fatalf("the truncated chain without a checkpoint: %v", err)
	}
}

func TestAChangedHeadRowIsRefusedAtStart(t *testing.T) {
	dsn, hs := chainOf(t, 10)
	k := newEd(t, "k1", "origin-a")
	checkpoint(t, dsn, hs, 6, k)
	sqlOn(t, dsn, `UPDATE clearance_evidence SET hash = repeat('0', 64) WHERE seq = 5`)
	_, _, err := openWith(t, dsn, keysOf(k.verifier()))
	if !errors.Is(err, ErrCheckpointHeadMismatch) {
		t.Fatalf("Open = %v, want ErrCheckpointHeadMismatch", err)
	}
}

func TestACheckpointThatDoesNotVerifyIsSkippedAndSaidSo(t *testing.T) {
	good, other := newEd(t, "k1", "origin-a"), newEd(t, "k2", "origin-a")
	t.Run("bad signature", func(t *testing.T) {
		dsn, hs := chainOf(t, 8)
		checkpoint(t, dsn, hs, 6, good)
		sqlOn(t, dsn, `UPDATE clearance_verified_checkpoints SET sig = decode(repeat('ab', 64), 'hex')`)
		s, rows, err := openWith(t, dsn, keysOf(good.verifier()))
		if err != nil {
			t.Fatal(err)
		}
		from := s.StartedFrom()
		if from.FromCheckpoint || *rows != 8 || len(from.Skipped) != 1 || from.Skipped[0] != "count=6 "+SkipBadSignature {
			t.Fatalf("rows %d, %+v", *rows, from)
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		dsn, hs := chainOf(t, 8)
		checkpoint(t, dsn, hs, 6, other)
		s, rows, err := openWith(t, dsn, keysOf(good.verifier()))
		if err != nil {
			t.Fatal(err)
		}
		from := s.StartedFrom()
		if from.FromCheckpoint || *rows != 8 || len(from.Skipped) != 1 || from.Skipped[0] != "count=6 "+SkipUnknownKey {
			t.Fatalf("rows %d, %+v", *rows, from)
		}
	})
	t.Run("a signature over another origin", func(t *testing.T) {
		dsn, hs := chainOf(t, 8)
		checkpoint(t, dsn, hs, 6, good)
		sqlOn(t, dsn, `UPDATE clearance_verified_checkpoints SET origin = 'origin-b'`)
		s, _, err := openWith(t, dsn, keysOf(good.verifier()))
		if err != nil || s.StartedFrom().FromCheckpoint || len(s.StartedFrom().Skipped) != 1 {
			t.Fatalf("%v %+v", err, s.StartedFrom())
		}
	})
	t.Run("a forged newer checkpoint does not hide an older good one", func(t *testing.T) {
		dsn, hs := chainOf(t, 8)
		checkpoint(t, dsn, hs, 4, good)
		checkpoint(t, dsn, hs, 7, other)
		s, rows, err := openWith(t, dsn, keysOf(good.verifier()))
		if err != nil {
			t.Fatal(err)
		}
		if from := s.StartedFrom(); !from.FromCheckpoint || from.Count != 4 || len(from.Skipped) != 1 || *rows != 4 {
			t.Fatalf("rows %d, %+v", *rows, from)
		}
	})
}

// A rewrite of the chain from record k with every hash recomputed is a valid chain: only a checkpoint past k refuses it.
func TestAConsistentRewriteFromRecordKIsRefusedWhenACheckpointPassesIt(t *testing.T) {
	const n, k = 10, 5
	dsn, hs := chainOf(t, n)
	key := newEd(t, "k1", "origin-a")
	checkpoint(t, dsn, hs, 8, key)

	// The rewritten chain: the same first k records, then different ones, every hash recomputed.
	other := newDB(t)
	s := open(t, other)
	appendN(t, s, k)
	for i := k; i < n; i++ {
		if err := s.Atomic(bg, func(tx store.Tx) error {
			_, err := tx.Append(bg, store.Event{"tool": "t", "i": 1000 + i, "f": 0.5}, storetest.Writer)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	if got := hashes(t, other); got[k-1] != hs[k-1] || got[k] == hs[k] {
		t.Fatal("the rewrite is not a rewrite from record k")
	}
	src, err := pgx.Connect(bg, other)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close(bg)
	sqlOn(t, dsn, `DELETE FROM clearance_evidence WHERE seq >= $1`, k)
	rows, err := src.Query(bg, `SELECT seq, hash, prev_hash, record::text FROM clearance_evidence WHERE seq >= $1 ORDER BY seq`, k)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		seq             int64
		hash, prev, rec string
	}
	var rw []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.seq, &r.hash, &r.prev, &r.rec); err != nil {
			t.Fatal(err)
		}
		rw = append(rw, r)
	}
	rows.Close()
	for _, r := range rw {
		sqlOn(t, dsn, `INSERT INTO clearance_evidence (seq, hash, prev_hash, record) VALUES ($1, $2, $3, $4)`, r.seq, r.hash, r.prev, r.rec)
	}

	_, _, err = openWith(t, dsn, keysOf(key.verifier()))
	if !errors.Is(err, ErrCheckpointHeadMismatch) {
		t.Fatalf("Open = %v, want ErrCheckpointHeadMismatch", err)
	}
	// The same chain, from genesis alone, is valid: that is what the checkpoint adds.
	r, err := OpenReader(bg, dsn, Options{VerifyBatch: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if cp, err := r.Verify(bg, nil); err != nil || cp.Count != n {
		t.Fatalf("the rewritten chain does not verify from genesis: %+v %v", cp, err)
	}
}

func TestNoKeyMeansGenesisAndSaysWhy(t *testing.T) {
	dsn, _ := chainOf(t, 3)
	s, rows, err := openWith(t, dsn, nil)
	if err != nil || *rows != 3 || s.StartedFrom().Why == "" {
		t.Fatalf("%v rows %d %+v", err, *rows, s.StartedFrom())
	}
}

// The checkpoint table is no part of the chain: the chain verifies the same with it, and the reader never reads it.
func TestTheCheckpointTableIsNotPartOfTheChain(t *testing.T) {
	dsn, hs := chainOf(t, 5)
	checkpoint(t, dsn, hs, 5, newEd(t, "k1", "o"))
	r, err := OpenReader(bg, dsn, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if cp, err := r.Verify(bg, nil); err != nil || cp.Count != 5 {
		t.Fatalf("%+v %v", cp, err)
	}
}

// Migrations 5 and 6 are expand migrations: the release before runs on the schema they leave, with a checkpoint and a
// chain-suspect marker in it (CF-7). That release does not read the marker, so it starts writable: a rollback forgets the
// finding until the new release starts again.
func TestThePreviousReleaseRunsOnTheSchemaOfMigrationsFiveAndSix(t *testing.T) {
	dsn := newDB(t)
	cand, err := openAt(t, dsn, "0.65.0", migrations...)
	if err != nil {
		t.Fatal(err)
	}
	appendN(t, cand, 4)
	k := newEd(t, "k1", "o") // one key: it signs the checkpoint and verifies it on the last start
	if err := cand.WriteCheckpoint(bg, evidence.Checkpoint{Count: 4, Head: cand.committedHead().Head}, k); err != nil {
		t.Fatal(err)
	}
	cand.EnterChainSuspect(&evidence.BadRecord{Seq: 1, Reason: "a test finding"})
	cand.Close()
	back, err := openAt(t, dsn, "0.64.0", migrations[:4]...)
	if err != nil {
		t.Fatalf("rollback to the release before: %v", err)
	}
	appendN(t, back, 2)
	if cp, err := back.Verify(bg, nil); err != nil || cp.Count != 6 {
		t.Fatalf("after the rollback and a write: %+v %v", cp, err)
	}
	back.Close()
	// Back on the new release: the old checkpoint (count 4) is a prefix of the chain, and the start reads the 2 after it.
	s, rows, err := openWith(t, dsn, keysOf(k.verifier()))
	if err != nil {
		t.Fatal(err)
	}
	if from := s.StartedFrom(); !from.FromCheckpoint || from.Count != 4 || len(from.Skipped) != 0 || *rows != 2 {
		t.Fatalf("the start did not resume from the count-4 checkpoint over the 2 new records: rows %d, %+v", *rows, from)
	}
	if sp := s.ChainSuspect(); sp == nil || sp.Seq != 1 {
		t.Fatalf("the new release did not start in chain-suspect from the marker the rollback left: %+v", sp)
	}
}

// A second checkpoint at a count that already has a row is not stored, and says so: after a key rotation the old row at the
// count is one the core cannot verify, and the start from genesis writes a checkpoint at that same count.
func TestACheckpointAtACountThatHasARowIsNotReplacedAndSaysSo(t *testing.T) {
	dsn, hs := chainOf(t, 5)
	old, rotated := newEd(t, "k-old", "o"), newEd(t, "k-new", "o")
	checkpoint(t, dsn, hs, 5, old)
	s, rows, err := openWith(t, dsn, keysOf(rotated.verifier()))
	if err != nil {
		t.Fatal(err)
	}
	if from := s.StartedFrom(); from.FromCheckpoint || *rows != 5 || len(from.Skipped) != 1 || from.Skipped[0] != "count=5 "+SkipUnknownKey {
		t.Fatalf("rows %d, %+v", *rows, from)
	}
	wrote, err := s.WriteStartCheckpoint(bg, rotated)
	if wrote || !errors.Is(err, ErrCheckpointExists) {
		t.Fatalf("WriteStartCheckpoint = %v %v, want false and ErrCheckpointExists", wrote, err)
	}
	if err := s.WriteCheckpoint(bg, evidence.Checkpoint{Count: 5, Head: hs[4]}, rotated); !errors.Is(err, ErrCheckpointExists) {
		t.Fatalf("WriteCheckpoint = %v, want ErrCheckpointExists", err)
	}
	// The row is the old one, untouched.
	var key string
	conn, cerr := pgx.Connect(bg, dsn)
	if cerr != nil {
		t.Fatal(cerr)
	}
	defer conn.Close(bg)
	if err := conn.QueryRow(bg, `SELECT key_id FROM clearance_verified_checkpoints WHERE count = 5`).Scan(&key); err != nil || key != "k-old" {
		t.Fatalf("the stored row: %q %v", key, err)
	}
	// Once the chain grows, the next full verification stores a checkpoint at the higher count and the start uses it.
	appendN(t, s, 2)
	s.Close()
	s2, _, err := openWith(t, dsn, keysOf(rotated.verifier()))
	if err != nil {
		t.Fatal(err)
	}
	if wrote, err := s2.WriteStartCheckpoint(bg, rotated); !wrote || err != nil {
		t.Fatalf("WriteStartCheckpoint on the longer chain = %v %v", wrote, err)
	}
	s2.Close()
	s3, rows, err := openWith(t, dsn, keysOf(rotated.verifier()))
	if err != nil || !s3.StartedFrom().FromCheckpoint || s3.StartedFrom().Count != 7 || *rows != 0 {
		t.Fatalf("rows %d, %+v, %v", *rows, s3.StartedFrom(), err)
	}
}

// A row whose time is infinity cannot scan into a time.Time: it is skipped as malformed, as any other bad row, not a
// failure to start.
func TestACheckpointWithAnInfiniteTimeIsSkippedAsMalformed(t *testing.T) {
	for _, at := range []string{"infinity", "-infinity"} {
		t.Run(at, func(t *testing.T) {
			dsn, hs := chainOf(t, 8)
			k := newEd(t, "k1", "o")
			checkpoint(t, dsn, hs, 4, k)
			checkpoint(t, dsn, hs, 6, k)
			sqlOn(t, dsn, `UPDATE clearance_verified_checkpoints SET at = $1::timestamptz WHERE count = 6`, at)
			s, rows, err := openWith(t, dsn, keysOf(k.verifier()))
			if err != nil {
				t.Fatalf("Open = %v, want the row skipped", err)
			}
			from := s.StartedFrom()
			if !from.FromCheckpoint || from.Count != 4 || *rows != 4 || len(from.Skipped) != 1 || from.Skipped[0] != "count=6 "+SkipMalformed {
				t.Fatalf("rows %d, %+v", *rows, from)
			}
		})
	}
}

type vector struct {
	Count      int64  `json:"count"`
	Head       string `json:"head"`
	Origin     string `json:"origin"`
	MessageHex string `json:"message_hex"`
	Ed25519    struct {
		SeedHex   string `json:"seed_hex"`
		PublicHex string `json:"public_hex"`
		SigHex    string `json:"sig_hex"`
	} `json:"ed25519"`
}

// The encoding test vector pins the signed bytes, and (Ed25519 being deterministic) the signature of a throwaway test
// seed. An implementation in another language checks itself against the same file.
func TestTheCheckpointEncodingMatchesTheTestVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/checkpoint-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	msg, err := CheckpointMessage(v.Count, v.Head, v.Origin)
	if err != nil {
		t.Fatal(err)
	}
	want := CheckpointMagic + "\n" + v.Origin + "\n" + fmt.Sprint(v.Count) + "\n" + v.Head + "\n"
	if string(msg) != want || hex.EncodeToString(msg) != v.MessageHex {
		t.Fatalf("message %q (%x), vector %s", msg, msg, v.MessageHex)
	}
	seed, _ := hex.DecodeString(v.Ed25519.SeedHex)
	priv := ed25519.NewKeyFromSeed(seed)
	if hex.EncodeToString(priv.Public().(ed25519.PublicKey)) != v.Ed25519.PublicHex {
		t.Fatal("public key")
	}
	if got := hex.EncodeToString(ed25519.Sign(priv, msg)); got != v.Ed25519.SigHex {
		t.Fatalf("signature %s, vector %s", got, v.Ed25519.SigHex)
	}
}

func TestTheCheckpointEncodingRefusesWhatItCannotCarry(t *testing.T) {
	head := string(bytes.Repeat([]byte("a"), 64))
	for name, c := range map[string]struct {
		count        int64
		head, origin string
	}{
		"zero count":     {0, head, "o"},
		"empty origin":   {1, head, ""},
		"newline origin": {1, head, "o\n9\n" + head},
		"short head":     {1, "abc", "o"},
		"uppercase head": {1, string(bytes.Repeat([]byte("A"), 64)), "o"},
		"negative count": {-3, head, "o"},
	} {
		if _, err := CheckpointMessage(c.count, c.head, c.origin); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
