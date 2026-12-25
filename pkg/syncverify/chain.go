package syncverify

import (
	"errors"
	"fmt"
	"maps"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
)

// Batch is the continuation a mirror request states (docs/sync.md, POST /v1/sync/records): the records, the position
// of the first and the hash of the record before it.
type Batch struct {
	From     int64            // the seq of Records[0]
	PrevHash string           // the hash of the record before From (Genesis for 0)
	Records  []map[string]any // each as canon.Parse gives it (numbers are json.Number), hash included
}

// HeldHash is what the receiver holds at a seq it already has: the record's hash and whether it holds one.
type HeldHash func(seq int64) (hash string, ok bool)

// Result is what a batch amounts to: how many of its records were already held, how many are new and the head the
// stream has once the new ones are stored. On a Failure it describes the longest valid prefix, which a stream with no
// binding may store; a checkpoint stream stores none of it.
type Result struct {
	Skipped  int
	Accepted int
	Head     Head
}

// VerifyBatch checks a continuation of a held stream from its held head, with no write: the first record that is
// wrong is the Failure, by index, with the verifier's reason.
//
//   - From above held.Count is a gap, and the sender rewinds.
//   - Records at a seq the receiver holds (an overlap) must be the held ones: a different prev_hash or hash is a
//     fork. heldHash answers for them (it may be nil when From is not below held.Count).
//   - A record that is not the next link of the chain from held (a wrong seq, a prev_hash that does not name the
//     record before, a hash that is not the record's) is chain-broken, with internal/evidence's own message.
//   - A record that is not canonical JSON, or that would not survive Postgres jsonb unchanged (evidence.CheckStorable,
//     the rule Seal applies), is invalid-record. That is everything the shared verifier checks of a record's content:
//     the kind-specific schema of the kinds a receiver knows is the receiver's, so a front and a cell that both run
//     this function agree on it, and neither refuses a record of a kind only the other knows.
//   - A record over lim.MaxRecordBytes canonical is invalid-record: a record that large cannot have been written by a
//     core, so it is refused, never truncated.
//
// The checks are in the order of the cost of finding them and each record is looked at once, so memory stays at one
// batch.
func VerifyBatch(held Head, b Batch, heldHash HeldHash, lim Limits) (Result, *Failure) {
	lim = lim.Defaulted()
	res := Result{Head: held}
	switch {
	case len(b.Records) == 0:
		return res, fail(0, -1, CodeInvalidRequest, false, "the batch holds no records")
	case len(b.Records) > lim.MaxRecords:
		return res, fail(0, -1, CodeInvalidRequest, false, "the batch holds %d records, the limit is %d", len(b.Records), lim.MaxRecords)
	case b.From < 0 || !IsHash(b.PrevHash):
		return res, fail(0, -1, CodeInvalidRequest, false, "from is a position from 0 and prev_hash a lowercase hex SHA-256")
	case held.Count < 0 || !IsHash(held.Hash) || (held.Count == 0) != (held.Hash == Genesis):
		return res, fail(0, -1, CodeStoreUnavailable, true, "the held head is not a head")
	case b.From > held.Count:
		return res, fail(0, b.From, CodeGap, false, "the batch starts at %d, the stream holds %d records", b.From, held.Count)
	}
	overlap := min(int64(len(b.Records)), held.Count-b.From)
	if overlap > 0 && heldHash == nil {
		return res, fail(0, b.From, CodeStoreUnavailable, true, "no held hashes to compare an overlap with")
	}
	// The record before From: what the continuation must name.
	want := Genesis
	switch {
	case b.From == held.Count:
		want = held.Hash
	case b.From > 0:
		h, ok := heldHash(b.From - 1)
		if !ok {
			return res, fail(0, b.From-1, CodeStoreUnavailable, true, "the stream does not hold record %d", b.From-1)
		}
		want = h
	}
	if b.PrevHash != want {
		return res, fail(0, b.From, CodeFork, false, "prev_hash is not the hash this stream holds before record %d", b.From)
	}
	v := evidence.Resume(evidence.Checkpoint{Count: b.From, Head: b.PrevHash})
	for i, r := range b.Records {
		seq := b.From + int64(i)
		if c, err := canon.Canonical(r); err != nil || len(c) > lim.MaxRecordBytes {
			return prefix(res, held, v, overlap, i), fail(i, seq, CodeInvalidRecord, false, "the record is not canonicalizable or is over %d bytes", lim.MaxRecordBytes)
		}
		if err := evidence.CheckStorable(r); err != nil {
			return prefix(res, held, v, overlap, i), fail(i, seq, CodeInvalidRecord, false, "the record would not survive Postgres jsonb unchanged")
		}
		if err := v.Add(r); err != nil {
			var bad *evidence.BadRecord
			if errors.As(err, &bad) {
				return prefix(res, held, v, overlap, i), fail(i, seq, CodeChainBroken, false, "%s", bad.Reason)
			}
			return prefix(res, held, v, overlap, i), fail(i, seq, CodeInvalidRecord, false, "%v", err)
		}
		if seq < held.Count {
			h, ok := heldHash(seq)
			if !ok {
				return prefix(res, held, v, overlap, i), fail(i, seq, CodeStoreUnavailable, true, "the stream does not hold record %d", seq)
			}
			if got, _ := r["hash"].(string); got != h {
				return prefix(res, held, v, overlap, i), fail(i, seq, CodeFork, false, "record %d differs from the one held", seq)
			}
		}
	}
	res.Skipped, res.Accepted = int(overlap), len(b.Records)-int(overlap)
	if at := v.Checkpoint(); at.Count > held.Count { // a batch that ends inside the overlap leaves the head where it was
		res.Head = Head{Count: at.Count, Hash: at.Head}
	}
	return res, nil
}

// prefix is the Result of the first i records of a batch that failed at record i.
func prefix(res Result, held Head, v *evidence.Verifier, overlap int64, i int) Result {
	res.Skipped = min(i, int(overlap))
	res.Accepted = max(0, i-int(overlap))
	if at := v.Checkpoint(); at.Count > held.Count {
		res.Head = Head{Count: at.Count, Hash: at.Head}
	}
	return res
}

// ParseRecord reads one mirrored record from its JSON as the chain reads it: numbers stay exact (json.Number), so the
// record hashes as it was sealed. It refuses a record over lim.MaxRecordBytes, which is not a record a core wrote.
//
// index is the record's position in its batch: a refusal names it, as ParseEntry's does.
func ParseRecord(index int, raw []byte, lim Limits) (map[string]any, *Failure) {
	lim = lim.Defaulted()
	if len(raw) > lim.MaxRecordBytes {
		return nil, fail(index, -1, CodeInvalidRecord, false, "the record is over %d bytes", lim.MaxRecordBytes)
	}
	v, err := canon.Parse(raw)
	if err != nil {
		return nil, fail(index, -1, CodeInvalidRecord, false, "the record is not JSON the chain can hold")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fail(index, -1, CodeInvalidRecord, false, "a record is a JSON object")
	}
	return m, nil
}

// RecordBytes returns the record's canonical JSON, its "hash" included: the line a packet's evidence/records.jsonl has for
// it. A dump made by PostgreSQL (record::text) holds the same values in another form. It is an error when the record has no
// hash, or when the hash does not match the rest of the record, as with a field that a sealed record does not have, such as
// "assurance" from the records route.
//
// record is what ParseRecord returns; a map decoded with float64 numbers can lose digits and is then refused. The map is
// not changed.
func RecordBytes(record map[string]any) ([]byte, error) {
	hash, ok := record["hash"].(string)
	if !ok || !IsHash(hash) {
		return nil, errors.New("syncverify: the record has no hash")
	}
	body := maps.Clone(record)
	delete(body, "hash")
	b, err := canon.Canonical(body)
	if err != nil {
		return nil, fmt.Errorf("syncverify: the record has no canonical form: %w", err)
	}
	if canon.SHA256Hex(b) != hash {
		return nil, errors.New("syncverify: the record's hash does not match the record")
	}
	return canon.Canonical(record)
}
