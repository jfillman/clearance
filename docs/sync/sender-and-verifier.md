---
summary: "The sender that mirrors a core's evidence chain to a receiver, and the exported verifier, pkg/syncverify."
brief: >-
  The sending side of the sync protocol, which mirrors this core's sealed evidence chain to a receiver you name, and
  the verifier library pkg/syncverify, which the receiver, the sender and anything in front of a receiver import so
  that they check the same rules.
audience: [author, audit]
depth: 3
component: evidence
---

# The sync protocol: the sender and the verifier

## The sender

A core sends its own chain with `CLEARANCE_SYNC_SEND=true` (chart `sync.send.enabled`; settings in
[core.md](../core/ledger-keys.md#the-sync-sender-c-26)). It is off by default, and a `CLEARANCE_SYNC_SEND_*` setting with it off is an
error, not a no-op. The package is `internal/syncsend`; it reads the chain, never writes it, and runs in its own goroutine,
so it can neither slow nor block a decision or a record write.

**What it sends, and in what order.** It asks the receiver where it is (`GET /v1/sync/streams/{id}`), checks that head
against its own chain (a receiver that holds more records than this chain does, or a hash at its head that this chain does
not have, is a fork: the sender stops and sends nothing), then sends batches from the receiver's head with
`POST /v1/sync/records`. If the receiver cannot be asked at start, it resumes from a cursor it kept
(`CLEARANCE_SYNC_SEND_CURSOR_FILE`), if any; the receiver's own answer always wins. The cursor is a hint, and **only a stream
with no binding sends from it** (the receiver skips a replayed overlap). A `checkpoint` stream never sends a batch that may
start behind the receiver's held head: it waits, with back-off and any `Retry-After`, for a successful stream read to
confirm the head. The receiver therefore never sees an overlapping checkpoint-bound batch from this sender, and the rule it
applies stays the one of [the records route](routes.md#post-v1syncrecords): for a batch ending at `N`, `root(N)` is the root of the stream's first `N` records once the
batch is applied (the held prefix plus the batch's new records), and the proof is checked from `N` to the signed `M`. For a stream with no binding it then
sends the ledger's latest checkpoint alone (`POST /v1/sync/checkpoints`) when it covers records the receiver holds.

**A lost answer.** If a records request fails at the transport level, or is answered `408` or `5xx`, the batch may have been
committed. The sender forgets its head and reads the receiver's again before it sends anything, so it never resends from the
old head. A head the receiver reports is taken only after its hash is checked against this chain; a partial result is taken
only for a stream with no binding (a `checkpoint` batch is all or nothing, and a partial answer to one is not trusted).
`CLEARANCE_SYNC_SEND_MAX_RECORD_BYTES` (default and ceiling 256 KiB) is the largest record the sender sends; a record above it
stops the sender with that reason.

**Batches** are bounded by count (`MAX_RECORDS`, default 500, at most 2000) and by encoded bytes (`MAX_BODY`, default
4 MiB, at most 16 MiB), with room kept for the checkpoint and proof. A `413` halves the batch and sends it again (and takes
the receiver's `max_body` as the new limit); a `413` on a single record stops the sender, since halving cannot mend it.
After a success the batch grows back toward the configured size.

**A `checkpoint` stream.** Every batch carries the ledger's latest signed checkpoint `M` and the consistency proof from the
batch's end `N` to `M`, from `Log.ConsistencyTo(N)`. A batch ends at `N <= M`, so a backlog of 30 days drains in bounded
batches against one checkpoint, each below `M` with a proof, and the last ends at `M`. Records past `M` wait: the sender
reports `waiting-for-checkpoint` until the ledger signs a checkpoint over them. The sender never sends a record the local
chain does not hold, and never a size past its own chain.

**The self-check.** Before a batch leaves, the sender runs the receiver's own checks from `pkg/syncverify` on it:
`ParseRecord` and `VerifyBatch` from the head it believes the receiver holds, and, for a checkpoint stream, `VerifyBinding`
over a Merkle accumulator it keeps (built from the chain's hashes at start, extended with each acknowledged batch). A batch
that fails its own check is not sent, and the sender stops with that code: it is a fault in this core's chain or ledger, and
a retry cannot mend it.

**Answers.**

| Answer | The sender |
| --- | --- |
| `200`, head equal to what was sent | Moves on; `attested_count` is reported |
| `200` with `stopped` (no binding) | Keeps the prefix; retries a `retryable` stop, stops on the rest |
| `429`, `503` | Waits `Retry-After` (at most an hour), else `1s * 2^(n-1)` up to `MAX_BACKOFF`; nothing was stored |
| `409 gap` | Rewinds to the `head` in the body, after the same check against its chain as at start (three in a row is a failure) |
| `413` | Halves the batch |
| network error, `408`, `401`, other `5xx` | Backs off and tries again (the token is read again on every request) |
| any other refusal (`fork`, `bad-proof`, `chain-broken`, `unknown-stream`, `403`, ...) | **Stops**, reports the code, and sends nothing more until the core restarts |

**Authentication.** A bearer token read from `CLEARANCE_SYNC_SEND_TOKEN_FILE` on every request: in the chart a projected
ServiceAccount token whose audience is the receiver's (`sync.send.audience`), which the kubelet renews. The sender follows
no redirect, sends the token only to an https URL (or a loopback address), and never logs, stores or reports it. The
receiver's side of that (its verifier of the token) is workload authentication in `jwks` mode; the sender sends the token and nothing else.

**Reporting.** `GET /readyz` carries a `sync` object (core.md): state, the chain's size, the receiver's, the attested
count, the lag in records and seconds, counters of batches, records, throttles, halvings, retries and refusals, the time of
the last success and the last error, in words that name no token, URL or record content. It never makes the core unready.

**Not built.** The counters are in `/readyz` only: the core has no `/metrics` listener, and an exception or an
observation-health record on a refusal is not raised yet. A stream that starts at an anchor (a trimmed or restored chain)
needs the frontier of the anchor and is not sent: the sender always starts a stream from the genesis record.

## The verifier: `pkg/syncverify`

The checks above are one Go package, `github.com/jfillman/clearance/pkg/syncverify`, **exported** (not `internal/`)
because a program in another module imports the core by tag and Go refuses an `internal/` path across modules. It touches
no store, network or clock; every function answers from its arguments, and a refusal is a `*Failure` with a code from the
vocabulary, the index and sequence, a reason and whether a retry could succeed.

| Function | What it does |
| --- | --- |
| `VerifyBatch(held, batch, heldHash, limits)` | Hash-chain continuity from a held head: gap, fork (overlap compared with the held hashes), wrong `seq`, wrong `prev_hash`, altered record, oversize record. Reports the longest valid prefix |
| `Frontier`, `Accumulator`, `Root`, `FrontierOf` | RFC 6962 root recomputation from held record hashes plus an anchor frontier; O(log n) memory |
| `VerifyConsistency(n, m, rootN, rootM, proof)` | Consistency-proof verification from `n` to `m`; wrong sizes are `ErrBadSizes`, a proof that does not link is `ErrBadProof` |
| `VerifyBinding(acc, newHashes, checkpoint, proof)` | The checkpoint binding: root(N) over the held tree plus the batch, linked to the signed root(M) |
| `VerifyCheckpointNote(note, origin, vkeys, limits)` | Signed-note checkpoint verification against the stream's registered keys and origin |
| `CheckAgainstHeld`, `CheckMonotonic` | A checkpoint held to the head, the anchor and the last accepted one |
| `CheckEntry(index, entry, limits)` | An entries-route entry: key, kind, time, size and the exact `audit.event` shape |
| `ParseEntry(index, raw, limits)` | One item of an entries batch decoded on its own: a null, a non-object or an unknown field is `invalid-entry` at its index, then `CheckEntry` |
| `ParseRecord(index, raw, limits)` | One mirrored record, at its position in the batch, read as the chain reads it (exact numbers), size-capped; a refusal names the index |

**The Merkle and signed-note dependencies.** None is new. The tree is
[`github.com/transparency-dev/merkle`](https://github.com/transparency-dev/merkle) v0.0.2 (`rfc6962` hashing, `compact`
ranges, `proof` verification), the module the ledger (`internal/ledger`) and `clearance verify` already import. The signed
note is `golang.org/x/mod/sumdb/note` with `github.com/transparency-dev/formats/log` (the C2SP tlog-checkpoint text), also
the ledger's. The leaf of the tree is the RFC 6962 leaf hash of the record's 32-byte hash, exactly as the ledger builds it,
so a root computed here equals the root of a checkpoint the ledger signed. The `go.mod` and `go.sum` change is empty.

**Producing proofs (the sender).** Verification is here; producing a consistency proof is the sender's. The ledger
holds a Tessera tile reader and builds inclusion proofs with Tessera's `client.ProofBuilder`, which also has
`ConsistencyProof(smaller, larger)`. The sender added the method that asks for it: `Log.ConsistencyTo(n)` returns the proof from
`n` to the latest signed checkpoint, with that checkpoint (`ledger.Consistency`). The root of the tree at the batch end is
what `VerifyBinding` recomputes from the record hashes, as the receiver does.
