# The sync protocol (C-23)

A Clearance core can hold records that someone else wrote. This page is the wire contract of that, and the library that
checks it. Three generic ideas, each off by default and each useful to a self-hosted install on its own:

1. A **registered appender**: a named, authenticated caller that records batches of claimed events, with idempotency keys.
   It uses `POST /v1/sync/entries`.
2. A **mirrored stream**: a verified, verbatim copy of another Clearance chain, kept beside the instance's own chain. It
   uses `POST /v1/sync/records` and `POST /v1/sync/checkpoints`.
3. A **receive** setting (`sync.receive.enabled`) that turns the two on.

A central collector for several self-hosted installs is a legitimate use of all three. The receiving routes are not built
by this package (they are C-24 and C-25); the sending client is C-26, [below](#the-sender). C-23 is the protocol, the schemas and
the exported verifier that the receiver, the sender and anything in front of a receiver import, so that they cannot
disagree about what a valid batch is.

The schemas are in [`contract/sync.schema.json`](https://github.com/jfillman/clearance/blob/main/contract/sync.schema.json)
(`clearance.sync/v1`): one document, one definition per message. Every JSON example below is checked against its
definition by a test (`contract/sync_test.go`), and the fixture set in `contract/testdata/sync-fixtures.json` holds the
valid and the refused shapes of each.

## Two routes, one layer

| Route | Who calls it | Who owns the sequence |
| --- | --- | --- |
| `POST /v1/sync/entries` | A registered appender sending events *about* an instance | The receiver: each entry becomes a record in the receiver's own chain, sealed there |
| `POST /v1/sync/records`, `POST /v1/sync/checkpoints` | The sender of a chain, or a front acting for it | The sender: the receiver stores the sender's sealed records byte for byte and never renumbers them |

They share authentication, limits, back-pressure, the error body, the acknowledgement vocabulary and this verifier. They
are two routes because they differ in the one thing a route's contract is about: who owns the sequence. One route with a
flag would let a bug or a hostile caller turn "append my claim" into "append a record that claims to be the other chain",
or the reverse. A caller registered for one route is refused on the other (`403`).

**Conventions.** JSON over HTTPS on the core's listener, `Content-Type: application/json` (`415` otherwise), strict
decoding (an unknown field of a request envelope is refused), UTF-8, no NUL. Every response is JSON with `Cache-Control:
no-store`. Times are RFC 3339 UTC. Hashes are lowercase hex SHA-256, as the evidence chain writes them.

**Every route requires an authenticated caller, in every mode.** There is no public default and no empty list that means
open: a receiver refuses to start with `sync.receive.enabled` unless an appender, a registered stream or an admin principal
is configured. Authentication is the core's existing workload authentication (an audience-bound, expiring token); the
protocol adds no token format and no shared secret. Authorization is by registry: the caller's principal must match the
registered provider's globs (entries) or the stream's registered principals (records, checkpoints and the stream reads).

## `POST /v1/sync/entries`

Request:

<!-- schema:entriesRequest -->
```json
{
  "provider": "control-plane",
  "entries": [
    {
      "key": "site-1/204",
      "kind": "audit.event",
      "ts": "2026-11-29T10:00:00Z",
      "record": {
        "action": "key.rotated",
        "actor": {"type": "workload", "id": "outbox-drain"},
        "target": {"type": "key", "id": "signing-1"},
        "before_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "after_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "result": "ok",
        "detail": {"reason": "scheduled"},
        "occurred_at": "2026-11-29T09:59:58Z"
      }
    }
  ]
}
```

- **`provider`** names a registered provider (`CLEARANCE_PROVIDERS`), which must list `sync.entries` among its routes and
  `audit.event` among its `kinds`. The caller's principal must match the provider's globs.
- **`key`** is opaque to the receiver: 1 to 200 printable ASCII characters, no whitespace. It becomes the record's
  `source.event_id`, and the provider's name becomes `source.name`, so the existing de-duplication (O-1: provider, kind,
  `source.name`, `source.event_id`) is the idempotency check, unchanged. A key is unique per (provider, kind) inside one
  instance and is never expired: it lives as long as the record it names, because the chain is the index.
- **`kind`** is `audit.event`, and only that (below). Any other kind is `kind-not-allowed`: the route cannot be used to
  write a decision, a clearance, an exception or an observation.
- **`record`** holds the kind's fields. Everything in it is **claimed**: the receiver did not observe it. Only `provider`
  and the receive `ts` are verified, as for any provider record. The entry's `ts` is the sender's time, kept as a claimed
  field, never as the record's `ts`.

Response `200`:

<!-- schema:entriesResponse -->
```json
{
  "acked": 2,
  "entries": [
    {"index": 0, "seq": 1204, "hash": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "duplicate": false},
    {"index": 1, "seq": 1190, "hash": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "duplicate": true}
  ],
  "stopped": null,
  "head": {"seq": 1204, "hash": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
  "assurance": "recorded-not-checkpointed"
}
```

### What `acked` means

`acked` is how many entries **from the front** are now **durable and idempotent**: committed in the receiver's database
(the transaction returned), so a restart, a failover or a replay cannot lose or double them. `entries` lists those `acked`
entries only, in order, each with the chain `seq` and `hash` it has, or had: `duplicate: true` means the key was already
held and the existing record is returned, exactly as `POST /v1/records` does today.

What `acked` does **not** mean: that the ledger has the record's hash, or that a witness has countersigned it. The ledger
adds the hash on its own loop within about a second, and a checkpoint covers it within the configured interval plus
witness time. `assurance` is the state of the *last* acked entry at ack time (`recorded-not-checkpointed`); a sender that
needs the later state reads it from the record routes, where `assurance` is served beside each record. There is no "wait
until checkpointed" parameter: a request must not hold a writer slot for a witness's latency.

### A batch never skips

The receiver validates the whole batch first (shape, sizes, key format, kind, provider, duplicate keys inside the batch),
with no writes, then appends the longest valid prefix **in one transaction**, so the answer is all-or-nothing for the
prefix it names. A commit failure acks nothing and answers `503`. Entries are appended in request order, and the receiver
never skips an entry to store a later one.

`stopped` is `null` when every entry was acked. Otherwise it names the first entry that was not, and nothing after it was
stored:

<!-- schema:entriesResponse -->
```json
{
  "acked": 0,
  "entries": [],
  "stopped": {"index": 0, "code": "key-reused", "retryable": false, "message": "the key is held for a different record"},
  "head": {"seq": 1204, "hash": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
  "assurance": "checkpointed"
}
```

An entry that is `retryable: false` blocks the sender's queue behind it. What to do about it is the sender's policy (park
it after a bounded number of tries, record that, continue); the receiver's part is that the answer is precise, stable and
names the entry. The receiver stays strict and never skips.

**Entries are decoded one at a time.** The envelope (`provider`, `entries`) is decoded strictly: a malformed envelope, an
unknown envelope field, or an empty or over-long `entries` is a batch-level `400`. Each entry is then decoded and checked
separately, so an entry with an unknown field, a wrong type or a bad shape is an entry-level `invalid-entry` with a
`stopped` index: the entries before it are acked, and the sender can park exactly that entry. An unknown field never
becomes a batch-wide `400`.

**Ordering and resumability.** Entries are appended in request order, batches in arrival order. The receiver has no
cross-batch order to enforce: keys are opaque, and a sender with several replicas serialises per destination. The sender
resumes by resending from its first unacked entry; duplicates cost one index read each and change nothing.

### The `audit.event` kind

A generic event about the instance, recorded by a registered provider: a person was added, a key policy drifted, a thing
was provisioned. All fields are claimed.

| Field | Meaning |
| --- | --- |
| `action` | Required. A dotted lowercase name, at most 128 characters (`key.rotated`) |
| `actor` | Required. `{type, id}`: two short non-empty strings (at most 128 characters) |
| `target` | `{type, id}`, as `actor` |
| `before_sha256`, `after_sha256` | The hash of the thing before and after, never the thing: lowercase hex SHA-256 |
| `result` | Required. `ok`, `refused` or `failed` |
| `detail` | A flat map of at most 16 short strings (keys lowercase, values at most 512 bytes) |
| `occurred_at` | When it happened, RFC 3339 UTC. Claimed |

<!-- schema:auditEvent -->
```json
{
  "action": "policy.drifted",
  "actor": {"type": "workload", "id": "outbox-drain"},
  "target": {"type": "policy", "id": "key-policy-1"},
  "before_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "after_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "result": "failed",
  "detail": {"reason": "drift"}
}
```

An entry is checked by `syncverify.CheckEntry` against exactly this table. In the chain the fields are carried in one
claimed object, `audit`, on a record whose `tool` is `audit.event`, with `source` `{name, event_id}` from the provider and
the key. They are in one object because `action`, `actor` and `target` are already other kinds' top-level fields, with
other types, in the evidence schema. The record is `clearance.evidence/v1` (it adds a field, not a version), the chain
verifies across it as across any record, and the evidence schema's `audit` property is held equal to the sync schema's
definition by a test. The kind carries no coverage, tier, decision or rule: it is evidence that a provider said something,
never that Clearance decided anything. This package registers the kind and its shape; the entries route that accepts it
is C-24, and `POST /v1/records` does not accept it in this release.

## `POST /v1/sync/records`

Request:

<!-- schema:recordsRequest -->
```json
{
  "stream": "site-a",
  "from": 5000,
  "prev_hash": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
  "records": [
    {
      "seq": 5000,
      "prev_hash": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      "hash": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      "tool": "session.open"
    }
  ],
  "checkpoint": {
    "note": "example-log\n5001\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n— example-log AAAAAAAA\n",
    "consistency_proof": ["0000000000000000000000000000000000000000000000000000000000000001"]
  }
}
```

- A **stream** is a registered mirror of one other chain. The id is a short opaque token the stream was registered with.
  A stream no one registered cannot be created by a first write (`404 unknown-stream`).
- **`records`** are the sender's stored records: canonical JSON as `evidence.Seal` produced them (`hash` included), in
  `seq` order starting at `from`. The receiver stores their canonical bytes **verbatim**; a mirrored record is not
  appended to the receiver's chain (it cannot be: its hash covers its own `seq` and `prev_hash`).
- **`from`** and **`prev_hash`** state the continuation point, so a mismatch is caught before any record is read.
- **`checkpoint`** is required for a stream registered with `binding: checkpoint` (below).

The receiver holds, per stream, a head `(count, hash)`. Verification before any write uses the chain verifier
(`evidence.Resume(head)` and `Add`) from that head, so a gap, a changed link or an altered body is found at the first bad
record, by index, with the verifier's own reason.

Response `200`:

<!-- schema:recordsResponse -->
```json
{
  "stream": "site-a",
  "accepted": 120,
  "skipped": 30,
  "head": {"count": 5120, "hash": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
  "attested_count": 5000,
  "stopped": null
}
```

- **`accepted`** is the number of **new** records now durable in the stream. **`skipped`** is the number already held with
  an identical hash (a resend). **`head`** is the stream's head after the call; the highest accepted sequence is
  `head.count - 1`. The hash lets the sender check it against its own chain.
- **`attested_count`** is how many leading records a verified checkpoint of the sender's covers; the rest are held but
  unattested.
- **Overlap.** `from` may be below the held count: records `from .. count-1` must equal the held ones byte for byte
  (checked by hash, then by canonical bytes) and are counted in `skipped`.
- **Fork.** A different hash, or a `prev_hash` that is not the held hash, at a held position is a **fork**: `409 fork`,
  nothing stored, and the receiver records the refusal.
- **Gap.** `from` above the held count is `409 gap` with the held `head`, so the sender rewinds. The receiver never stores
  a record it cannot link.

**Ordering and resumability by sequence.** The chain gives the order. A sender resumes from `head.count` (it asks, or
learns it from any response), may resend any overlap, and may pipeline batches only if each starts where the previous one
ended; the receiver serialises per stream and answers a batch that arrives out of order with `gap`.

### Binding a continuation to its sender

A hash chain alone cannot say whose chain a continuation is. Two chains that share a restored head and then diverge both
pass the chain verifier on the other's stream: the wrong one would be committed and the right one would then look like a
fork. So a stream is registered with a **binding**:

- **`checkpoint`** (the default for anything that needs attestation). Every batch carries a sender-signed checkpoint `M` (a
  signed note, verified against the stream's registered keys and origin) and an **RFC 6962 consistency proof** from the
  batch's end size `N` to `M`. A batch may end at any `N <= M` with `N - from` within the batch limit, so a backlog whose
  first signed checkpoint is far beyond the batch limit still drains in bounded batches, each against the same (or a
  later) signed checkpoint. Before anything is committed the receiver verifies the batch's records, computes `root(N)` over
  the held hashes plus the batch's (with the stream's frontier when it is anchored), and verifies that the proof links
  `root(N)` to the signed `root(M)`. A continuation from another chain cannot link to a root this stream's key signed, so
  it is refused before it is stored, never stored and later misreported as a fork. The batch is **all-or-nothing**: a
  record that fails, a root that does not link or a bad proof stores nothing and names the bad index (a proof failure is
  `bad-proof`). The records up to `N` are attested by the proof (the signed tree contains them as a prefix), so
  `attested_count` becomes `N`. This is a per-batch sender signature plus a proof, not a per-record signature: the chain is
  unchanged.
- **`none`**, for a sender with no ledger. Records are held on the strength of the authenticated principal, the registered
  anchor and the chain, and are `received`, never `attested`. The receiver says plainly that it cannot tell a wrong
  continuation from the right one until a checkpoint arrives. If a later signed checkpoint's root does not match the held
  hashes, the stream is marked `diverged`, stops accepting writes and records one refusal; nothing is deleted.

For a stream with no binding the longest valid prefix is committed and `stopped` names the first bad record:

<!-- schema:recordsResponse -->
```json
{
  "stream": "lab",
  "accepted": 3,
  "skipped": 0,
  "head": {"count": 3, "hash": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
  "attested_count": 0,
  "stopped": {"index": 3, "seq": 3, "code": "chain-broken", "message": "hash does not match the record", "retryable": false}
}
```

### The anchor and its frontier

A stream may start at an **anchor**: a held head `(count, hash)` for a sender that began syncing from a trimmed or restored
chain. An anchor with `count > 0` must carry its **Merkle frontier**: the RFC 6962 compact range of the first `count`
leaves, at most `log2(count)+1` subtree hashes, which is all the state needed to extend the tree and recompute any later
root without the earlier record hashes. The receiver checks that the frontier folds to a root for `count` leaves
(`Frontier.Validate`). The first checkpoint at a size above the anchor must match the root computed from the frontier plus
the held hashes, so a wrong frontier makes attestation fail loudly and never pass. A checkpoint of a size below the anchor
is refused `before-anchor`: those records are not held and cannot be attested. The frontier hashes are node hashes, left to
right, the largest subtree first.

## `POST /v1/sync/checkpoints`

A checkpoint that arrives alone, over records already held. Request:

<!-- schema:checkpointsRequest -->
```json
{
  "stream": "site-a",
  "note": "example-log\n5000\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n— example-log AAAAAAAA\n"
}
```

The receiver checks, in order, and stores only what passes:

1. The caller may write this stream.
2. The note parses as a checkpoint and its **origin** equals the stream's.
3. A signature on it verifies against one of the stream's registered keys. Witness cosignatures are kept as sent and are
   not required.
4. `size <= head.count`: a checkpoint over records the receiver does not hold yet is `409 ahead-of-records` with the head.
5. The root is **recomputed** over the held hashes (the anchor's frontier extended by the held hashes from the anchor on)
   and must equal the note's root. A mismatch is `root-mismatch`.
6. Monotonic: the same size must carry the same root, and a smaller one never lowers the count (`checkpoint-stale` where it
   would).

Response `200`:

<!-- schema:checkpointsResponse -->
```json
{
  "stream": "site-a",
  "size": 5000,
  "root": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "attested_count": 5000,
  "duplicate": false
}
```

`attested_count` becomes the larger of its current value and `size`. A repeat is a no-op with `duplicate: true`. A stream
can sync with no checkpoints at all: its records then stay `received` and unattested, and a receiver never reports an
unattested stream as verified.

## `GET /v1/sync/streams/{id}`

The state a sender resumes from. Read-only, served by the core and by the read API; the handler authenticates the caller and
checks the principal against the stream's registered principals before reading a row, and an unknown stream is `403` for a
non-admin, so the route is not an oracle for which streams exist.

<!-- schema:streamState -->
```json
{
  "stream": "site-a",
  "head": {"count": 5120, "hash": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
  "attested_count": 5000,
  "checkpoint": {"size": 5000, "root": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "received_at": "2026-11-29T10:00:00Z"},
  "unknown_kinds": []
}
```

`checkpoint` is the last verified checkpoint, or `null`. `unknown_kinds` lists the record kinds the stream holds that this
receiver does not know (a mirrored chain may come from a newer core; such records are stored as claimed data). `lag_hint`
is an optional advisory object whose content this version does not fix.

## Limits

| Limit | Default | Ceiling | Refusal |
| --- | --- | --- | --- |
| Entries per batch | 100 | 500 | `400` |
| Body per entries request | 1 MiB | 4 MiB | `413` |
| One entry's canonical record | 16 KiB | 64 KiB | `invalid-entry` |
| Any string field | 4 KiB | 4 KiB | `invalid-entry` / `invalid-record` |
| Records per mirror batch | 500 | 2000 | `400` |
| Body per mirror request | 4 MiB | 16 MiB | `413` |
| One mirrored record | 64 KiB | 256 KiB | `invalid-record` |
| Checkpoint note | 8 KiB | 16 KiB | `413` |
| Idempotency key | 200 characters | 200 | `invalid-entry` |

The defaults are settings, configurable down and capped by the ceiling; they are to be fixed by the load tests of C-24 and
C-25. `syncverify.Limits` carries the five that the verifier enforces and refuses a value over its ceiling. The limits are
independent, and **the sender sizes by bytes**: entries per batch times the per-entry limit can exceed the body limit (100 x
16 KiB is 1.6 MiB against 1 MiB), because real entries are about 1 KiB, so the body limit is the binding one. A sender
fills a batch until it holds the configured count or adding the next entry would take the encoded request past the body
limit; the receiver returns its `max_body` in every `413`; a `413` on a batch of more than one entry is answered by halving
it and resending, and a `413` on a single entry is a non-retryable local fact. A receiver refuses to start if the
per-entry limit plus the envelope is larger than the body limit, so one valid entry always fits.

**The existing cap these are held against.** `POST /v1/records` (one record per call) has a body cap of **256 KiB**
(`server.MaxRecordBody`), and every string field of a provider record is at most **4 KiB** (`MaxFieldText`). The new limits
are not looser on a record: one entry is at most 16 KiB by default (64 KiB at the ceiling), one mirrored record at most
64 KiB by default and 256 KiB at the ceiling, the same number as the single-record body, and a string field is the same
4 KiB. A mirrored record larger than the ceiling cannot have been written by a core, so it is refused, not truncated. The
batch bodies are larger than one record's by design, as a batch holds many.

## Back-pressure

- **`429 Too Many Requests`** with `Retry-After` (integer seconds) when a caller exceeds its rate (a token bucket per
  authenticated principal, requests and bytes), or when the writer queue is deeper than its limit. The body is
  `{"error": "...", "retry_after": n}`. A `429` stores nothing, so a retry is always safe.
- **`503`** with `Retry-After` when the store is unavailable, the receiver is shutting down or the core is not the leader.
- **The ledger is not back-pressure.** If the ledger cannot checkpoint, records are still accepted and `assurance` says
  `recorded-not-checkpointed`. A receiver that stopped accepting evidence because a witness was slow would turn a witness
  outage into data loss at the sender's queue.
- Senders honour `Retry-After` first and fall back to their own exponential back-off. A sender must not retry a `4xx` other
  than `429`, `408`, `409 gap` (rewind, then retry) and `413` (a smaller batch, never unchanged).

## Errors

A batch-level refusal has an HTTP status and this body; a `stopped` entry or record carries a code from the same list.

<!-- schema:error -->
```json
{
  "error": "the batch starts at 5200, the stream holds 5120 records",
  "code": "gap",
  "head": {"count": 5120, "hash": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}
}
```

| Code | Status | Meaning | Retryable unchanged |
| --- | --- | --- | --- |
| `invalid-entry` | stopped | The entry fails the kind's schema or a size limit | no |
| `key-reused` | stopped | The key is held, for a different body | no |
| `kind-not-allowed` | stopped | A kind other than the entries route's | no |
| `store-unavailable` | stopped, `503` | The database refused or timed out | yes |
| `invalid-request` | `400` | The envelope is not what the route takes: not JSON, an unknown envelope field, an empty or over-long list, a bad `from` or `prev_hash` | no |
| `too-large` | `413` | Over a size limit; the body carries `max_body` | no, send less |
| `unknown-stream` | `404` | The stream id is not registered here | no |
| `chain-broken` | stopped, `409` | A record's `seq`, `prev_hash` or hash is wrong, with the verifier's reason | no |
| `invalid-record` | stopped, `400` | A record is not canonical JSON, is over the size limit, or would not survive Postgres jsonb unchanged (the checks `VerifyBatch` makes). The receiver adds the kind-specific schema of the kinds it knows; an unknown kind is held as claimed data | no |
| `gap` | `409` | The batch starts above what is held; the body carries `head` | after rewinding |
| `fork` | `409` | The batch disagrees with a record already held | no |
| `bad-proof` | `409` | The consistency proof does not link the batch to the signed root | no |
| `bad-checkpoint` | `400` | The note does not parse, is of another origin or is not signed by a stream key | no |
| `root-mismatch` | `409` | The checkpoint's root is not the root of the held hashes | no |
| `ahead-of-records` | `409` | The checkpoint covers records the receiver does not hold; the body carries `head` | after sending them |
| `before-anchor` | `409` | The checkpoint is smaller than the stream's anchor | no |
| `checkpoint-required` | `400` | A `checkpoint` stream's batch carries no checkpoint | no, add one |
| `checkpoint-stale` | `409` | A checkpoint in conflict with, or smaller than, one already accepted | no |
| `diverged` | `409` | A stream with no binding whose later checkpoint contradicted what it held; it accepts no more writes | no |

Statuses other than the table's: `401` (not authenticated), `403` (authenticated, not this provider, route or stream),
`415` (not JSON), `429` and `503` (back-pressure, above). Errors name the entry or record index and the code, not its
content: no token, claimed `detail` value or key material is in an error, a log or a metric.

**What a refusal records.** A refusal by an authenticated caller is recorded in the receiver's chain, at most one record
per (stream or provider, code) per hour, counting the suppressed repeats in the next record; an unauthenticated request is
counted and never recorded. That is the receiver's work (C-24, C-25); the codes above are its vocabulary.

## The sender

A core sends its own chain with `CLEARANCE_SYNC_SEND=true` (chart `sync.send.enabled`; settings in
[core.md](core.md#the-sync-sender-c-26)). It is off by default, and a `CLEARANCE_SYNC_SEND_*` setting with it off is an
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
applies stays the one above: for a batch ending at `N`, `root(N)` is the root of the stream's first `N` records once the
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
receiver's side of that (its verifier of the token) is C-22; the sender sends the token and nothing else.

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

**Producing proofs (the sender).** Verification is here; producing a consistency proof is the sender's, C-26. The ledger
holds a Tessera tile reader and builds inclusion proofs with Tessera's `client.ProofBuilder`, which also has
`ConsistencyProof(smaller, larger)`. C-26 added the method that asks for it: `Log.ConsistencyTo(n)` returns the proof from
`n` to the latest signed checkpoint, with that checkpoint (`ledger.Consistency`). The root of the tree at the batch end is
what `VerifyBinding` recomputes from the record hashes, as the receiver does.
