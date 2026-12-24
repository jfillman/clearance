---
summary: "The wire protocol and verifier library for a core to hold records someone else wrote: registered appenders, mirrored streams and the receive setting."
brief: >-
  A Clearance core can hold records that someone else wrote. The protocol has three generic, off-by-default
  parts: a registered appender that posts batches of claimed events with idempotency keys to POST
  /v1/sync/entries; a mirrored stream, a verified verbatim copy of another chain posted to /v1/sync/records and
  /v1/sync/checkpoints; and a receive setting that turns both on. A central collector for several self-hosted
  installs is one use. The page specifies each route, the receivers, limits, back-pressure, errors, the sender
  and the exported pkg/syncverify verifier, so the receiver, the sender and anything in front of a receiver
  check the same rules.
audience: [author, audit]
depth: 3
component: evidence
ids: [C-23]
---

# The sync protocol

A Clearance core can hold records that someone else wrote. This page is the wire contract of that, and the library that
checks it. Three generic ideas, each off by default and each useful to a self-hosted install on its own:

1. A **registered appender**: a named, authenticated caller that records batches of claimed events, with idempotency keys.
   It uses `POST /v1/sync/entries`.
2. A **mirrored stream**: a verified, verbatim copy of another Clearance chain, kept beside the instance's own chain. It
   uses `POST /v1/sync/records` and `POST /v1/sync/checkpoints`.
3. A **receive** setting (`sync.receive.enabled`) that turns the two on.

A central collector for several self-hosted installs is a legitimate use of all three. The entries route is built (C-24,
[below](#the-entries-receiver)); the mirrored-stream routes are built too (C-25, [below](#the-mirrored-stream-receiver)), and so is the sending client (C-26, [below](#the-sender)). C-23 is the protocol, the schemas and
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
registered provider's globs (entries) or the stream's registered principals (records, checkpoints and the stream reads) or, for the stream reads alone, its readers.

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
never that Clearance decided anything. `pkg/syncverify` registers the kind and its shape; the entries route accepts it ([below](#the-entries-receiver)), and
`POST /v1/records` does not accept it in this release.

## The entries receiver

`POST /v1/sync/entries` is served by the core when the receiver is on. It is **off by default** (`CLEARANCE_SYNC_RECEIVE`,
chart `sync.receive.enabled`); off, the path is a `404` like any the core does not serve, and every setting below with the
receiver off is refused (it would silently do nothing).

**Registering an appender.** An appender is an entry of `CLEARANCE_PROVIDERS` ([core.md](core/binary-api.md#registered-providers-clearance_providers))
with `"routes": ["sync.entries"]` and `"kinds": ["audit.event"]`; the principal globs are the callers allowed to act as it.
Either one without the other is refused at start (the route takes that kind only, and nothing else accepts the kind). A
provider whose only grants are those two is an appender and nothing else: it cannot ask for a decision or write a record
through `POST /v1/records`. A caller that matches no appender, or that names a provider other than one it matches, is `403`
and nothing is written or recorded.

```json
{"name": "control-plane", "version": "0.1.0", "principals": ["sender-system/event-sender"],
 "kinds": ["audit.event"], "routes": ["sync.entries"]}
```

**It is never open.** The core refuses to start with the receiver on unless a provider has the `sync.entries` route or
`CLEARANCE_ADMINS` names a principal (an admin is how the first stream is registered, [below](#registering-a-stream)): with none of them
no one could use it. With `--insecure-dev-auth` it is refused too. Callers authenticate with the core's workload
authentication (an audience-bound, expiring token); a request with no token is `401` and writes nothing.

**Settings** (all optional; the chart values are `sync.receive.*`):

| Setting | Env | Default | Ceiling |
| --- | --- | --- | --- |
| Receiver on | `CLEARANCE_SYNC_RECEIVE` | `false` | |
| Entries per batch | `CLEARANCE_SYNC_MAX_ENTRIES` | 100 | 500 |
| Body of an entries request | `CLEARANCE_SYNC_MAX_BODY` | 1 MiB | 4 MiB |
| Rate per authenticated principal | `CLEARANCE_SYNC_RATE` (`<requests>,<bytes>` per second) | `20,4194304` | |
| Records per mirror batch | `CLEARANCE_SYNC_MAX_RECORDS` | 500 | 2000 |
| Body of a mirror request (records or a checkpoint) | `CLEARANCE_SYNC_MAX_STREAM_BODY` | 4 MiB | 16 MiB |
| Entries and mirror requests in the receiver at once | `CLEARANCE_SYNC_MAX_QUEUE` | 32 | 1024 |
| One `sync.refused` record per (provider or stream, code) per | `CLEARANCE_SYNC_REFUSAL_INTERVAL` | `1h` | 1m to 24h |
| Witness keys a mirrored checkpoint's cosignatures are verified against ([below](#witness-cosignatures)) | `CLEARANCE_SYNC_WITNESS_KEYS_FILE` | unset: nothing is checked | 64 keys, 64 KiB |
| Distinct witnesses that must have cosigned | `CLEARANCE_SYNC_WITNESS_MIN` (needs the keys file) | 1 | the witnesses listed |

The receiver refuses to start if one entry (16 KiB) and its envelope are larger than the body limit, so a valid entry always
fits.

**The envelope's names are exact.** `provider` and `entries` must be spelled so (`Provider` is refused, although a case-insensitive decoder would take it), and no other member is allowed.

**The byte budget bounds the read.** A body with a declared length is charged before it is read. One without (chunked) is charged as it is read, so a caller with no budget left has none of its body read and gets `429`.

**What is checked, in order.** The caller is authenticated (`401`), is an appender (`403`), is within its rate (`429`), and
the writer queue has room (`429`); the body is `application/json` (`415`) and within the body limit (`413`, with `max_body`);
the envelope is `{provider, entries}` with 1 to the limit entries (`400`); the named provider is one the caller may act as
(`403`). Then each entry is checked in order by `syncverify.ParseEntry`, and the longest valid prefix is appended in one
transaction. A key repeated inside a batch is `invalid-entry` at its second place. Nothing after the first refused entry is
looked at or stored.

**How an entry is recorded.** One record per entry, sealed with the appender's writer: `tool` `audit.event`, `boundary`
`deployment`, `source` `{name: <the provider>, event_id: <the key>, sent_at: <the entry's ts>}`, and the entry's `record` as
the claimed object `audit`. Its `ts` is the time the receiver stored it; the sender's time is `source.sent_at`, claimed, as
every field but `provider` and `ts` is. Idempotency is the store's `EventRecord` on (provider, `audit.event`, provider,
key), read inside the same transaction that appends, so the check and the write are one step of the single writer. A held
key whose stored `audit` and `source.sent_at` equal the entry's is `duplicate: true` and appends nothing; otherwise it is
`key-reused`. `acked` counts the prefix, `head` is the chain's head after the commit (never older than a record this answer acks; on an empty chain, where the first entry was refused, `seq` is `-1` and `hash` the genesis hash) and `assurance` is that of the last
acked entry (`recorded-not-checkpointed` for a new record, the stored state for a duplicate).

**`source.sent_at`.** The entry's `ts` is stored as `source.sent_at` (RFC 3339 UTC): the sender's own claim of when the entry was made, never the record's `ts` and never used to order anything (order is the chain's `seq`). It is compared, with `audit`, when a held key is seen again, so a key resent with another `ts` is `key-reused`. The evidence schema declares it under `source`.

**Crashes.** A commit that does not happen acks nothing (`503` with `Retry-After`, code `store-unavailable`). A process that
dies after the commit and before the response has committed the whole prefix; the retry finds each key held and answers
`duplicate: true`, so there is one record per key and the chain is unchanged. A process that dies before the commit leaves
nothing, and the retry appends. `TestSyncKillBetweenCommitAndResponse` kills a real process at each point, against a real
Postgres.

**Back-pressure.** The rate is a token bucket per authenticated principal for requests and for bytes (the byte bucket holds at
least one maximal body, so a request at the limit is never refused for its size). Over it, or with `CLEARANCE_SYNC_MAX_QUEUE`
requests already in the receiver, the answer is `429` with `Retry-After` (whole seconds; the same number is `retry_after` in
the body), and nothing is stored, so a retry is always safe. The limit is per process and applies after authentication, so an
unauthenticated caller cannot spend a principal's budget.

**What a refusal records.** For an authenticated appender, a refusal that carries a non-retryable code (`invalid-entry`,
`key-reused`, `kind-not-allowed`, `invalid-request`, `too-large`) is recorded as a `sync.refused` record, **at most one per
(provider, code) per `CLEARANCE_SYNC_REFUSAL_INTERVAL`**, in a transaction of its own after the prefix is committed; the next
record counts the refusals it left out. The record is written by the core: `tool` `sync.refused`, `principal` (verified: the
authenticated caller), and `sync` `{route, provider, code, index, reason, suppressed}`, with the receive `ts`, all verified. The
reason is a fixed sentence per code chosen by the core; nothing the caller sent (a member name, a field name, a value) is in it, and the index is its own field. A `403`, a `429` and a `401`
write nothing; the counters below count them. The limit on records is per process, so a restart can write one more.

**Counters.** The core has no `/metrics` listener, so the receiver's numbers are in `GET /readyz` under `sync_receive`
(never making the core unready): `entries.requests` by result (`ok`, `stopped`, `bad_request`, `too_large`, `unsupported`,
`forbidden`, `unauthenticated`, `rate_limited`, `busy`, `unavailable`), `entries.acked` and `entries.duplicate`,
`entries.batch_size` (`batches`, `entries`, `last`, `max`), `queue` (`depth`, `limit`), `refusal_records` and
`refusals_suppressed`. There is no label for an entry, a key, a principal or a provider.

**Not built.** A `/metrics` listener (the counters are in `/readyz`). The way in at start is an appender or an admin
principal: a stream is registered at run time by an admin ([below](#registering-a-stream)), not by a setting.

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
   not required, unless the receiver has witness keys: then they are checked, step 5a.
4. `size <= head.count`: a checkpoint over records the receiver does not hold yet is `409 ahead-of-records` with the head.
5. The root is **recomputed** over the held hashes (the anchor's frontier extended by the held hashes from the anchor on)
   and must equal the note's root. A mismatch is `root-mismatch`.
5a. With `CLEARANCE_SYNC_WITNESS_KEYS_FILE` set, the note carries valid cosignatures of at least `CLEARANCE_SYNC_WITNESS_MIN`
   distinct configured witnesses, and no cosignature that names a configured witness (its name and key hash) fails to verify.
   Otherwise `409 witness-unverified`, recorded, nothing stored ([Witness cosignatures](#witness-cosignatures)). The check runs
   after the root check, so a checkpoint that contradicts the held records marks a stream with no binding `diverged`
   whether or not it is cosigned.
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
checks the principal against the stream's registered principals and readers before reading a row, and an unknown stream is `403` for a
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

`checkpoint` is the last verified checkpoint, or `null`. `witness` is present only when the receiver has witness keys
([Witness cosignatures](#witness-cosignatures)). `unknown_kinds` lists the record kinds the stream holds that this
receiver does not know (a mirrored chain may come from a newer core; such records are stored as claimed data). `lag_hint`
is an optional advisory object whose content this version does not fix.

## The mirrored-stream receiver

The mirror routes are served by the core when the receiver is on, beside `POST /v1/sync/entries` and through the same front:
the same workload authentication, per-principal rate, writer queue, body limit, error body and refusal records
(`syncIntake` in `internal/server`); there is no second layer. `CLEARANCE_SYNC_RECEIVE` off, they are a `404`. A store that
cannot hold streams (a test double) serves the entries route only.

### Registering a stream

`PUT /v1/sync/streams/{id}` is an admin's route (`CLEARANCE_ADMINS`; anyone else is `403`). A stream no one registered cannot be
created by a first write.

<!-- schema:streamRegistration -->
```json
{
  "origin": "site-a-log",
  "vkeys": ["site-a-log+2a2edcca+AYLvGXF9tJA/l4JvlX3ze0cApSVi5BZbEelpHYlncZir"],
  "principals": ["site-a/sender"],
  "readers": ["reporting/collector"],
  "binding": "checkpoint"
}
```

- **`origin`** and **`vkeys`** pin the sender's checkpoints: every key is a C2SP signed-note verifier key named for the origin
  (public; more than one for the sender's own key rotation; keep a retired key listed while stored checkpoints are signed by it,
  since `clearance verify --stream` checks every stored note again). A stream with no binding may list none.
- **`principals`** are the globs of the callers that may write and read the stream (1 to 32).
- **`readers`** (optional, **beta**) are the globs of the callers that may read the stream and never write it (0 to 32, under the
  rules of `principals`; `null` is `400`). A caller in both lists writes, by `principals`. A receiver from before this field
  answers it `400`: upgrade the receiver before you send it. **`["*"]` gives every signed-in caller the whole stream**,
  unredacted: the only caller it leaves out is a delegate acting for a person.
- **`binding`** is `checkpoint` or `none` ([above](#binding-a-continuation-to-its-sender)).
- **`anchor`** (optional) is where the stream starts, `{count, hash, frontier}` ([above](#the-anchor-and-its-frontier)); absent,
  from genesis. An anchor above 0 without its frontier is `400`, and so is a frontier that is not the compact range of `count`
  leaves.

The answer is `201` for a new stream and `200` when the id was held:

<!-- schema:streamRegistered -->
```json
{"stream": "site-a", "created": true, "head": {"count": 0, "hash": "0000000000000000000000000000000000000000000000000000000000000000"}}
```

The body is the whole registration: **an update without `readers` clears the list**, as an empty list does, and the reader's next
request is `403`. A client that does not know the field drops the readers when it rotates a key; one more `PUT` restores them.

The same registration again (an absent `readers` and `[]` are equal) changes nothing and records nothing. The keys, the principals
and the readers may be replaced (a key rotation, a new sender identity), and each replacement is recorded; the origin, the binding and the anchor are what pin the chain and are
never changed (`409`; register a new id). The registration is recorded in the chain, in the transaction that stores it, as a
`sync.stream.register` record (`principal`: the admin; `sync`: the stream, origin, binding, keys, principals and the anchor with its
frontier, and `readers` when the list before or after the change is not empty, so clearing it is recorded as `[]`). Nothing
deletes a stream.

### What the receiver stores

Four additive tables (migration 3, expand-only, [upgrade.md](upgrade.md)): `clearance_sync_streams`, `clearance_sync_records`,
`clearance_sync_checkpoints` and `clearance_sync_attestations`. Migration 7 adds one nullable column, `clearance_sync_streams.readers` (NULL: no readers); a
table-level grant covers it. Migration 9 adds two tables that are **derived** from the records, for
[search and coverage](#searching-a-stream-and-its-coverage): `clearance_sync_index` (one narrow row per record) and
`clearance_sync_index_state` (per stream, how far the index has got). The core's role needs `INSERT` and `SELECT` on the index and
`INSERT`, `SELECT` and `UPDATE` on its state; the read role of clearance-api needs `SELECT` on both.

- **Records** are the sender's canonical bytes, verbatim, one row per `(stream, seq)`; a mirrored record is **not** appended to the
  receiver's chain (its hash covers its own `seq` and `prev_hash`), so the copy verifies as the source does.
- **Checkpoints** are the verified signed notes, one row per size. **Attestations** are one row per partial attestation: a batch
  that ended at `n` below the signed size `M`, with the signed note and the consistency proof from `n` to `M`. They are kept after
  the full checkpoint for `M` arrives.
- Record, checkpoint and attestation rows are **immutable**: the store's interface has no update or delete of them (a test reads
  the store's SQL and fails on one). **Grant the core's database role `SELECT` and `INSERT` on those three tables and no more**
  (a migration cannot, because the role is the operator's); the read role of clearance-api needs `SELECT` on the four.
- The **stream row** is the one that moves: its head, the frontier of the tree over the held hashes (so a root is extended, not
  recomputed from every hash), `attested_count`, and `diverged`. They change only in the transaction that writes the rows they
  describe, by a conditional update that names the head the batch was verified against (two writers cannot race), and forward
  only: the count and `attested_count` never decrease and the head hash changes only when the count grows.
- **`attested_count` is a cache.** It is the larger of every verified checkpoint's size and every stored attestation's `n`, so it is
  rebuilt from the rows alone ([Verifying a stream](#verifying-a-mirrored-stream)). A verified checkpoint smaller than an existing
  attestation's `n` is stored as evidence and does not lower it: a checkpoint of 300 after a partial attestation at 500 leaves 500.
- **`received` and `attested`** are the two states of a mirrored record, held beside it and never in a hash: a record is
  `received` when its chain link is verified and it is held, and `attested` when it is below `attested_count` (a verified
  checkpoint of the sender's covers it). Whether this core has committed to it is the `sync.accepted` record's own `assurance`.

**The receiver's commitment.** Each accepted batch appends one `sync.accepted` record to the receiver's own chain **in the same
transaction** as the stream rows (so a failure of either leaves neither): `tool` `sync.accepted`, `principal` (the caller), and `sync`
`{stream, first_seq, last_seq, count, head_hash, root}`, where `root` is the RFC 6962 root over the new records' hashes, the
construction the checkpoints use. The record is sealed by the core, so the receiver's ledger and witnesses commit to "at this point
this instance held that stream up to this head"; there is no second log. A batch that only repeats what is held (`accepted` 0)
writes nothing and no record.

### How a batch is checked

`POST /v1/sync/records` runs, under the writer and from the stream row it reads in the same transaction: the stream is registered
(`404 unknown-stream`) and the caller is one of its principals (`403`); the stream has not diverged (`409 diverged`); a `checkpoint`
stream's batch carries a checkpoint (`400 checkpoint-required`) and a stream with no binding does not (`400 invalid-request`: its
checkpoints go alone); `from` is not below the anchor (`409 before-anchor`). Each record is then read on its own
(`syncverify.ParseRecord`) and the batch verified from the held head (`syncverify.VerifyBatch`): a gap is `409 gap` with the head, a
fork `409 fork` (recorded), a bad link `409 chain-broken` and an unreadable record `400 invalid-record`, each naming the record. A
refusal of a `checkpoint` stream's batch is the **whole** batch (nothing is stored) and the error body carries `index` and `seq`
beside the verifier's own reason; a stream with no binding keeps the valid prefix and answers `200` with `stopped`.

For a `checkpoint` stream the checkpoint note is then verified against the stream's keys and origin (`400 bad-checkpoint`), and the
batch's tree is bound to it: for a batch ending at `N` past the head, the held frontier extended with the batch's hashes, with the
proof from `N` to the signed `M` (`syncverify.VerifyBinding`); for a batch inside what is held, the root of the first `N` held
hashes against the same proof. A continuation of another chain does not link: `409 bad-proof`, nothing stored, never reported as a
fork. A batch ending at `N` below `M` stores an attestation row, one ending at `M` a checkpoint row, and `attested_count` becomes
`N`. A backlog whose first signed checkpoint is far past the batch limit is sent in bounded batches against that one checkpoint.

`POST /v1/sync/checkpoints` is [as above](#post-v1synccheckpoints), with these in the receiver: a checkpoint of a stream with no
binding whose root contradicts the held hashes marks the stream `diverged` (nothing is deleted, no more writes are taken) and
answers `409 diverged`, recorded once; a size below the last stored checkpoint's is `checkpoint-stale`; a size above the head is
`ahead-of-records`, answered with the head and not recorded (the sender sends the records first). Witness cosignatures on a note
are verified when the receiver has witness keys, and kept with it as sent when it has none ([below](#witness-cosignatures)).

### Witness cosignatures

A checkpoint a log's witnesses have cosigned (C2SP tlog-cosignature/v1) is stronger evidence than the log's signature alone: a
witness that has seen the real log refuses to cosign a truncated or re-signed one. The receiver keeps a mirrored checkpoint's
cosignatures as sent, and with witness keys configured it also **verifies** them.

**Configuring.** `CLEARANCE_SYNC_WITNESS_KEYS_FILE` is a file of witness cosignature verifier keys, one per line (`#` starts a
comment): the public key `clearance ledger keygen --witness` prints, the form the ledger's witness policy lists a witness under.
Keys of one name are one witness (a witness's key rotation). `CLEARANCE_SYNC_WITNESS_MIN` (default 1) is how many distinct
witnesses must have cosigned. A malformed file, a key whose written hash is not the hash of its name and key, a repeated key, a minimum above the distinct witnesses, or either setting with the
receiver off, or the minimum without the file, stops the core at start. In the chart: `sync.receive.witness.keys` (the lines, in a
ConfigMap; a change restarts the core) and `sync.receive.witness.min`. The keys are public; no secret is involved.

**With no keys configured nothing changes**: no check runs, the answers carry no `witness` member, `/readyz` has no
`sync_receive.witness`, and every checkpoint is stored as before.

**A new checkpoint is refused, not stored flagged.** With keys, a note that does not satisfy them is `409 witness-unverified` on
`POST /v1/sync/checkpoints` and on a `POST /v1/sync/records` batch of a stream bound by checkpoint (that batch is all or nothing,
so none of it is stored), with the stream's head in the body. Refusing, rather than storing the note flagged, is what keeps the
stored rows trustworthy without a second reading of every row: whatever a configured receiver holds was vouched for by the keys
when it arrived. It is a failing check, not a degraded one, in both directions: a cosignature that *names a configured witness
and does not verify* refuses the note even when enough others are valid, and a note with too few valid cosignatures is refused
whether it carries none or bad ones. Cosignatures by names the receiver does not list are ignored. The refusal is a
`sync.refused` record like the others (route, stream, code, fixed reason, at most one per (stream, code) per
`CLEARANCE_SYNC_REFUSAL_INTERVAL`) and counts in `/readyz`. The sender stops on it with the code, as on any refusal it cannot
repair: its checkpoint has to be cosigned (the witnesses reachable, the keys right) before the stream moves on. Turn the keys
on only for streams whose sender's checkpoints are witnessed.

**What was stored before is re-verified, on read.** Rows are immutable and the keys can be set after streams exist, so a stored
checkpoint or partial attestation may never have been checked. `GET /v1/sync/streams/{id}` on the core verifies the notes the
stream holds against the keys, newest first, at most 512 notes it has not verified yet per read, and remembers each result for the
life of the process (the keys are fixed for it, so a restart, which a key change is, checks them all again). The note rows read
and the signature checks are bounded by the budget, not by the stream's age: the read fetches only the newest unverified notes
from the stream's primary keys. Two index-only counts give `total`; their cost still grows with the stream. The answer carries:

```json
"witness": {"status": "failing", "required": 1, "checked": 4, "total": 4, "failing_count": 2,
            "failing": [{"kind": "checkpoint", "size": 30}, {"kind": "checkpoint", "size": 20}]}
```

`status` is `verified` (every held note satisfies the keys), `failing`, `partial` (some notes are not checked yet and none checked
failed: read again) or `none` (the stream holds no checkpoint or attestation); `failing` names at most 16 notes by kind and size
(an attestation by its `n`), never a note. A failing stored note is **reported and never deleted or hidden**, a warning is logged
(stream, kind, size, reason; no note content), and `/readyz` counts it in `sync_receive.witness.stored_failing`. It stops nothing:
a stream is never refused because of an old row, and the check is on the read, not on a decision. clearance-api serves the same
route from the database without the keys and so has no `witness` member. The 512 bounds the signature checks and the note rows
read; the two counts of the stream's notes are index-only and grow with the stream's size. A note that arrives out of order
inside a range already checked is found by one rescan of the stream, once.

**Counters.** With keys, `/readyz` has `sync_receive.witness`: `required`, `witnesses` (names), `verified` and `refused` (notes since
start) and `stored_failing`.

**What a refusal records.** As for entries: an authenticated caller's non-retryable refusal is a `sync.refused` record, at most one
per (stream, code) per `CLEARANCE_SYNC_REFUSAL_INTERVAL`, with `sync` `{route, stream, code, index, seq, reason, suppressed}`; the
reason is the core's fixed sentence for the code, never what the sender wrote. A `gap`, an `ahead-of-records`, a `403`, a `429` and a
`401` write nothing.

### Reading a stream

`GET /v1/sync/streams/{id}` ([above](#get-v1syncstreamsid)) is served by the core and by clearance-api. clearance-api also serves
`GET /v1/sync/streams/{id}/records?from=&limit=`: the stream's records verbatim, from seq `from` (default: the start of the stream) up
to `limit` (default and ceiling as `GET /v1/evidence`), in the shape of `GET /v1/evidence` (`items`, `next`) with `assurance` beside
each record: `received` or `attested`. Both reads authenticate the caller and check it against the stream's registered principals and
readers (or an admin) before a row is read; anyone else is `403`, and so is an unknown stream for a non-admin, so the routes are no oracle for which
streams exist (an admin gets `404`). A delegate acting for a person is not a registered principal or reader.

A reader sees the whole stream, unredacted, as a principal does, and no other stream. It is `403` on every write:
`POST /v1/sync/records`, `POST /v1/sync/checkpoints`, `POST /v1/sync/entries` and `PUT /v1/sync/streams/{id}`, unless its identity
is also named for that write.

**After a rollback to a core without `readers`**, the older core ignores the list: a reader is `403`, and a `PUT` that has
`readers` is `400`. Nothing opens up. But a `PUT` without it, on the older core, changes `principals` and `vkeys`, leaves the
stored list alone, and its record does not mention readers, so **after the upgrade the old readers have access again**. After
upgrading, send each registration again if a reader was meant to be removed.

### Searching a stream and its coverage

**Beta.** clearance-api has two more reads of a stream, with the same check as `/records`: the stream's principals, its readers
and admins, who see the whole stream, unredacted. They read that stream only. `/v1/evidence`, `/v1/coverage` and the other
routes read the core's own chain only.

**`GET /v1/sync/streams/{id}/evidence`** searches the records.

- **Filters**: `task`, `session`, `agent`, `tool`, `principal`, `decision`, `rule`, `app`, `coverage`, `trace`, `since` and
  `until`, as on `GET /v1/evidence`; `scope`, and `source` (which needs `scope`); `change` (a change's id); `exceptions=only`,
  with `kind`, for what `GET /v1/exceptions` lists.
- **Order**: newest first by the record's own `ts`, then `seq`. `ts` is the sender's text: `since` and `until` compare it, and
  when a batch arrived does not matter. A record with no usable `ts` comes last and matches no `since` or `until`.
- **Answer**: `{stream, items, next}`. `stream` names the chain: `{id, origin, anchor_count, head, attested_count, diverged}`.
  Each item is the record as `/records` serves it, with its `assurance`. Pass `next` back as `after` (`limit` as on
  `GET /v1/evidence`).
- **Read on until `next` is null.** A page reads at most 20,000 rows of one index and applies the other filters to them, so it
  can be short, or empty, with `next` set.
- **What a filter cannot find**: a member that is missing, is not a string or is longer than 512 bytes is not indexed. The
  record is stored as it was sent and the other filters find it. A filter value over 512 bytes is `400`.

**`GET /v1/sync/streams/{id}/coverage`** takes `scope`, `names`, `from` and `to`, with the window rules of `GET /v1/coverage`.

- With `scope` it answers `{stream, statement, attested}`: the statement is built by the code that builds
  `GET /v1/coverage`'s, from the stream's records. `attested` is true only when the statement read a record and a verified
  checkpoint of the sender's covers every record it read.
- With `names=only` and no scope it answers `{stream, names}`, at most 1000 scope names. One of the two is required: there is
  no statement for every scope at once.
- A statement reads at most 10,000 records of a kind, the health look-back before the window included; past that it says
  `truncated` and is not `clean`.
- It takes the slots of `GET /v1/coverage`, and its cache when one is set.

**A diverged stream** is still answered, with `diverged: true`, and no statement of it is `clean`: the chain links hold, but
nobody can say which held record differs from the sender's. Neither route verifies: that is
[`clearance verify --stream`](#verifying-a-mirrored-stream).

**Indexing.** A batch writes its index rows in the transaction that stores its records. Records that have none yet (held before
the upgrade, or taken by an older core after a rollback) are indexed by the core in the background after it starts, at most
1000 in a transaction, and a restart goes on where it stopped. **Until a stream's index is complete, both routes answer `503`
with `Retry-After`** and say how many of its records are done; they never answer from part of a stream. `/records` needs no
index. To rebuild an index, stop the core, empty both tables and start it.

### Verifying a mirrored stream

`clearance chain verify --stream <id> --dsn <dsn>` replays the stored records from the anchor and prints what `clearance chain verify`
prints of the source chain (`ok <count> head <hash>`), so a copy and its source are compared by one string. `clearance verify --stream
<id> --dsn <dsn>` also verifies every stored checkpoint (its note against the registered keys, its root against the held hashes) and
every stored attestation (its proof from `n` to the signed size), rebuilds the attested count from those rows alone and compares it
with the cached one. Both open the database read-only. `verify` exits `0` when everything verifies and every record is attested, `1`
when a check fails, and `2` when nothing failed but some records are `received` only: an unattested stream is never reported as
verified.

### What is not in this release

Counts, receipts, the Map, the behaviour report and events over a mirrored stream; a verify route; `unknown_kinds` (always empty: the receiver holds a record of any kind
as claimed data and keeps no per-kind schema for mirrored records); `lag_hint`; a `/metrics` listener (the counters of the three
routes are in `/readyz` under `sync_receive`); a route to delete or to re-anchor a stream (a diverged stream is replaced by registering a
new id from a new anchor); and a separate read-only role grant in the chart (the grants above are the operator's).

## Limits

| Limit | Default | Ceiling | Refusal |
| --- | --- | --- | --- |
| Entries per batch | 100 | 500 | `400` |
| Body per entries request | 1 MiB | 4 MiB | `413` |
| One entry's canonical record | 16 KiB | 64 KiB | `invalid-entry` |
| Any string field | 4 KiB | 4 KiB | `invalid-entry` / `invalid-record` |
| Records per mirror batch | 500 | 2000 | `400` |
| Body per mirror request | 4 MiB | 16 MiB | `413` |
| One mirrored record | 64 KiB (the verifier's; the receiver takes up to the ceiling, which is the sender's default) | 256 KiB | `invalid-record` |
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
| `witness-unverified` | `409` | The receiver has witness keys and the checkpoint's cosignatures do not satisfy them | no, until the checkpoint is cosigned |

Statuses other than the table's: `401` (not authenticated), `403` (authenticated, not this provider, route or stream),
`415` (not JSON), `429` and `503` (back-pressure, above). Errors name the entry or record index and the code, not its
content: no token, claimed `detail` value or key material is in an error, a log or a metric.

**What a refusal records.** A refusal by an authenticated caller is recorded in the receiver's chain, at most one record
per (stream or provider, code) per hour, counting the suppressed repeats in the next record; an unauthenticated request is
counted and never recorded. The entries route does this ([below](#the-entries-receiver)); the codes above are its vocabulary.

## The sender

A core sends its own chain with `CLEARANCE_SYNC_SEND=true` (chart `sync.send.enabled`; settings in
[core.md](core/ledger-keys.md#the-sync-sender-c-26)). It is off by default, and a `CLEARANCE_SYNC_SEND_*` setting with it off is an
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
