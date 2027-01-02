---
summary: "How a core receives: the entries receiver and the mirrored-stream receiver, what they store, check and record."
brief: >-
  The two receivers of the sync protocol, both off unless the receive setting is on. The entries receiver records
  batches from a registered appender. The mirrored-stream receiver holds a verbatim copy of another chain: what it
  stores, how a batch is checked, witness cosignatures, reading and verifying a mirrored stream, and what is not in
  this release.
audience: [author, audit]
depth: 3
component: evidence
---

# The sync protocol: the receivers

## The entries receiver

`POST /v1/sync/entries` is served by the core when the receiver is on. It is **off by default** (`CLEARANCE_SYNC_RECEIVE`,
chart `sync.receive.enabled`); off, the path is a `404` like any the core does not serve, and every setting below with the
receiver off is refused (it would silently do nothing).

**Registering an appender.** An appender is an entry of `CLEARANCE_PROVIDERS` ([core.md](../core/binary-api.md#registered-providers-clearance_providers))
with `"routes": ["sync.entries"]` and `"kinds": ["audit.event"]`; the principal globs are the callers allowed to act as it.
Either one without the other is refused at start (the route takes that kind only, and nothing else accepts the kind). A
provider whose only grants are those two is an appender and nothing else: it cannot ask for a decision or write a record
through `POST /v1/records`. A caller that matches no appender, or that names a provider other than one it matches, is `403`
and nothing is written or recorded.

```json
{"name": "control-plane", "version": "0.1.0", "principals": ["sender-system/event-sender"],
 "kinds": ["audit.event"], "routes": ["sync.entries"]}
```

**It is never open.** The core refuses to start with the receiver on unless a provider has the `sync.entries` route, or
`CLEARANCE_ADMINS` or `CLEARANCE_SYNC_REGISTRARS` names a principal (who registers the first stream,
[below](routes.md#registering-a-stream)): with none of them no one could use it. With `--insecure-dev-auth` it is refused too. Callers authenticate with the core's workload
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
| Who may register streams beside the admins ([registrars](routes.md#registrars), beta) | `CLEARANCE_SYNC_REGISTRARS` | none | wildcards only: refused |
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
principal: a stream is registered at run time by an admin ([below](routes.md#registering-a-stream)), not by a setting.

## The mirrored-stream receiver

The mirror routes are served by the core when the receiver is on, beside `POST /v1/sync/entries` and through the same front:
the same workload authentication, per-principal rate, writer queue, body limit, error body and refusal records
(`syncIntake` in `internal/server`); there is no second layer. `CLEARANCE_SYNC_RECEIVE` off, they are a `404`. A store that
cannot hold streams (a test double) serves the entries route only.

### What the receiver stores

Four additive tables (migration 3, expand-only, [upgrade.md](../upgrade.md)): `clearance_sync_streams`, `clearance_sync_records`,
`clearance_sync_checkpoints` and `clearance_sync_attestations`. Migration 7 adds one nullable column, `clearance_sync_streams.readers` (NULL: no readers); a
table-level grant covers it. Migration 9 adds two tables that are **derived** from the records, for
[search and coverage](../sync/search.md): `clearance_sync_index` (one narrow row per record) and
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

`POST /v1/sync/records` and `/v1/sync/checkpoints` first refuse a caller that is a principal of no registered stream (`403`), before the
body is read. Then `POST /v1/sync/records` runs, under the writer and from the stream row it reads in the same transaction: the stream is registered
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

`POST /v1/sync/checkpoints` is [as above](routes.md#post-v1synccheckpoints), with these in the receiver: a checkpoint of a stream with no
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

`GET /v1/sync/streams/{id}` ([above](routes.md#get-v1syncstreamsid)) is served by the core and by clearance-api. clearance-api also serves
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

### Verifying a mirrored stream

`clearance chain verify --stream <id> --dsn <dsn>` replays the stored records from the anchor and prints what `clearance chain verify`
prints of the source chain (`ok <count> head <hash>`), so a copy and its source are compared by one string. `clearance verify --stream
<id> --dsn <dsn>` also verifies every stored checkpoint (its note against the registered keys, its root against the held hashes) and
every stored attestation (its proof from `n` to the signed size), rebuilds the attested count from those rows alone and compares it
with the cached one. Both open the database read-only. `verify` exits `0` when everything verifies and every record is attested, `1`
when a check fails, and `2` when nothing failed but some records are `received` only: an unattested stream is never reported as
verified. Both check up to the head the stream has when they start, and read the checkpoints and attestations a page at a time.

`clearance packet --stream <id> --dsn <dsn>` makes an [evidence packet](../packet.md#a-packet-of-a-mirrored-stream) from a
stream, after the same checks.

### What is not in this release

Counts, receipts, the Map, the behaviour report and events over a mirrored stream; a verify route; `unknown_kinds` (always empty: the receiver holds a record of any kind
as claimed data and keeps no per-kind schema for mirrored records); `lag_hint`; a `/metrics` listener (the counters of the three
routes are in `/readyz` under `sync_receive`); a route to delete or to re-anchor a stream (a diverged stream is replaced by registering a
new id from a new anchor); and a separate read-only role grant in the chart (the grants above are the operator's).
