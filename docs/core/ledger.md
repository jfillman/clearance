---
summary: "The evidence ledger: a transparency log of record hashes, its state in readyz and the chain, alerts, volume and rebuilding, and its keys."
brief: >-
  The evidence ledger is a transparency log of the evidence chain's record hashes and nothing else, off unless
  configured. The page describes what it is made of, the state it reports in GET /readyz and in the evidence
  chain, the alerts it raises, how large it grows and how to rebuild it, and the keys it signs with.
audience: [operate, audit]
depth: 3
component: core
---

# The Go core: the evidence ledger

## The evidence ledger (C-3)

Status: **Built**, off unless configured. A transparency log of the evidence chain's record hashes and nothing else,
checkpointed on a cadence, countersigned by a witness Clearance does not operate, and the assurance state that follows
from it (`internal/ledger`). It answers one question the chain cannot answer about itself: has anyone with write access
to the database cut the chain short or rewritten it and re-hashed the rest? The chain's own hashing catches an edited
row; only a party outside the database catches a chain that was rebuilt consistently.

### What it is made of

- **The log** is a [Tessera](https://github.com/transparency-dev/tessera) v1 log (`github.com/transparency-dev/tessera`,
  the POSIX driver). One entry per chain record: its 32-byte hash. Entry `i` is chain record `seq i`. The log learns
  nothing the hashes do not already publish. Records are added by the core's own loop, a second or so after they are
  written, never on the request path.
- **Checkpoints** are [C2SP tlog-checkpoints](https://c2sp.org/tlog-checkpoint) signed by the log key (a signed-note
  Ed25519 key; its name is the log's *origin*). Tessera signs one when the log has grown and its interval
  (`CLEARANCE_LEDGER_CHECKPOINT_INTERVAL`, default a minute) has passed, and asks the witnesses again at the same cadence
  when it has not, which is how an idle outage is noticed. A checkpoint is published only after the witness policy is
  satisfied; the core additionally refuses to record one that is not.
- **The witness** (`clearance-witness`, below) cosigns ([tlog-cosignature](https://c2sp.org/tlog-cosignature)) a
  checkpoint only when it is consistent with the last one it cosigned. Clearance's witness client is Tessera's: it sends
  `old <size>`, the consistency proof and the checkpoint, collects the countersignatures the policy asks for, and
  **refuses to publish a checkpoint a witness rejected**: nothing is published and the ledger says why. A checkpoint of a
  log that was truncated (a witness already cosigned more), rewritten (the same size, another root) or forked (an
  inconsistent proof) is rejected however the log signed it. A witness with no state for the log accepts the first
  checkpoint it is sent, an empty log's (size 0) included, and remembers it; a size-0 checkpoint must carry the empty
  tree's root.
- **The assurance state** of a record, beside it and never hashed (`clearance_evidence.assurance`), moves from
  `recorded-not-checkpointed` to `checkpointed` when its hash is under a witnessed checkpoint. The checkpoint is stored
  in `clearance_ledger_checkpoints` first, in a short transaction of its own; the ledger then marks the rows under it in
  batches of 5,000, up to 20 batches a round, so a large backlog drains over a few rounds and cannot push the checkpoint
  past the store's statement timeout. Until its batch is marked, a record under a stored checkpoint still reads
  `recorded-not-checkpointed`: that under-claims, and only for the seconds or minutes the marking takes. The gate
  settles tier 3 changes from the stored checkpoint, not from the marking. clearance-api and the record views already
  read the column, so they show it.
- **The outage knob** (`CLEARANCE_LEDGER_TIER3_WAIT`, default on): while evidence cannot be checkpointed, a **tier 3**
  change whose approvals are all in does not clear. It stays `holding` with `evidence_wait` on the change
  (`assurance: waiting-for-checkpoint` and the ledger's reason), its `deploy.clear` record says so, and the core's
  expiry loop clears it (`deploy.clear` by policy, token issued) once the ledger can checkpoint again. A change that
  reaches its TTL while waiting expires as any holding change does. Tiers 0 to 2 are not held by the ledger. Turn the knob
  off and a tier 3 change clears whatever the ledger says; the ledger still reports.

"Cannot be checkpointed" is: every witness's last answer was a failure (down, timing out, 5xx), or a witness rejected the
log's checkpoint, or records have waited longer than `CLEARANCE_LEDGER_STALL_AFTER` for a witnessed checkpoint. With
several witnesses and a quorum below all of them, one witness down does not hold anything unless checkpoints stop
advancing (the stall clock). The stall clock survives a restart: a core that starts with records waiting counts their
wait from the last stored checkpoint, not from its own start. A `stalled` detail names the last failure to add records
or to record a checkpoint, when there is one.

### The state, in `GET /readyz`

`ledger` is absent when the ledger is off, and never makes the core unready (a witness outage holds tier 3 changes, it
does not take the core out of service). The one exception is a core told to
[wait for its witnesses at a start](#the-witnesses-are-asked-at-every-start):

```json
"ledger": {"enabled": true, "origin": "clearance-ledger", "state": "witness-unavailable",
  "detail": "no witness answered the log's last checkpoint request",
  "chain": 9120, "ledger": 9120, "witnessed": 9087, "tier3_wait": true, "holding": true,
  "witnesses": [{"url": "https://witness.example/add-checkpoint", "state": "unavailable", "detail": "HTTP 503"}],
  "comparison": {"state": "unconfirmed", "unconfirmed": ["w1"]}}
```

`state` is `current` (every record is under a witnessed checkpoint), `checkpointing`, `witness-unavailable`,
`witness-rejected` or `stalled`. `holding` is whether a tier 3 change would wait right now. `comparison` is the
comparison at the start: `confirmed`, `unconfirmed` with the names of the witnesses that have not answered, or
`not-possible`.

The same state, the pending count, the outage knob and the checkpoint failures are on the metrics listener
([Metrics](configuration.md#metrics)).

### The state, in the evidence chain

While the ledger is on, the core also records its trouble in the chain, so an install with no Prometheus keeps the history.
When the ledger moves from a healthy state (`current`, `checkpointing`) to an unhealthy one (`stalled`,
`witness-unavailable`, `witness-rejected`), between two unhealthy ones, or back to a healthy one, the core appends one
`audit.event` record (the existing kind; `provider` the core; `ts`, `tool` and `provider` verified, the rest claimed). Moves
between `current` and `checkpointing` happen on every checkpoint and write nothing. Its `audit` object is: `action`
`ledger.state`, `actor` `{"type":"service","id":"clearance"}`, `target` `{"type":"evidence-ledger","id":<origin>}`,
`result` `ok`, `occurred_at`, and `detail`, whose values are all strings:

| `detail` | |
| --- | --- |
| `from`, `to` | The states, as in `/readyz`. `from` is the last state recorded, or the healthy one before it; at a start it is `unknown` |
| `detail` | What `/readyz` says of `to` (empty for a healthy state; cut at 512 bytes) |
| `pending`, `witnessed` | Chain records not under a witnessed checkpoint, and those that are |
| `tier3_wait` | `true` or `false`: `CLEARANCE_LEDGER_TIER3_WAIT` |

- **At most one a minute.** A state that flaps inside a minute is recorded by the state the ledger is in when the minute has
  passed, and not at all if that is the one recorded last.
- **At a start** the core records the state it finds if it is unhealthy. Records left waiting since a checkpoint older than
  `CLEARANCE_LEDGER_STALL_AFTER` count as `stalled` from the first second, so a restart can write a `stalled` record and,
  a checkpoint later, its recovery. A ledger that recovered while the core was down, or that a start finds healthy, gets no
  recovery record: the state now is `/readyz`'s, not the last record's.
- **When it cannot be written** (the database down, [chain-suspect](store.md#the-store-internalstore)) the failure is logged and the
  state of the moment is tried again a minute later. [clearance-slack](../slack.md) reads `/readyz` instead, so its message does
  not depend on the record.
- The record itself waits for the next checkpoint like any other.

### Ledger alerts

With chart `core.alerts.enabled` (Beta; it needs `core.metricsListen`), the core's `PrometheusRule` has a
`clearance-ledger` group beside the chain alerts. Like those, they match only this release's series (namespace and
`app_kubernetes_io_instance`). They read the ledger's series, which exist only while the ledger is on, so a core
without the ledger never fires them. Their severity follows the core's own `CLEARANCE_LEDGER_TIER3_WAIT` through
`clearance_ledger_tier3_wait`; there is no chart value for it.

**`ClearanceLedgerStalled`** (critical with `CLEARANCE_LEDGER_TIER3_WAIT` on, warning with it off). The ledger has been
`stalled`, `witness-unavailable` or `witness-rejected` (`clearance_ledger_state{state=~"stalled|witness-unavailable|witness-rejected"} == 1`)
for 15 minutes. The hold counts from the first of the three, so a ledger that moves from `witness-unavailable` to
`stalled` keeps its 15 minutes. The description names the state and the pending records. Critical means tier 3 changes
whose approvals are in are waiting (`holding`, with `evidence_wait`) and stay so until it recovers; warning means nothing
waits, but new evidence is not under a witnessed checkpoint.

- **Confirm.** Read the `ledger` block of the core's `/readyz` (port-forward to the pod): `state`, `detail` (a stalled
  detail names the last failure to add records or to record a checkpoint), `chain` and `witnessed`, and each witness's
  last answer under `witnesses`. The primary signals are `/readyz` and the metrics (`clearance_ledger_state`,
  `clearance_ledger_pending_records`), not the log: during a witness outage the core logs no `ledger:` line for it. What
  appears is the transparency-log library's own lines, such as `publishCheckpoint: newCP: witness policy was not satisfied`
  followed by `failed to post to witness at "<url>": ... context deadline exceeded`, repeated each round. The `ledger:`
  lines (`ledger: checkpoint witnessed`) return when it recovers.
- **Usual causes.**
  - *A witness down or unreachable* (`witness-unavailable`; the witness shows `unavailable` with `request failed` or
    `HTTP 5xx`): its pod, its network path (NetworkPolicy egress from the core), its TLS. Checkpoints resume when it
    answers.
  - *A witness rejecting* (`witness-rejected`; the detail says why): a witness that does not trust the log key (403, after
    a key change it was not told of), one that does not know the log (404), or a log that was truncated, rewritten or
    forked (409, 422). The last is a tamper signal: treat it as [chain-suspect](store.md#the-store-internalstore) until explained.
  - *The store failing* (`stalled`, the detail says `recording a checkpoint: ...`; `ClearanceLedgerCheckpointFailing`
    usually fires too): statement timeouts or the database down.
  - *A backlog draining after recovery*: `clearance_ledger_pending_records` falls round by round; the alert clears once
    the state is `checkpointing` or `current`.
- Turning `CLEARANCE_LEDGER_TIER3_WAIT` off lets waiting tier 3 changes clear by policy without a checkpoint; it is
  the outage knob, not a fix, and the alert drops to warning.

**`ClearanceLedgerCheckpointFailing`** (warning). The core failed to store a witnessed checkpoint or to mark the records
under it (`rate(clearance_ledger_checkpoint_failures_total{reason=~"store|mark"}[5m]) > 0`) for 10 minutes. Witness
failures are left to `ClearanceLedgerStalled`, so one flapping witness of several, with the quorum still met, fires
nothing.

- **Confirm.** The `reason` label says which. The core log has `ledger: recording a checkpoint failed` (`store`) or
  `ledger: marking records checkpointed failed` (`mark`) with the database's error; `/readyz` may still say `current`
  while only the marking fails (the gate settles from the stored checkpoint).
- **Usual causes.** The database: statement timeouts, the database down, failing over or overloaded. A `mark` failure
  only delays records from reading `checkpointed`; a `store` failure stops checkpoints and, left long enough, stalls the
  ledger.

### The witnesses are asked at every start

A database restored from an old copy looks healthy from the inside: every hash link is right, and it does not know
which records it lost. The witnesses know. So with the ledger on, a starting core sends each witness of its policy the
last witnessed checkpoint in the database, and asks before it writes a record, signs anything or makes a key. All are
asked at once, each with the 20 s witness timeout. Only the schema migrations come before: the core needs the tables
to read them.

| The witness's answer | What the core does |
|---|---|
| It holds the same checkpoint | Starts. |
| It cosigned more records than the chain holds | Records are missing. The core starts in [chain-suspect](store.md#the-store-internalstore): the marker names the witness and both sizes, every write is refused, `/readyz` answers 503, and reads work on the pod itself. |
| It says it cosigned a different tree of the same size, as `clearance-witness` does | The same: chain-suspect. |
| It cosigned more than the stored checkpoint, and the chain holds that many records | Starts, and logs it. This is normal after a crash between the witness's answer and the write of the checkpoint. |
| It holds less than the stored checkpoint | Starts, with a warning that names the witness: the witness lost its state. |
| It does not answer, or refuses the question. A plain 409 or a 422 from another witness is a refusal, even when it means a different tree | Starts, and asks again about every 10 s. Until it answers, it is asked before each checkpoint it is sent. A later answer is still compared with the length the chain had at the start, and a finding then puts the running core in chain-suspect. |

One finding from one witness is enough, whatever the quorum says. After a finding the core does not open the log: it
adds nothing to it, makes no log key and sends no checkpoint. A finding that comes later, in a core that already
serves, stops the log's signer and the [sync sender](ledger-keys.md#the-sync-sender-c-26) too, before the next
request; what they sent before it cannot be taken back. If the records are lost for good, see [When the records are
gone for good](../backup.md#when-the-records-are-gone-for-good). The core logs one line for each witness, and
`ledger.comparison` in `/readyz` says how it stands. In chain-suspect `/readyz` has the state, the record and the
reason instead. With no witnessed checkpoint in the database, as in a new install or a restore of a backup from before
the first one, there is nothing to ask about: the state is `not-possible`, and the core starts and writes, whatever
the witnesses hold and also with the setting below.

**To wait for the witnesses**, set `ledger.requireWitnessAtStart` (`CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START`). The
core then refuses every write until each witness has answered. Reads work, `/readyz` answers 503 with the names, and
every request other than a GET or HEAD gets a 503 with `Retry-After`. Writes open
without a restart. The price: a witness that is down when the core starts stops the gate. A witness that refuses the
question counts as one that has not answered. So before you use this with a rotated log key, check that each witness
still trusts the key that signed the last checkpoint.

**What it does not prove.**

- The size a witness answers with is not signed. Whoever can answer in a witness's place can make a starting core
  refuse writes. They cannot make it accept anything a real witness would not: records, keys and cosignatures are
  checked as before. Use `https` for a witness outside the cluster.
- A witness that lost its state, or that is silent, says nothing about missing records.
- `more than the stored checkpoint, and the chain holds that many` compares sizes only. So a core that lost records
  and has since written more than it lost starts, as before. The next checkpoint carries the proof, and the witness
  refuses it if the records differ.

### How large the chain grows

The records are in PostgreSQL, so plan that disk first: **about 3 kB for each record, indexes included.** In a compressed dump of the
database it was about 180 bytes a record.

This is one measurement, in a lab in January 2027: about 2.92 million records took 8.8 GB (1.4 GB of it indexes), and the dump of the
whole database 535 MB. Your number can differ. Records of large changes are larger, and [two metrics](configuration.md#evidence-size)
show the size of yours. Nothing deletes old records, so the chain only grows. [How many records](../start/installing.md#how-much-disk) a
call, a deployment or an observed change makes is in the preflight.

[The load test](../install/chart.md#sizing-writes-and-the-ledgers-catch-up) shows more, about 4.6 kB for each record (4.3 GiB per million): it
measured just after every row had been updated and before Postgres had cleaned up the old copies, so it counts many rows twice.

**The ledger's volume, calculated and not measured.** For each record the log keeps an entry of 34 bytes and a hash of 32, and a little for
the tree above them: about 66 bytes. They are in files of 256 records, which take whole blocks of 4 KiB, so about 80 bytes on the disk. The
default volume of 1Gi then holds about 13 million records. A file system with a fixed number of files can be full sooner: ext4 with its usual
settings has room for about 8 million records in 1Gi.

### The volume, and rebuilding it

Tessera has no PostgreSQL driver, so the log's tiles are files on a volume. **The chain in PostgreSQL stays the source
of truth and the volume is a rebuildable copy of its hashes.** On start (`ledger.Open`), after the comparison above
found nothing, the core:

1. refuses if the chain holds fewer records than the last checkpoint a witness signed (the chain was truncated or restored
   from an older copy: `ErrChainBehind`), or fewer than the volume holds;
2. compares the entries the volume holds with the chain's record hash of the same seq and **names the first altered row**
   (`*AlteredRow`: seq, the hash the chain holds, the hash the ledger committed to). When the store started from a signed
   verified checkpoint (FS-4) this audits only the entries from that checkpoint's count; otherwise it audits from record 0;
3. writes the chain's record hashes the volume lacks to it, in seq order, until it matches the chain (a stale volume is caught
   up reading only the missing records; an empty or lost volume is rebuilt entirely, and **that start reads the whole chain
   and is slow**, in proportion to the chain's length: it has to be, to serve). A rebuilt or from-scratch volume's root must
   equal the root computed from the chain independently;
4. when the store did not start from a checkpoint, computes the root of the chain's first *N* records, where *N* is the last
   witnessed checkpoint's size, and **refuses to serve if it disagrees with that checkpoint's root** (`ErrRootMismatch`): a
   rebuilt volume reaches the same root, so the checkpoint a witness already signed still matches; a chain that was
   rewritten does not.

A start from a verified checkpoint therefore takes time in proportion to the records added since it, not to the chain: it
reads the chain only from the checkpoint's count or from the volume's size, whichever is lower, so the records it has not
audited and any the volume lacks (a volume restored from an older copy is caught up from its own size; it reads no record
below the checkpoint's count only when the volume already holds that many). It does not recompute the witnessed root from
every leaf, nor compare the extended volume's root with the chain's. The refusal in step 1 (`ErrChainBehind`) stays a
constant-time check. What a short start leaves out is done by the background verification (FS-5): each pass also audits
every volume entry against the chain from record 0, compares the volume's tree root, read from its own hash tiles at the size
it audited, with the chain's root at that size (an inconsistent hash tile), and compares the chain's root at the last
witnessed checkpoint with that checkpoint's root. Records added during the pass are not compared, so growth is never a
finding. An altered entry (`AlteredRow`), a root mismatch (`ErrRootMismatch`) or a chain shorter than the volume or than the
last witnessed checkpoint (`ErrChainBehind`) puts the core in chain-suspect, the same state as a bad record (below), with the
seq of the altered entry, or of the last record of the tree the finding compared, in `/readyz`. Until that first pass has
passed (`clearance_chain_verified_count` above 0), a core started from a checkpoint serves without these checks.

A start from genesis does not start with a chain that disagrees with the last witnessed checkpoint (step 4). A start from a
verified checkpoint does not make that comparison. It serves only if the retained volume passes its startup audit (a rewrite
inside the audited range returns `AlteredRow` at start); for a rebuilt (empty or lost) volume, or a rewrite below the audited
range, it serves, and the first background pass finds the mismatch and enters chain-suspect. A witness that is merely down does not stop a start (the checkpoint
of the rebuilt tree is sent when it returns; the witness answers with its own size and the log sends the proof from there).
The checkpoints in `clearance_ledger_checkpoints` are what lets a lost volume be checked: they live with the chain.

The core is one replica on a ReadWriteOnce claim, so the chart's Deployment is `Recreate` (it always was: the chain's
single writer). With `ledger.enabled=false` the chart renders exactly what it did before: no claim, no variable, no mount.

### Keys

The log key is an Ed25519 signed-note key, and where it comes from is `CLEARANCE_LEDGER_KEY_SOURCE` (chart `ledger.key.source`).

**The shared rule with `clearance keys init` (N-2).** The source decides who creates the key. With `source: minted` (any
mode; the hosted-recorder preset will allow only this) the core mints the key on first start, and `clearance keys init`
must not create one. With `source: file`, the default, `clearance keys init` (or `clearance ledger keygen` today) creates
it. `clearance keys init` does not exist yet; when it lands it skips the ledger key whenever the chosen source is minted.

**`file` (default, exactly the earlier behaviour).** Never generated by the core and never printed. `clearance ledger
keygen --name <origin> --out <file>` writes the log key (mode 0600, never over an existing file) and prints the public
key; the chart mounts the Secret read-only. **Rotating a file key** keeps the name and changes the key: put the old vkey
in `CLEARANCE_LEDGER_RETIRED_KEYS_FILE`, add the new vkey to every witness's logs file *first*, then switch
`CLEARANCE_LEDGER_KEY_FILE`. Checkpoints the old key signed still verify (the retired vkey), the witnesses accept both,
and every old entry is provable against a checkpoint the new key signed (`Log.Prove`, `ledger.VerifyProof`): the entries
and the tree do not change, only who signs the head.

**`minted` (C-19).** At start, after the database migrated and the writer lock is held, the core looks in
`clearance_ledger_keys` for the log's keys.

1. None: it makes an Ed25519 key with `crypto/rand` (no custom crypto), wraps it as a signed-note secret key under the
   origin, **stores the private half first**, then in one transaction inserts the public row and appends a
   `ledger.key.mint` record to the chain (key id, origin, public key, `not_before`, the verifier key; never the private
   half). The key id is `k` plus the first 16 hex of the SHA-256 of the raw public key, so it is never reused. If the
   process dies after the store and before the row, the next start finds the stored private key for the next generation
   and **adopts** it (the id is derived from the key, so the check is exact): never a second key. The key store is
   create-only, and the table refuses a second open key, so even a lock bug cannot mint two.
2. One exists: it loads the private half from the key store and checks it is that key. A missing or foreign private half
   stops the start; the core never replaces a key quietly.
3. It signs checkpoints with the key in use (the key whose `not_before` has come and whose `not_after` has not; during a
   rotation the pending key's private half is loaded too, so the switch needs no restart) and verifies with every key in
   the table, so retired keys keep their checkpoints verifiable. `CLEARANCE_LEDGER_RETIRED_KEYS_FILE` is refused with `minted`.

The private key is never printed, logged, put in a metric or `/readyz`, or returned by a route; errors name the store and
the key id, not the bytes. The table's rules are enforced by the store, in its transaction, and each has a test with its
refusal (the same suite runs on the in-memory store and on PostgreSQL):

- exactly one key has a null `not_after`: the newest (the key in use, or, during a rotation, the pending key);
- at most one key (the pending one) has a `not_before` in the future, and while it does the key in use already carries
  `not_after` equal to that `not_before`, so the published periods never overlap and never leave a gap;
- rows are immutable except `not_after`, which changes once, from null, in the transaction that adds the key replacing it
  (`RotateLedgerKey`); the store has no other way to change or delete a row;
- a key id is never reused (it is derived from the key), a generation is never reused or lowered, and the log holds at
  most 1,000 keys.
