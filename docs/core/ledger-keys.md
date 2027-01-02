---
summary: "Rotating the ledger's log key, the witness, the local anchored checkpoint, what is not built, and the sync sender, sync receiver and hosted-recorder mode."
brief: >-
  Rotating the log key needs the minted key source and one rule: witnesses learn the new key before it signs. The
  witness is a C2SP tlog-witness in its own binary and image. The local anchored checkpoint stays as the chain
  verifier's own state. It lists what is not built, then covers the sync sender that mirrors a sealed chain to a
  receiver, the receiver that takes batches from a registered appender, and the hosted-recorder mode.
audience: [operate, audit]
depth: 3
component: core
---

# The Go core: rotating the log key, the witness and sync

## Rotating the log key

Rotation needs `ledger.key.source: minted`; with `file` the route answers `404` saying so and the key is rotated by hand
(above). It is one operation with three triggers, and one rule: the witnesses learn the new key **before** it signs.

**Routine.** An admin (`CLEARANCE_ADMINS`, or a delegate naming one) calls `POST /v1/ledger/keys/rotate` (body `{}`, or
`{"reason": "..."}`), or runs the ledger arm of the one rotation command:

```
clearance keys rotate --ledger [--reason TEXT] [--yes]
```

The core mints the next key (generation N+1, its private half stored first, as at first start), and in one transaction
inserts it with `not_before = now + rotationLead` (`CLEARANCE_LEDGER_KEY_ROTATION_LEAD`, chart `ledger.key.rotationLead`,
default 10m, 1s to 168h), sets the key in use's `not_after` to that same instant, and appends a `ledger.key.rotate` record
to the chain (the principal, the new and the replaced key id, the verifier key, `not_before`, `emergency`, the trigger;
never the private half). The answer is the new key id, the replaced one, `not_before` and the record's `seq`.

`GET /v1/ledger/keys` then lists, oldest first, the replaced key with a `not_after`, and the pending key with a
`not_before` in the future and `not_after: null`; both carry the same instant, which is what the cloud adapter's
`ApplyCellKey` closes the open key at. The core signs checkpoints with the old key until `not_before` and with the new key
from it, switched by the clock with no restart and no event (the expiry loop also loads any key another path recorded). A
checkpoint from before the switch verifies with the old key and one from after it with the new key; the log is one tree
throughout, so every record, from before and after the switch, proves against a checkpoint of the new key.

**One at a time.** A rotation while another is pending (its key has not started signing) answers `409` naming the pending
key and when it starts; so does a log that already holds 1,000 keys. A routine rotation cannot be speeded up, but an
emergency one can supersede it (below).

**Key generations.** The `secret` store's Role reads back generations 1 to `ledger.key.generations` (default 16), so the
chart passes that number to the core as `CLEARANCE_LEDGER_KEY_GENERATIONS` and a rotation past it is refused with `409`
before anything is stored: the core could create that Secret and never read it again. Raise the value first (the Role
follows it).

**On a schedule.** `CLEARANCE_LEDGER_KEY_MAX_AGE` (chart `ledger.key.maxAge`, 24h to 8760h, core default unset: never):
the expiry loop starts a routine rotation, recorded as `trigger: scheduled` with principal `core`, once the key in use is
older than that (measured from its `not_before`) and none is pending. A failure (the key store down) is logged and
retried at the next turn. The hosted cell sets 8760h.

**Emergency.** For a key that may have leaked: `clearance keys rotate --ledger --emergency --reason TEXT` (`POST ...
{"emergency": true, "reason": "..."}`; the reason is required). The new key's `not_before` is now, with no lead, and the
old key's `not_after` is the same instant (a key minted in the same second starts the new one a second later). The
ledger signs with the new key from the next checkpoint. **A witness that has not learned the new key rejects its
checkpoints until it does**, so the ledger reports `witness-rejected`, nothing is published and tier 3 changes wait per
`ledger.tier3Wait`: add the new key's vkey (from `GET /v1/ledger/vkeys`) to every witness's logs file first if you can, and
expect the wait if you cannot. List the replaced key's vkey and its checkpoints as suspect. A revoked-key flow for log keys
(like `POST /v1/keys/{kid}/revoke` for token keys) is not built.

**The cutover rule.** An emergency rotation is a cutover of the signing key, and it follows one rule: *a signature whose
key hash was taken before the cutover completes with that same key; every key hash taken after it gets the new key.* So a
checkpoint being signed at that instant is a valid signature of the old key (the old key's verifier stays published, and
the old key is already suspect), and a hash and signature from different keys never happen. The cutover blocks new
signatures, waits up to 2 seconds of real time for the ones in flight (the clock is injected elsewhere, but a signature in
flight is a goroutine between two calls that take microseconds), reads the clock, commits the rotation and installs the new
key before signing resumes. If a signature is still in flight when the bound passes, the rotation commits anyway, a warning
is logged, and that signature still completes with its own key. The rotation's chain record (`ledger.key.rotate`,
`emergency: true`, its `not_before`) marks the cutover.

**Emergency over a pending rotation.** An emergency rotation while a routine one is pending supersedes it (a routine one
still gets `409`). In one transaction: the pending key's `not_after` becomes its own `not_before` (a zero-length period: it
never signs, and the row stays for the record, so `GET /v1/ledger/keys` and `/vkeys` still list it); the key in use's
`not_after` is shortened from the pending key's `not_before` to now (the one place a `not_after` that is set ever changes,
and only to an earlier instant in this path); and the emergency key is added with `not_before` now. The chain record is
`ledger.key.rotate` with `emergency: true` and `supersedes: <the pending key id>`, and the answer carries `supersedes`. The
signing ring drops the superseded key at once and a restart loads the same state, so it can never sign. An emergency
while an emergency key is itself still pending (only possible for the one second when the key in use was minted that same
second) has nothing to shorten and answers `409`. **The cloud adapter refuses the zero-length period**: it requires
`not_after` after `not_before`, so until it accepts equality, a cell's key list that includes a superseded key cannot be
recorded by it.

**Witnesses.** The core makes no call to a witness: a witness that has not learned a key rejects its first checkpoint (403,
`witness-rejected`, as for any key it does not trust), the core publishes nothing it rejected, and a tier 3 change waits
per `ledger.tier3Wait`. The lead exists to avoid that. For a self-run witness the lead is the window to add the new vkey to
its logs file (`clearance-witness --logs-file`, one vkey per line; several lines under one log name are a rotation in
progress). For a hosted witness the rule is the cloud's: **a hosted witness learns a pending key from the cloud's own record
of cell keys, never from the core**, and accepts a pending key only while its `not_before` is still at least the minimum
witness notice away when it learns it. So `rotationLead` must be at least the cloud's key-pickup interval plus that minimum
notice plus a margin, or a valid rotation can reach its `not_before` before the witness has the key. Emergency rotations
stay an operator step on a hosted witness.

**The `secret` key store.** A Kubernetes Secret `<prefix>-<N>` (N is the key's generation, 1 for the first, stored with the row in `clearance_ledger_keys.generation` and unique in the table: the Secret is looked up by it, never by the row's place in an ordering) in the core's
own namespace (the service-account namespace file), written with the core's own token, create-only, labelled, never
updated or deleted, and read back by the same name (fields `skey` and `key_id`). The chart renders a namespaced **Role**
(not a ClusterRole) and RoleBinding only when `ledger.key.source` is `minted`: `create` and `get` on `secrets`, bound to
the core's ServiceAccount only. Kubernetes cannot narrow `create` by name, but `get` is limited with `resourceNames` to
`<prefix>-1` to `<prefix>-N` (`ledger.key.generations`, default 16, at most 1000), so the core can read no other Secret in
its namespace (the first name is known before the first mint, so a first start and crash recovery can both check it).
That grant is real: whoever runs code as the core's ServiceAccount can create Secrets in that namespace.
**Plainly: with `create` on secrets, the core can obtain tokens of other ServiceAccounts in its namespace, unless the
token-Secret admission policy below, or an equivalent cluster policy, is in place.** `create` cannot be narrowed by name or
type: with the core's token an attacker can create `<prefix>-2` as a `kubernetes.io/service-account-token` Secret annotated
for another ServiceAccount in the namespace, and read the token back with `get` (the `get` rule's `resourceNames` allow that
name). The Go-side check does not stop this: the core refuses to adopt any Secret that is not of type `Opaque`, but that
guards the adoption of a log key only, not this path (an attacker with the token uses the API directly). The control that
closes the path is admission: `ledger.key.denyTokenSecrets: true` renders a ValidatingAdmissionPolicy and binding that deny
CREATE of `kubernetes.io/service-account-token` Secrets by the core's ServiceAccount (matched on
`request.userInfo.username`; every CEL field is `has()`-guarded, so an odd request is allowed rather than refused
cluster-wide; the names carry a hash of the namespace and release, so they do not collide). It is cluster-scoped, so it is
off by default and bound to the release namespace. **A production minted install should enable it, or enforce an equivalent
policy**, and a hosted platform should enforce it cluster-wide for its tenant namespaces, with its own policy if it does not
use the chart's. The cluster must encrypt Secrets at rest. The key lets an attacker forge checkpoints, not
alter the chain (the witnesses hold the last checkpoint they cosigned); a non-exportable KMS-held key is the later target
for a multi-tenant host.

**Publishing the public keys.** `GET /v1/ledger/keys` (the core, and clearance-api from the same table) is public like
`GET /v1/keys`: it is public key material, and exposure is a deployment decision (a NetworkPolicy), not an application one.

```json
{"keys":[{"key_id":"k0123456789abcdef","public_key":"<base64 of the raw 32-byte Ed25519 key>",
          "not_before":"2026-11-28T10:00:00Z","not_after":null}]}
```

`keys` is oldest first and holds every key that ever signed, retired ones included, so old checkpoints stay verifiable.
Times are RFC 3339 UTC; `not_after` is `null` for the newest key: the key in use or, during a rotation, the pending key (its `not_before` is still ahead, and the key in use then has that instant as its `not_after`). The field set is exactly these four (a consumer decodes
it strictly; the origin is in the vkeys form), pinned by a golden file (`internal/server/testdata/ledger-keys.golden.json`)
and the contract. `GET /v1/ledger/vkeys` is the same keys as `text/plain`, one C2SP vkey per line, oldest first, under
the origin: the file `clearance verify --log-keys` and a witness's logs file take. Both answer `503
{"error":"ledger key not minted"}` until a key exists (a GET never mints; a consumer treats it as "not yet"), and `404`
on the core when the key is not minted by the core (`source: file`). They send `Cache-Control: no-cache` and an `ETag` of
the body, and honour `If-None-Match`. clearance-api has no ledger configuration of its own, so on a `file` install its
answer is a `503` that never ends.

## The witness (`clearance-witness`)

A C2SP tlog-witness in its own binary and image (`ghcr.io/jfillman/clearance-witness`, `cmd/clearance-witness`), because
it is worth something only run by someone the log's operator does not control. It holds, per log it knows, the latest
checkpoint it cosigned (a state file on a volume, written atomically; a witness that forgets can be rolled back) and
answers `POST /add-checkpoint`: 200 with the cosignature when the checkpoint extends the one it holds (a valid
consistency proof) or repeats it; 409 with its size (`text/x.tlog.size`) when the sender's idea of that size is wrong,
or plain 409 for another tree of a size it already cosigned; 400 for a checkpoint older than the sender claims to hold;
403 when no log signature under a trusted key verifies; 404 for an unknown log; 422 for a bad proof. Its signing key is
a signed-note secret key in a mounted file (`--key-file`); `--logs-file` lists the logs' vkeys, `--state-file` the
state. The chart is `charts/clearance-witness`; `fullnameOverride` and `persistence.existingClaim` let it adopt an existing
witness and its state file (see "Adopting an existing witness" in the chart README). For example: one witness in a separate cluster, with its own key; the policy on the deployment lists it as `witness <name> <its cosignature vkey> https://<host>`.

## The local anchored checkpoint

`evidence.Checkpoint` (count and head) is **not retired**: it is the chain verifier's own state, and
`clearance chain verify --anchor <count>:<head>` and `evidence.VerifyAgainst` are the only defence against truncation
while the ledger is off, which is the default. Removing them with the ledger off would remove a protection from a running
deployment. With the ledger on they are superseded (the witness anchors the chain from outside the database) and still
work. Retiring them is a decision for a release after the ledger has been on in a live deployment.

## What is not built

- **No "every N records" trigger.** Tessera's checkpoint cadence is a time interval; a checkpoint is signed when the log
  has grown and the interval has passed. The brief's "every N records or every minute" is the minute.
- **A `clearance ledger verify` command** (an offline audit of a volume against a database). The audit runs at start, and
  `Log.Audit` is the same check in process.
- **One witness protocol only**: the add-checkpoint form Tessera's client speaks. A witness network's other protocol
  versions are not implemented.
- **The log is not served.** The tiles are on the volume; nothing publishes them over HTTP yet, so a third party cannot
  fetch a proof from Clearance (`Log.Prove` is in process). The evidence packet ([packet.md](../packet.md)) gets round this
  without serving the log: entry *i* is chain record *i*'s hash, so `ledger.Tree` builds the same inclusion proof from the
  chain's hashes alone (tested equal to `Log.Prove`), and `ledger.ParseCheckpointNote` verifies a checkpoint without a log.

## The sync sender {#the-sync-sender-c-26}

A core can mirror its sealed chain to a receiver of the [sync protocol](../sync/sender-and-verifier.md#the-sender): a second Clearance core, or
anything in front of one that speaks the same routes. It is **off by default** (`CLEARANCE_SYNC_SEND`, chart
`sync.send.enabled`), and it only reads. The chain is the queue, so the sender takes no lock the decide path takes, writes
no row, and a receiver that is down, slow or refusing changes no decision and no record. Where it is, what it has sent and
why it stopped (if it did) are in `GET /readyz` under `sync`, which never makes the core unready:

```json
"sync": {"enabled": true, "stream": "site-a", "binding": "checkpoint", "state": "sending",
  "chain": 9120, "sent": 7500, "attested": 7500, "lag_records": 1620, "lag_seconds": 42,
  "batches": 15, "records": 7500, "throttled": 1, "halvings": 0, "retries": 2, "refusals": 0,
  "last_success": "2026-11-29T10:00:00Z"}
```

`state` is `current`, `sending`, `waiting-for-checkpoint`, `backoff` or `stopped` (with `stopped_code`;
`chain-suspect` there means a witness found that records are missing, so the sender sends no more of this chain). The
counters and the lag are the sender's metrics; the core has no `/metrics` listener, so they are read here. A binding
of `checkpoint` needs the [evidence ledger](ledger.md#the-evidence-ledger-c-3): the core refuses to start with the
sender on and the ledger off unless the binding is `none`. The ledger's part is `Log.ConsistencyTo(n)`: the RFC 6962
consistency proof from size `n` to the latest signed checkpoint, with that checkpoint.

## The sync receiver {#the-sync-receiver-c-24}

A core can take batches of claimed `audit.event` entries from a registered appender at
[`POST /v1/sync/entries`](../sync/receivers.md#the-entries-receiver). It is **off by default** (`CLEARANCE_SYNC_RECEIVE`, chart
`sync.receive.enabled`), is never open (the core refuses to start with it on unless a provider has `routes: ["sync.entries"]`
or `CLEARANCE_ADMINS` or `CLEARANCE_SYNC_REGISTRARS` names someone, and with `--insecure-dev-auth`), and every one of its settings with it off is refused.
Each entry becomes one record in the core's own chain, sealed with the appender's name; a key it already holds is a
duplicate and appends nothing, but only if the entry is the same: a held key is `duplicate: true` when its stored `audit` and `source.sent_at` equal the entry's, and `key-reused` (the batch stops at that entry, nothing after it is stored, and it is not an acknowledgement) when either differs. Its counters are in `GET /readyz` under `sync_receive` (requests by result, batch sizes, the
writer queue), which never makes the core unready; the core has no `/metrics` listener. Settings: `CLEARANCE_SYNC_MAX_ENTRIES`,
`CLEARANCE_SYNC_MAX_BODY`, `CLEARANCE_SYNC_MAX_RECORDS`, `CLEARANCE_SYNC_MAX_STREAM_BODY`, `CLEARANCE_SYNC_RATE`,
`CLEARANCE_SYNC_MAX_QUEUE`, `CLEARANCE_SYNC_REFUSAL_INTERVAL`, `CLEARANCE_SYNC_REGISTRARS`, and `CLEARANCE_SYNC_WITNESS_KEYS_FILE` with `CLEARANCE_SYNC_WITNESS_MIN`
(verify witness cosignatures on mirrored checkpoints; unset, nothing is checked: [sync.md](../sync/receivers.md#witness-cosignatures)).

With the receiver on, the core also keeps **mirrored streams**: verified, verbatim copies of other chains, registered by an
admin (`CLEARANCE_ADMINS`) or a [registrar](../sync/routes.md#registrars) at `PUT /v1/sync/streams/{id}`, written at `POST /v1/sync/records` and `POST /v1/sync/checkpoints` by the
stream's registered principals, and read at `GET /v1/sync/streams/{id}` (the core and clearance-api) and
`GET /v1/sync/streams/{id}/records` (clearance-api) by those principals, the stream's read-only `readers` and admins. A mirrored record is held beside the core's chain and never in it; each accepted
batch is committed to by one `sync.accepted` record in the core's chain, and `clearance verify --stream` checks a copy from the
database. [sync.md](../sync/receivers.md#the-mirrored-stream-receiver) is the contract.

## The hosted-recorder mode {#the-hosted-recorder-mode-c-21}

`CLEARANCE_MODE` (chart `mode`) is `standard` (the default, and exactly the core described everywhere else in this document) or
`hosted-recorder`. The second is a validated preset, not another code path: a core whose job is to keep a verifiable record,
not to decide. It holds the evidence chain and its ledger, signs checkpoints with a key it minted, takes records at the
[entries receiver](../sync/receivers.md#the-entries-receiver) and serves the read side. It refuses to start unless:

- the ledger is on (`CLEARANCE_LEDGER_DIR`);
- the log key is minted (`CLEARANCE_LEDGER_KEY_SOURCE=minted`): the operator never holds a recorder's key, so a key file is refused;
- the entries receiver is on (`CLEARANCE_SYNC_RECEIVE=true`);
- `--insecure-dev-auth` is not set;
- no clearance token signing key (`CLEARANCE_SIGNING_KEY_FILE`), GitHub App or HCP Terraform run task is configured: the mode issues no token and registers no change.

Every route that makes or records a decision, registers a change or issues a clearance token answers `501` (authentication runs first, so an anonymous request to a route that asks for a bearer token is a `401`; `GET /v1/keys`, `POST /v1/github/webhook` and `POST /v1/terraform/run-task` ask for none, so any caller gets the `501`, before any signature check, and learns only the mode, which `/readyz` already says) with a body naming
the mode and `"code": "not-in-this-mode"` (`Decides` in the route table, one gate for all, and a test that fails for a route
nobody classified): `POST /access/v1/evaluation`, `POST /v1/decisions/{id}/outcome`, `POST /v1/clearances` and its `clear`,
`deny` and `outcome`, `POST /v1/breakglass` and its `close`, the observation resolutions, `POST /v1/provenance`,
`POST /v1/records` of kind `deploy.exception`, `deploy.degraded` or `deploy.outcome` (the gate acts on them: an exemption is a decision, an outcome is set on a change; every other kind is recorded as sent; the route is not marked `Decides` because only these kinds are refused, so the handler checks the kind itself and a test enforces it), `POST /v1/statements` and `GET /v1/statement-keys` (verification statements are signed with the token signer, which this mode does not have),
`GET /v1/keys`, `POST /v1/keys/{kid}/revoke`, `POST /v1/github/webhook` and `POST /v1/terraform/run-task`. The core also
refuses to start with the GitHub App or the HCP Terraform run task configured, and does not run the maintenance steps that decide (the expiry of holding changes, token refresh, break-glass reconciliation, settling changes that waited for the ledger).
What stays is what keeps and serves evidence: `POST /v1/records`, the entries receiver, the ledger, packets and statements,
the published definitions, targets and protection, and the reads of stored state (`GET /v1/clearances/{id}` and `.../wait`). `GET /readyz` reports
`mode` (`standard` or `hosted-recorder`) in both modes. `database.auth` may be `password` or `iam`. The chart refuses the same
combinations at render time (it never sets `--insecure-dev-auth`, so that one is the core's alone).
