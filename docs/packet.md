---
summary: "The evidence packet: for a date range and scope, a canonical JSON document plus CSV and PDF views built only from the chain, checkable offline."
brief: >-
  An auditor asks what changed in a period, who or what cleared it, what landed that nobody cleared, and how
  they know you would have seen it. The packet answers for a date range and scope, built from the evidence chain
  and nothing else, by the clearance packet job. packet.json is canonical, with sorted keys; the CSV files and
  PDF are projections that print its numbers and sentences only. A coverage statement lists every state, even at
  zero. The page describes the directory, each section, freeze and incident reports, control mappings with an
  OSCAL component definition, and what an offline verifier can and cannot do. Verifying is a separate page.
audience: [audit]
depth: 3
component: trust
ids: [C-5]
---

# The evidence packet

An auditor asks one question about a period: what changed, who or what cleared it, what landed that nobody cleared,
and how do I know you would have seen it. The packet is the answer for a date range and scope, built from the evidence
chain and nothing else, in three forms and with the originals needed to check it without asking Clearance.

Status: **Built** (C-5; the offline verifier is C-4, built: [verify.md](verify.md); handing a packet to a recipient is P-1: [assurance.md](assurance.md)). Run it as a job: `clearance packet`.

## What you get

- **One canonical JSON document** (`packet.json`, keys sorted, the same bytes for the same records) that is the
  packet; the CSV files and the PDF are projections of it and print its numbers and its sentences, nothing more.
- **A coverage statement that cannot lose a state.** Total records, every coverage state (all six, at zero too), every
  assurance state, the degraded windows, and each observed scope's health. A state with no records is listed with a 0,
  because a state left out reads as "none".
- **No clean list on a blind window.** The sentence "No exceptions detected" is printed only beside a window in which
  every observed scope had a collector whose feed was healthy for the whole of it. A feed that stops makes a blind
  window; a scope with no collector prints **blind**; no scope at all is blind. Otherwise the empty list says why it is
  not a clean one, and so does an empty list beside an exception or outage that [does not count](#reports-that-are-not-counted).
- **Assertions that rest on verified fields only.** Control mappings are data; a record that supports an assertion only
  through a field the writer merely claimed is counted as `claimed_only` and is not support.
- **Argo CD and Terraform side by side.** A change's subject is a rendered manifest tree or a saved plan; the packet
  prints the kind and the digest of each in the same table, and an outcome names who reported it (the registered
  provider and its `conformance`, or `clearance` when the core wrote the record itself).
- **Verifiable offline.** The packet carries the stored records as they were hashed, an inclusion proof for each record
  under the witnessed checkpoint, the checkpoint with its witness countersignatures, the public keys it is checked
  with, and the change attestation bundles. When the ledger is off, it says so in so many words.

## Running it

```sh
clearance packet --dsn "$CLEARANCE_DSN" --out ./packet-2026-10 \
  --from 2026-10-10 --to 2026-11-09 \
  --scope aws-111 --scope k8s-prod \
  --ledger-log-keys log-vkeys.txt --ledger-witness-policy witness-policy.txt \
  --signing-key oscal-signing-key.pem
```

It opens the database read-only, reads the chain from genesis (**verifying it as it goes**: a chain that does not
verify makes no packet), and writes the directory, which must not exist or be empty. `--file chain.jsonl` reads a dump
instead of a database (the lab, the tests); it is read once, so it may be a pipe. `--stream <id>` makes [the packet of a mirrored
stream](#a-packet-of-a-mirrored-stream). Flags:

| Flag | Meaning |
| --- | --- |
| `--stream` | A mirrored stream's id: the packet is made from that stream's records, not the store's own chain. Needs a database; with `--file` it is a usage error (exit 2) |
| `--from`, `--to`, `--days` | The window, RFC 3339 or a date; `to` is exclusive, defaults to now and is never in the future; `from` defaults to `--days` (30) before `to`; at most 366 days; records stamped in the current second fall in the next packet; to include them, build after that second ends. |
| `--scope` | An observed scope (account, cluster or workspace), repeatable. None: every scope the chain holds an observation or health record for. A scope you name that has no collector is printed blind |
| `--view` | `packet` (default), `freeze` or `incident`: [the scoped views](#freeze-and-incident-reports) |
| `--title` | The freeze's or incident's name |
| `--app`, `--env`, `--cluster` | Narrow the gate's records (changes, exceptions, break-glass) to one place |
| `--mapping` | A control mapping, `framework/version` (repeatable; default all) |
| `--format` | `json,csv,pdf` (default all three). The originals for offline verification are always written, and `packet.json` always for a `--stream` packet |
| `--ledger-log-keys`, `--ledger-witness-policy` | The ledger's **public** material: the log's vkeys (one per line, key in use first) and the witness policy file. With them the job checks the checkpoint's signatures and copies them into the packet. Without them the packet says the signatures were not checked here |
| `--signing-key` | An ECDSA P-256 PEM key: signs the OSCAL component definition |
| `--reason-file` | A file that gets [one word when no packet is made](#why-no-packet-was-made-in-one-word). Beta, new in 0.81.0 |

`clearance packet oscal --out <dir> [--signing-key <pem>]` writes the control mappings alone, as the published
component definition.

### Why no packet was made, in one word

The command says on stderr why it made no packet, in a sentence that can change with a release, can be long and can quote what
the sender of a stream wrote. A job reads a code instead (Beta, new in 0.81.0): with `--reason-file <path>`, a run that ends with
exit 1 writes one of these and a newline to the file, and nothing else.

| Code | When |
| --- | --- |
| `stream_not_registered` | The database has no stream of this name |
| `stream_anchored` | The stream does not start at its first record |
| `stream_diverged` | The stream is marked diverged: a checkpoint of the sender contradicted the records held |
| `stream_key_unlisted` | Checkpoints or attestations are signed by keys that are not registered now, so they were not checked, and nothing that was checked failed |
| `stream_not_verified` | Any other problem of the stream, a broken chain and records that changed after they were verified included |
| `failed` | Everything else: a malformed time, a flag's file, the database, the disk, a problem of the install's own chain, and a run that was interrupted |

- The code is that of the error the command stopped at, so it always says the same as the sentence.
- **Take a code you do not know as `failed`**: a later release can add one. Take an empty file as `failed` too: a process that was
  killed outright (`SIGKILL`, out of memory) writes nothing, and neither does wrong usage (exit 2). An ordinary stop signal gives
  `failed`.
- When an old key is dropped from a stream, the notes it signed no longer count, and the stored count of attested records is then
  higher than what the other notes give. That alone is `stream_key_unlisted`. The stored count must be what the verified notes
  alone give, or the largest size among the verified notes and the unlisted ones; any other count is `stream_not_verified`.
- A note that is signed by an unlisted key is not compared with the records, because nobody vouches for it. So it is
  `stream_key_unlisted` also when its root does not match them.
- The file is written in place: what was in it is gone, and it is made when it is not there. When it cannot be written, stderr says
  so and the exit code stays 1. On success (exit 0) and for wrong usage (exit 2) it is not touched.

In Kubernetes, name the container's termination message, and the pod's status holds the code. The file is writable for a user that
is not root:

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: packet-site-a
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532}
      containers:
        - name: packet
          image: ghcr.io/jfillman/clearance:v0.81.0 # the first release with --reason-file; an older one ends with exit 2
          args: [packet, --stream=site-a, --from=2026-10-10, --to=2026-11-09, --out=/packets/site-a-2026-10, --reason-file=/dev/termination-log]
          terminationMessagePath: /dev/termination-log
          terminationMessagePolicy: File
          env:
            - name: CLEARANCE_DSN
              valueFrom: {secretKeyRef: {name: clearance-db, key: uri}}
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
          volumeMounts:
            - {name: tmp, mountPath: /tmp}
            - {name: packets, mountPath: /packets}
      volumes:
        - {name: tmp, emptyDir: {}}
        - {name: packets, persistentVolumeClaim: {claimName: packets}}
```

```sh
kubectl get pod -l job-name=packet-site-a \
  -o jsonpath='{.items[0].status.containerStatuses[0].state.terminated.message}'
```

### Memory and disk

The job reads the chain once and does not hold it. Give it disk instead, in two places:

- **Temporary files** in `$TMPDIR` (`/tmp` when unset): about the size of the records from the window's first one to
  the end of the chain, those written after the window included. They hold evidence: their mode is 0600, and they
  lose their names as soon as they are open, so `ls` does not show them and nothing is left however the job ends. In a
  pod, mount an `emptyDir` there, one not backed by memory. The chart renders no such job.
- **The output's file system** gets the packet once. The job writes it in a hidden directory beside `--out`, named
  `.clearance-packet-*`, and renames that at the end, so the directory you named is a whole packet or is not there. When
  the directory exists and is empty, a volume mounted there for example, the hidden one is made inside it and the files
  are moved up, `MANIFEST.json` last.

A job that fails, or is told to end by an interrupt, `SIGTERM` or a hangup, removes what it made. One that is killed
(`SIGKILL`, out of memory) cannot: it leaves the hidden directory. Delete it. While it is inside `--out`, that directory is
not empty and the next run refuses it, with the hidden directory's name in the error. No run deletes it: another job may
be writing there.

What memory still grows with:

- **The chain**: 32 bytes a record, about 64 more for each record a checkpoint covers, and about 40 for each change.
- **The window**: about 9 bytes for each record from its first on, a few small entries for each observation and each
  exception, and what the packet prints (changes, exceptions, policy changes, observation lists, receipts) with its JSON,
  CSV and PDF, each made whole before it is written. A window with many changes is the one that needs memory.

Measured on 2026-12-24, Linux on amd64, 100,000 records of about 1 KB, all in the window: the process had 173 MiB at most from
a file, and 169 MiB from PostgreSQL with a checkpoint.

`clearance verify` refuses a file over 1 GiB ([verify.md](verify.md#memory-and-file-size)). When the job writes one, it prints
a warning on stderr that names the file. The packet is written and the exit code is still 0. Make packets of shorter windows
instead.

## The directory

| File | What it is |
| --- | --- |
| `packet.json` | The canonical packet |
| `packet.pdf` | The PDF presentation |
| `csv/*.csv` | `coverage`, `coverage-scopes`, `observed-changes` (freeze and incident views), `degraded-windows`, `assertions`, `changes`, `human-cleared`, `ai-identities`, `exceptions`, `policy-changes`, `acceptances`, `values` when a change has a readback or declared values, and `reports-not-counted` when there are [such reports](#reports-that-are-not-counted). A cell a spreadsheet would read as a formula is prefixed so it stays text |
| `evidence/records.jsonl` | The originals: every record from the first to the last in the window, plus the context records the statements read (a feed's last health record before the window; the record directly before one of the window's, by `seq`, when it is dated before the window and is not that last one, as records written close together can be dated out of order; the [flips the core wrote](evidence.md) still in force, which those records alone do not show; the assessments, resolutions and verifications of the window's observations), one canonical record per line **with its `hash`**. Drop `hash`, canonicalize, SHA-256: that is the hash |
| `evidence/proofs.json` | An inclusion proof (RFC 6962 audit path) for each carried record the checkpoint covers |
| `ledger/checkpoint.txt` | The latest witnessed checkpoint as published: a C2SP signed note with the log's signature and the witnesses' countersignatures |
| `ledger/log-keys.txt`, `ledger/witness-policy.txt` | The public keys and policy it is checked with, when the job was given them |
| `attestations/<change>.json` | The Sigstore bundle of each change attestation in the packet |
| `oscal/component-definition.json` (and `.dsse.json`) | The control mappings as an OSCAL component definition, signed when a key was given |
| `MANIFEST.json` | The SHA-256 of every other file |

The packet is deterministic: the same chain, window and parameters give the same bytes (no clock in the PDF, none in the
OSCAL document), so a re-run is a check.

## A packet of a mirrored stream

A receiver holds another install's chain as a [mirrored stream](sync.md). Its records are not in the receiver's own
packet. `clearance packet --stream <id> --dsn <receiver's dsn>` makes a packet of them, with the same flags, views and
files:

```sh
clearance packet --dsn "$CLEARANCE_DSN" --stream site-a --out ./site-a-2026-10 --from 2026-10-10 --to 2026-11-09
```

- **It verifies the stream first**, as [`verify --stream`](sync/receivers.md#verifying-a-mirrored-stream) does, up to the head
  read at the start; a batch that arrives meanwhile changes nothing. An unknown or **diverged** stream, or one with any
  problem, exits 1 with the reason and writes no directory. [`--reason-file`](#why-no-packet-was-made-in-one-word) gives the
  reason in one word.
- **An anchored stream is refused** (exit 1, naming the anchor): the records before the anchor are not held, and the
  inclusion proofs are built from every record hash from the first.
- **It says what it is.** `header.chain.stream` is `{id, origin, binding, attested_count, last_record_ts}`, and the PDF and
  `clearance verify` say the packet is of a mirrored stream whose records are registered here as `origin`'s. The
  label is not signed. `packet.json` is always written for a stream, whatever `--format` says.
- **It says where it stops.** The coverage statement gives the seq and time of the last record held, and says that
  anything the sender recorded after it is unknown here. `last_record_ts` (new in 0.81.0) is that time as a field, as the sender
  wrote it, so it need not be a valid time. It is an empty string when the record's `ts` is missing, is no text or has more than
  64 characters, and it is absent only when the stream holds no record.
- **The checkpoint** is the sender's newest one held in full. Its keys are the stream's registered keys unless
  `--ledger-log-keys` is given. Records below its size are `checkpointed`, with proofs; the rest are
  `recorded-not-checkpointed`. The words are "signed by the sender's log". "Witnessed" appears only when you give
  `--ledger-witness-policy` and the checkpoint satisfies it; without that, the control assertion about checkpointed
  records is worded the same way. (The OSCAL file is the mapping's definition and keeps its own wording.)
- **After the last checkpoint** no signature from the sender in the packet covers a record, and the packet says so.
  `clearance verify` of such a packet [exits 2](verify.md).
- **Partial attestations.** When `attested_count` is above the checkpoint's size, the packet says those records rest on
  a partial attestation that it does not carry.
- **No attestation bundles.** A bundle is kept by the install that made the change. They are listed as missing; this
  install's own attestation under the same change id is another install's.
- A stream's packet cannot be [published](assurance.md) to a core (`409`): it was not read from that core's chain.

### Streams a packet does not include

When the chain holds `sync.accepted` records the core wrote, `header.mirrored_streams_not_read` lists each stream as
`{stream, records, head_hash}`, the coverage statement and the PDF say those records are not in the packet, and the
command prints the same line on stderr and still exits 0. The list is read from the chain, so a `--file` dump gives it
too. With no such record the packet is unchanged.

## Sections

**Header.** The view, the window, the scopes and filter, the mappings, and the chain it was read from (count, head,
verified from genesis, the seq range carried).

**Coverage statement.** Total records; records by coverage state (`authorized-and-verified`, `observed-not-attributed`,
`out-of-band-detected`, `coverage-unavailable`, `break-glass`, `attempted-refused`, `recorded-not-gated`) and by assurance state
(`checkpointed`, `recorded-not-checkpointed`, `not-recorded`), and the cross of the two; **degraded windows** (the core
unreachable, from a provider's `deploy.degraded` outage window; a feed blind or degraded; a break-glass window); and the
**observation health** of each scope: the same three-part statement `GET /v1/coverage` answers
([clearance-api.md](clearance-api/observations-and-coverage.md#observations-and-the-coverage-statement-o-1)), built from the same function over
the same records, with `window_verified` true only when there is at least one scope and every one had a collector and a
healthy feed throughout. Each scope prints the statement's **three parts**: (1) *cleared and verified* (the
observations whose latest assessment is `authorized-and-verified`), (2) *seen, not cleared* (by coverage state) and (3)
*could not see* (every stretch a feed was blind or degraded, with its source, reason and seconds, and the audit gaps), then
the **health summary** per source (worst state in the window, state now, blind and degraded seconds, whether it went
stale) and **source integrity**: how many of the window's observations had their source verified, by the delivery's own
verification or by a later `observation.verification` of the same event (the S3 trail's proof of an event EventBridge
delivered first, [observe-aws.md](observe-aws.md)), each counted once. A collector that was stopped is a blind window
for its scope, a collector that kept reporting is a clean one, side by side in the same packet, and a scope with no
collector is printed blind. The numbers are `observe.Build`'s, the function `GET /v1/coverage` runs, so the two cannot
disagree about the same records; the offline verifier rebuilds them ([verify.md](verify.md)).

**Control assertions.** For each mapping, each control's assertions with a status: `met` (every record in the
population supports it), `met-with-exceptions`, `claimed-only` (everything in the population rests on a claimed field),
`not-met`, or `not-evidenced` (nothing to test, a report of its kind that [does not count](#reports-that-are-not-counted), or a window whose feeds could not be verified: an absence of exceptions
supports nothing there). Each carries the population, how many records support it, how many only claim it, how many fail,
and the seqs behind the failures. The evaluators (named in the mapping data) are:

| Evaluator | Population and rule |
| --- | --- |
| `deploy-cleared-before-apply` | Changes with an applied outcome: a clearance, with a verified decision and tier, earlier than the outcome and [not ended before it](#an-apply-outside-its-clearance) |
| `approvals-distinct-people` | Human-cleared changes: [`token.ApproversStatement`](gate.md) holds (all approvals kind `person`, distinct subjects) |
| `outcome-matches-cleared` | Applied outcomes: only a comparison the core made itself (a plan's verified `matched`) counts; a provider's own claim is `claimed_only` |
| `failures-rolled-back` | Failed changes: a rollback is the deploying provider's claim, so it is `claimed_only`, never support |
| `no-unauthorized-changes`, `monitoring-protected` | No out-of-band (monitoring-protection) exception; `not-evidenced` unless the window was verified |
| `records-checkpointed` | The packet's records under a witnessed checkpoint |
| `observation-coverage-healthy` | Observed scopes with a collector and a healthy feed throughout |
| `exceptions-resolved` | Observations seen and not cleared that have a recorded resolution |

**Changes.** One row per change from its `deploy.*` records: app, environment, cluster or Terraform workspace, the
subject (`manifest-tree` or `terraform-plan`, with the digest, and a plan's variable-set hash), tier, the I-1
**operational class** (printed only when the records carry it), state (`applied`, `failed`, `rolled-back`, `denied`,
`revoked`, ...: [below](#the-state-of-a-change)), the request and clearance seqs, the outcome (applied, matched and whether the core compared it, the
health, the error, the claimed rollback) with **who reported it**, and the attestation. A change that failed stays listed
as failed after a rollback. A change whose gate declared an **apply path** (SDK-10, experimental) carries `apply_path` `{declared, status}`
from its records, and the PDF prints `<change>: apply path <declared> (<status>)`, `claimed` or `failed` today (the core records no apply path as verified yet), or
`<change>: no apply path` for a gate that declared `none` ([cli-gate.md](cli-gate.md#the-apply-path)). What a gate's
readback checked of the change is [below](#what-the-readback-checked).

#### The state of a change

A row starts at what the gate had made of the change before the window, and follows the change's records in it. An apply before the window
is not in the row. `expired` also means that a newer change took its place. `degraded` means that a provider let the change through while
it could not reach the core (`deploy.degraded` with `allow`) and the change still waited: it is no clearance. An exception of kind
`attempted-refused` leaves the state as it is, because nothing landed. So does any exception about a change that the gate had already closed, unless the window has an apply of it.

#### An apply outside its clearance

A clearance ends with the change's own `deploy.revoke`, or with a `deploy.exception` about a cleared change. An apply after
that, with no new `deploy.clear`, is not cleared before apply, also when it is a sync of a version that was applied while the
clearance stood. The end changes nothing about an apply before it. The row then keeps the state that the end gave it
(`revoked`, `exception` or `expired`) and not `applied`; its outcome still says `applied`. `clear_seq` and `clear_verified`
stay too: they say which record cleared the change and what that record proves, not that the clearance still stood.

- **Applied before the clearance.** When the window has an apply of a change and, after it, the `deploy.clear` that ended the
  change's wait, the apply is not cleared, whatever was cleared or synced later. The assertion gives the `seq` of the first such
  apply. An outcome that does not say `applied: true` is no apply.
- **A newer version is registered while this one runs.** The core writes a `deploy.expire` and keeps the token until the newer
  one is applied. When the `deploy.clear` names a token, that `deploy.expire` alone ends nothing, and a sync of the running
  version is cleared.
- **No tokens** (the `deploy.clear` names none). There is no `deploy.revoke`, so the order of the records decides. After the
  `deploy.expire`, a sync is cleared if the change was applied before it and no other change was applied on the target since.
  It is not cleared if the change was never applied before. It is claimed only when the window does not show it: an earlier
  outcome does not say whether it applied anything, or an apply between the two is dated outside the window.
- **A late report.** An outcome recorded after the end whose `outcome.started_at` is after the clear and before the end is
  claimed only. The start time is the provider's claim. Without a start time, or with one that does not fit, the order of the
  records decides. Times are compared in whole seconds, and the same second as the clear or the end does not fit.
- **A clearance that ran out at its horizon** has no record of its own, and the `deploy.clear` does not say when the token ends.
  An apply after it therefore counts as cleared.

The assertion's note counts the applies of each kind, and the PDF prints that note when there is one.

#### Who cleared a change

**Human-cleared changes.** One row per change, from the `deploy.clear` that ended its wait, with the approvals that counted: person, subject, issuer, role, delegate, time and the
**kind** the approval route recorded (C-14). The line "approvers: distinct subjects, none automation" is printed by
`token.ApproversStatement` and only when it holds; an approval recorded before the kind existed prints "not provable
from the records". `own_change_check` is on an approver when the record has it
([what it says](gate/people.md#own-change-check)). The PDF prints a line for an approval whose name could not be compared,
or that had no person's name to compare with: "not established whether they cleared their own change". It prints nothing
for `compared`, which does not say that two people were involved, and nothing for an approval of an older release. The CSV
does not have `own_change_check`.

`approval_seq` on an approver is the `seq` of the `deploy.clear` that the person's own approval wrote. Look it up in the
packet's records: the packet carries every record of its window. For the approval that ended the wait it is the row's
`clear_seq`. When the policy wrote that last clear, as after a wait for the evidence ledger, each approval has a record of
its own before it. The field is absent in two cases, and the row's `printed` line (in the CSV `approvers_statement`, and in
the PDF) names the person and says which: "approval recorded before this packet's window" (a packet from an earlier time has
the record), or "no single record of this packet fits the approval" (two records fit it equally, or none does). How the person signed in is in `iss` and `via`: the identity
provider that signed them in, or `delegate:<principal>` for an approval a delegate passed on, whose word for the person
the core took ([approvals name the person](core/tokens.md#approvals-name-the-person)). `unattested` means that no issuer was recorded. The CSV has
`approval_seq` as its last column, and the PDF prints the record and the issuer.

**AI identities.** Each agent that appears on a record in the window: principals, records, allowed and denied, the
changes it proposed, the provenance levels, and the model versions (claimed by the runtime provider).

**Exceptions.** One row per exception, in seven classes, each class always listed with its count, and an eighth, `gate-exemption`, listed only when it has a row:

| Class | Rows |
| --- | --- |
| `out-of-band` | `deploy.exception` of kind out-of-band, drift, untraced-apply or digest-mismatch, and observations seen and not cleared: actor, the diff (expected and observed digests, objects or addresses, the state or the operation), and the resolution (inside a break-glass window, re-cleared at a seq, an observation's or a person's `reverted`/`ratified`/... with its cause, or "none recorded"). A person's resolution of a gate exception (`POST /v1/observations/{seq}/resolution`, newest wins) is the row's resolution, with `cause`, `resolved_by`, `resolution_seq` and `resolution_note` as an observation row has; a break-glass window still shows in `window` |
| `break-glass` | One row per window: who opened it, until when, and how it closed (`breakglass.close`'s report) |
| `attempted-refused` | An operation something tried and a control refused: nothing landed |
| `monitoring-protection` | An operation on the controls that watch the environment, whether or not it succeeded |
| `degraded-mode-auto-clear` | `deploy.degraded` (a provider that let a change land, or held it, while the core was unreachable, with the outage policy it was held to) and the runtime reads posted on recovery |
| `invalidated-token` | `deploy.revoke`: a clearance token that stopped being good |
| `provider-correlation-failure` | An observation whose provider named a grant, plan, task or run and was still left uncleared, and a federated decision that could not be tied to a task. This is a second row for an observation already listed under its own class |
| `gate-exemption` | A platform exemption from the Argo CD agent's gate rule for one Application, until a date (`deploy.exception` kind `gate-exemption`, [gate.md](gate/exceptions.md#gate-exemptions-the-cores-decision)). Listed only when the window has one: a packet without one lists the seven classes above, as before |

When the list is empty the section prints "No exceptions detected" **only** if the coverage statement's
`window_verified` is true and no exception or outage was left out as a [report that does not count](#reports-that-are-not-counted), else it says the list is not a clean one and why.

**Policy changes.** `definition.load/unload/reject` records, and each time the policy in force on the gate's records
(`policy.ref`, `policy.version`) changed.

**Verification.** What an offline verifier will find: the chain (verified from genesis by the job), the ledger state, the
checkpoint (origin, size, root, who cosigned, whether the witness policy was satisfied and whether the job checked the
signatures), how many carried records are under it, the proofs, the attestation bundles carried (and any that could not
be read), and the OSCAL file. If the store holds no witnessed checkpoint the section begins "NOT CHECKPOINTED" and says
what that does and does not show.

**Acceptances.** The signed acceptance receipts assurance recipients returned for earlier packets ([assurance.md](assurance.md), package P-1):
packet id, engagement, framework and mapping versions, checkpoint, verdict and per-control notes, each exactly as the recipient
signed it, with the registered key the core checked it with and the chain record (`packet.receipt`) that holds it. The packet reads
them from the chain; nothing is inferred. `acceptances` in the JSON is `{status, statement, receipts[], key_revocations?[]}` (`key_revocations` lists the
revocations of keys the carried receipts were signed with, each with its chain record, [assurance.md](assurance.md#revocation); `status` is
`none-recorded` until a receipt exists), `csv/acceptances.csv` has one row a receipt, and `clearance verify` checks each signature
offline. A `ratified` or `declared-break-glass` resolution and each break-glass window are
**Exceptions** rows (the resolution column, and the `break-glass` class). An observation row shows its **newest**
resolution with the person (or provider) who wrote it (`resolved_by`, `resolution_seq`, the cause, and the person's note as `resolution_note`: in full in `packet.json`, cut to 200 characters in the CSV and the PDF): a person's edit
in Tower is a newer record about the same seq and replaces the collector's in the packet, the earlier records staying
in the evidence. A row also says whether its source was verified.

### What the readback checked

Experimental. For an applied change of a kind loaded from a pack, the packet says what the gate's readback
([cli-gate.md](cli-gate.md#readback-and-drift-sdk-11-experimental)) checked of each value. Anything it did not check says so, with why:

| Line | Meaning |
| --- | --- |
| `value checked` | The readback compared the value, and it is the cleared one |
| `value checked: differs from what was cleared` | It compared the value, and it is another |
| `present, value not checked` | A sensitive field: it is there, and nothing more is known |
| `absent, value not checked` | A sensitive field that should be there and is not |
| `not checked: the change's description holds no value for this field` | The change names the field, but no value of it was cleared: the kind does not declare it, or the change removes it |
| `not checked: no readback is on record` | No `deploy.readback` of the change is in the window |
| `not checked: the readback failed (<reason>)` | It did not finish: `inventory-missing`, `command-failed`, `output-unreadable`, `applied-changes-unavailable`, `applied-changes-incomplete`, `timeout` or `other` |
| `not checked: not in the readback's list` | The readback did not compare it, for example because a later change set it. `, which was cut` follows when the list was cut |

- The section names who reported the readback and its `seq`. The gate's word is what it is: the core checks who sent the
  record and that each entry is a declared value of the change, not the comparison itself.
- A readback is printed with its change: when no other record of the change is in the window, neither is.
- The newest readback in the window stands. When the change has a later outcome, the section says that no readback checked it.
- A readback can reach the core late, after the change was applied again. When the gate read the target before the latest outcome was
  recorded, or the time cannot be read, the section says that its read time does not show that it followed the latest
  outcome, so it may be of an earlier apply. This compares the gate's clock with the core's: a gate clock that is behind can cause
  the note on an ordinary change, and one that is ahead can hide it. A gate of your own on the SDK can also cause it, when it reads
  the target while its outcome still waits in the outbox. `clearance gate report` reads only after the core recorded the outcome.
- The gate also files an exception for a difference, under **Exceptions**. If that was refused, the difference is on its readback line
  only. The lines never hold a value or a digest.
- The declared values come from the core's row of the change, used only when its root is the one in the chain. When the row
  is gone (a store that does not answer fails the packet instead), is another description, or the packet is read from a dump, the packet prints what the readback listed and then
  `other values: not known, the description is not available`.
- At most 2,000 lines are printed for a change, differences first. A count follows, with how many of the rest were not checked.
- `packet.json` has `readback` and `values` on the change, and `csv/values.csv` has one row a value, with `readback_before_latest_outcome` true when the readback is, or by its time may be, of an earlier apply. A packet with no such
  change has neither. `clearance verify` checks the readback's record like any other, not these lines.

## Reports that are not counted

The core records every `deploy.outcome`, `deploy.exception` and `deploy.degraded` it takes, also one that does not count for the change it
names. The record says why in `unattached`. The packet carries such a record, counts it in the coverage statement's totals, and lists it in
`reports_not_counted` (CSV `reports-not-counted.csv`, a section of the PDF) with its seq, sender, change and reason. An incident's timeline
marks it. The row of the change it names does not reflect it. A packet with no such report has no such list.

| Why | What else the packet shows |
| --- | --- |
| The sender [may not speak for the cluster](upgrade/notes-by-release.md#reports-own-cluster), or a reason this release does not know | Nothing. An assertion that would have tested the report is `not-evidenced` where it would be `met` or `met-with-exceptions`, and its note gives the number of such reports. See the next table |
| The change has another destination or app, is not known, has a malformed id, or is a Terraform plan (whose outcome has its own route) | What the report says of its own destination. An outcome has a row of its own, `seq-<n>`, with no clearance, so an apply still counts against the assertion that every apply was cleared. An exception or outage is under Exceptions |

| Report left out | Assertions (by evaluator) that cannot be `met` |
| --- | --- |
| An outcome that does not say that nothing was applied | `deploy-cleared-before-apply`, `outcome-matches-cleared` |
| An outcome that says the deployment failed | `failures-rolled-back` (never `met`: only the note changes) |
| An exception: out-of-band, drift, untraced apply or digest mismatch | `no-unauthorized-changes` |
| An exception: monitoring protection | `monitoring-protected` |
| Any other exception, or an outage | None |

An outcome for the change's own destination while the change **is not cleared** has a reason too, and is shown on the change's row: something was
applied that nobody had cleared.

A verifier of a release before 0.80.0 checks these records like any other, ignores the list, and passes the packet. A packet that such a
release made can show the report on the change's row
([why the two differ](upgrade/notes-by-release.md#reports-own-cluster)).

## Freeze and incident reports

Two scoped views of the same records, not new data: `--view freeze --title "Q4 freeze" --env prod` and
`--view incident --title INC-42 --cluster hangar-prod --from ... --to ...`. A view narrows the gate's records to the
place named and keeps the sections that answer its question: **freeze** carries the coverage statement, changes,
exceptions, acceptances (receipts) and verification (what changed or tried to change inside the freeze, and whether it was
cleared); **incident** adds AI identities, policy changes and a **timeline** of the changes, exceptions and break-glass
events in scope in time order. Both always carry the full coverage statement, and both add an **observed changes** section (`observed_changes`, CSV
`observed-changes.csv`): every observation inside the window and scope, cleared or not, in time order, with the actor, what
changed, the coverage the latest assessment gave it, how it was resolved and by whom, and whether its source was verified
(the exceptions section lists only what was not cleared; a freeze or an incident also asks what *did* change). At most
2000 rows are listed (`truncated` says so, `count` is the whole count).

## Control mappings and the OSCAL component definition

Mappings are data in `internal/packet/mappings/`, one file per framework and version, keyed by control, naming for each
assertion the evaluator that tests it. Two ship, in this order: `soc2/2017` (CC8.1, change management) and
`soc2/2027-draft` (CC7.1, detection and monitoring; the draft's wording is not reproduced, the control title is
paraphrased). Adding a framework is adding a file.

They are published as an **OSCAL component definition** (v1.2.3, the current release): one component, Clearance, a
control implementation per mapping, an implemented requirement per control, a statement per assertion carrying its
evaluator. The document is canonical and dated by the mappings' own revisions, so it is reproducible. Signed, it is a
DSSE envelope (`application/vnd.oscal.component-definition+json`, ECDSA P-256 over the SHA-256 of the pre-authentication
encoding, the signature the clearance token and the change attestation use).

## What a verifier can and cannot do offline

The ledger's Tessera volume is a cache of the chain: `Log.Prove` builds a proof only in the process that has it open, and
the log is not served over HTTP. So the packet builds the proofs from the chain's record hashes, which is the same
tree (entry *i* is record *i*'s hash): `internal/ledger.Tree` produces, for every seq, the same audit path the log gives
(tested against `Log.Prove`), and the job refuses to issue a packet whose chain does not hash to the checkpoint's root or
whose proof does not verify. A verifier needs only the packet: recompute each hash from `records.jsonl`, check the
`prev_hash` links where seqs are adjacent, check each proof against the checkpoint's root, and check the checkpoint's
signatures under keys it trusts (`ledger.ParseCheckpointNote`). `clearance verify` does exactly this and more ([verify.md](verify.md)).

What it cannot do: a record **after** the checkpoint is `recorded-not-checkpointed` and has no proof; with the ledger off
nothing is checkpointed and the packet says the records show consistency, not that the chain was not rewritten as a
whole; the signatures are checked in the job only if it was given the public keys, so the packet records whether it did;
a record's *claimed* fields are what their writers said and are labelled so.

## Not yet

- A scheduled job in the chart: the command is a batch job (it exits), but no `CronJob` template ships yet.
- Fields the records do not carry: who proposed a change and whether the approver is its author (the gate's change view
  has it; the records do not), tests run (CI results), and the Terraform provider's `conformance` where it is not
  registered (the record then names `clearance`).
- Text is written in the standard Courier fonts as WinAnsi: Latin-1 is exact and any other character prints as `?` in the
  PDF (the JSON and CSV are UTF-8).
