---
summary: "The rules and commands for upgrading Clearance, rolling back and version skew: versioned schema, the version guard, the compatibility table and per-release notes."
brief: >-
  Clearance upgrades are meant to be boring. The database schema is versioned: the core applies its migrations
  at start, under the writer lock, each in one transaction, and a core that cannot run on a schema refuses to
  start with a named code. Migrations are forward only and released ones are never edited. Changes follow expand
  then contract, and some releases are marked no-rollback. Compatibility is data: a table of per-release schema
  and minimum core versions. The clearance upgrade check command reads it, and CI runs a whole-install upgrade
  test. The page also covers chart value renames, restoring from a backup, recovering from a suspect chain, and
  a section per release that changes behaviour for upgraders, from 0.69.1 to 0.77.0.
audience: [operate]
depth: 3
component: install
ids: [N-6]
---

# Upgrading, rolling back and version skew

Clearance upgrades are meant to be boring: the schema is versioned, a core that cannot run on a schema refuses to start
with a named code, and every release says whether you can go back. This page is the rules and the commands (work package
N-6). Status: **Built** (the migrations, the guard, the table, `upgrade check`, the CI rules and the upgrade test);
**Unverified live** (adopting migration 1 on a long-lived database, below); `clearance restore verify` (N-11) is **Built** as beta ([backup.md](backup.md)); `clearance doctor` (N-3) is a **Proposal**.

## The schema

`clearance_schema` has one row per applied migration: `version`, `name`, `kind` (`expand` or `contract`), `release`,
`min_core`, a checksum of the migration's DDL, the core that applied it and when. The core applies the migrations it carries
that the database lacks, in order, **at start, under the writer lock, each in one transaction** with its row: a failed
migration leaves nothing behind. Migrations are forward only. A released migration is never edited (a core refuses a
database whose recorded checksum differs, code `schema_migration_changed`); the next change is the next migration.

**Migration 1 is the idempotent DDL every earlier core ran at start.** A database built by one of them already has every
object it creates, so it is **adopted**: the row is recorded (`adopted = true`) and no DDL runs, apart from creating
`clearance_schema` itself. A database missing something (an old one) is not adopted: migration 1 runs, and the idempotent
statements add what is missing. The Map's indexes are built in the background after start, as before; they are not
migrations.

`GET /v1/version` (and, for tools, `pg.Reader.SchemaInfo`) serves the schema's `version`, its `min_core` (the highest of any
applied migration), `no_rollback`, and the list of migrations. Doctor (N-3) will read the same data.

## The version guard

Each migration records `min_core`, the oldest core that can run on the schema after it. A core refuses to start only when it
is **older than the schema's `min_core`**:

```
schema_requires_newer_core: this core is 0.58.0 and the database schema needs a core of at least 0.60.0 (migration 2, drop-x, release 0.60.0); upgrade the core, or restore the pre-upgrade backup
```

It **accepts a newer schema whose `min_core` it meets**, which is what makes a rollback across expand migrations work. A core
whose own version is not `X.Y.Z` (a development build) is not guarded and logs that. `clearance-api` reads with
`pg.OpenReader` and applies the same check when given its version. Cores before N-6 have no guard: the first release that
carries it is the first that can refuse, so the first contract migration waits until a release after it (CI enforces this).

## Expand, then contract

- **Expand** migrations are new tables, nullable columns and new indexes. They leave `min_core` unchanged, so the previous
  core runs on the expanded schema and **rollback is open**.
- **Contract** migrations are a drop, a rename, a type change or a new NOT NULL. Each may only retire a shape that a release
  at least one version earlier already **stopped using** (the code no longer reads or writes it): the shape is listed in
  `unused` (`internal/store/pg/migrate.go`) with the release that stopped. A contract migration raises `min_core` to its own
  release, so an older core refuses, and its release is marked **no-rollback** in its notes, in `upgrade check` and in the
  compatibility table. A contract migration stands alone (no expand statements in it).

CI fails a list that breaks these (`TestShippedMigrationsObeyTheRules`, and `releasenotes -check-tag` at the tag): a contract
migration for a shape still used by the previous release, a migration that is neither expand nor contract (a data change, a
function, a concurrent index build), an expand migration that raises `min_core`, a contract migration that does not raise it
to its own release, a compatibility-table row that disagrees with the migrations, a contract migration whose previous release
has no guard. The notes of a contract release must say **no-rollback** and name the migration.

## No-rollback releases and the way back

Rollback past a no-rollback release is a **restore of the pre-upgrade backup**, never a downgrade. Take the backup first
(the PostgreSQL chain, the keys and the witness's state). Records written after the backup are lost from the database and
kept in the witnessed ledger; checking the restored database against the chain and the witnesses is `clearance restore verify` (N-11, beta; see
[backup.md](backup.md)). After a restore, also run `clearance chain verify` (with `--anchor <count>:<head>` from a checkpoint you trust); with the evidence
ledger on, the core compares the restored chain with the last witnessed checkpoint's root itself: at the next start when that
start is from genesis, otherwise in the first background pass ([below](#a-chain-that-disagrees-with-a-checkpoint), step 4). The head `chain verify` prints is not comparable with a ledger root.

## Compatibility as data

`internal/compat/compat.json` is a table, a release asset of every release (`compat.json`) and part of `GET /v1/version`: per
release, its `schema_version`, `min_core`, `no_rollback`, and per provider program the accepted range (`min` inclusive,
`max` exclusive). A core follows the newest row at or below its own version. Providers send `Clearance-Provider:
<program>/<version>`; a version outside the core's range is refused `412`, code `provider_version_unsupported`
([provider protocol](provider-protocol.md#version-skew-n-6c)). **Upgrade a provider that the new core would refuse before the
core**, to a version both accept. Doctor (N-3) will report the skew across the fleet.

**Upgrade the core before observe-k8s for 0.66.0.** The core checks an observation's action fields against an allow
list, and only a 0.66.0 core knows `action.admission_audit`. An older core refuses an observation from a 0.66.0
observe-k8s that carries it (a succeeded request that a ValidatingAdmissionPolicy in Audit or Warn mode flagged). The
compatibility table does not catch this, because earlier rows set no upper bound for observe-k8s, so the order is yours to
keep: core first, then observe-k8s.

**Upgrade the core before the Argo CD plugin for 0.70.0.** From 0.70.0 the plugin registers the changes it makes on its
own with `proposerKind: system`. A core older than 0.70.0 accepts only `person`, `agent` and `unknown`, and refuses such a
registration with HTTP 400 ("proposerKind is person, agent or unknown"), so while the plugin is newer than the core those
changes never reach the gate, and their Applications wait. The compatibility table does not catch this either: it
sets no upper bound for the plugin. Upgrade the core first, then the plugin. Where one core serves several clusters, that
means the core's cluster before any cluster whose plugin talks to it. A plugin that was upgraded first recovers on its
own once the core is upgraded: its next sync registers again.

## `clearance upgrade check`

```
clearance upgrade check --to v0.60.0 --url https://clearance.example.com --token-file /path/to/token \
  --provider argocd-agent=0.58.0
```

It reads the target's `compat.json` and release notes and the running core's `GET /v1/version`, and lists: the schema change
(`schema 1 -> 2`, which migrations run), whether any release up to the target is no-rollback (and that you need a backup
first), the providers to upgrade first, and the notes' lines about migrations and upgrade steps. Exit 1 when it is blocked.
A core from before N-6 has no `GET /v1/version`: pass its release with `--current-core vX.Y.Z` and its schema is read as
unversioned. A bearer token (`--token-file`) is sent only over https or to a loopback address. `--to` takes `v0.60.0` or
`0.60.0`. It does not run doctor (not built); a line says so. See [the CLI](cli.md#clearance-upgrade-check).

## The whole-install upgrade test

`.github/workflows/upgrade.yaml` (`tools/upgrade-test/run.sh`) runs on every change to the store, the table or the chart, and
as a **release gate**: no image is built until it passes. On a fresh kind cluster with a plain Postgres it installs the
previous release's chart and image, runs traffic (`tools/installtest`) and verifies the chain, takes a backup, upgrades to the
candidate (its migrations run), runs traffic and verifies again; then, for an **expand-only** release, rolls back to the
previous core on the upgraded schema, writes and verifies; for a **no-rollback** release, checks the previous core refuses
with `schema_requires_newer_core`, restores the backup, starts the previous core, runs traffic and verifies. Not covered yet:
that the restore's gap is recorded as an exception (N-11). The store-level version of the same sequence, with injected
migrations, is `TestUpgradeAndRollBackAcrossExpandMigrations` and
`TestANoRollbackUpgradeIsRefusedByThePreviousCoreAndRestoresFromBackup` in `internal/store/pg`; the adoption of a v0.57.3
database with no DDL change is `TestADatabaseFromV0573AdoptsMigrationOneWithNoDDLChange` (a catalog snapshot before and
after).

## Chart value renames

The group directory's settings have neutral names (0.72.0, [directory.md](directory.md#deprecated-names)): `backstage.url`,
`backstage.tokenAudience` and `backstage.tokenExpirationSeconds` are now `directory.backstage.url`, `directory.backstage.tokenAudience` and `directory.backstage.tokenExpirationSeconds`, and the core's and the api's
`BACKSTAGE_URL` and `BACKSTAGE_TOKEN_FILE` are now `CLEARANCE_DIRECTORY_URL` and `CLEARANCE_DIRECTORY_TOKEN_FILE`. The old names
work until the removal release in [deprecations.md](deprecations.md) (`D-backstage-values`, `D-backstage-env`); the new name wins
when both are set. A values file on the old names renders what the release before rendered, plus a deprecation comment in the
core's and the api's env (`internal/tools/charttest` holds that render as a golden file). Moving to the new values changes the env
names the chart renders and nothing else, so the pods restart once.

The chart accepts the old form of a renamed value until the next MAJOR chart version, and says so in its NOTES.
`ledger.existingSecret` is now `ledger.key.existingSecret`, and a string `ledger.key` (the file name inside that Secret) is
now `ledger.key.item`; `ledger.key` is a map with `source` (`file` by default, or `minted`), `existingSecret`, `item`,
`store` and `origin` ([core.md](core/ledger.md#keys)). A values file that sets neither renders the same manifests as the release
before, and one that sets the old names does too: `internal/tools/charttest` holds the previous chart's render as golden files and
compares them byte for byte. Migration 2 (`clearance_ledger_keys`) is an expand migration: a core of the release before
runs on it, and nothing reads it unless `ledger.key.source` is `minted`.

Migration 3 (`sync-streams`, release 0.63.0) is an expand migration too: four tables for the mirrored streams of the sync receiver
(`clearance_sync_streams`, `_records`, `_checkpoints`, `_attestations`, [sync.md](sync.md#what-the-receiver-stores)). A core of the release
before runs on it, and nothing writes or reads them unless `sync.receive.enabled` is on and an admin registers a stream. The tables hold
copies of other chains' records. A rollback keeps them (the tables and their rows stay); restoring the pre-upgrade backup does not: that
backup holds neither migration 3's tables nor any mirrored record received after it was taken.

Migration 4 (`outcome-lookups`, release 0.64.0) is an expand migration: two partial indexes on `clearance_evidence`, one on the decision
seq an outcome record names (`record->'outcome_of'->>'seq'`, for records that have `outcome_of`) and one on `seq` for `statement.issue`
records. The core now answers "does this decision already have an outcome" and "has the core issued a statement" from them, and the
server no longer reads the chain a second time when it starts (the store still verifies the whole chain when it opens). A core of the release before runs on the new schema (it ignores the indexes). The indexes
are built by the migration itself, before the core serves, not in the background: the build reads every record once and holds off writes
to the chain while it runs, so on a long chain plan the first start of the new release for that wait (the pull request that added it
reports the time measured on a one-million-record chain). A rollback keeps the indexes.

Migration 5 (`verified-checkpoints`, release 0.65.0) is an expand migration: one new table, `clearance_verified_checkpoints`, that the
core writes after it has verified the chain from genesis and reads at the next start, to verify only the records after the newest
checkpoint it signed (FS-4; [core.md](core/store.md#the-store-internalstore)). A core of the release before runs on the new schema (it never
reads the table), so rolling back works, and `internal/store/pg` tests exactly that. The first start after the upgrade verifies from
genesis, as every start did, and writes the first checkpoint; a core with no ledger log key and no signing key writes none and always
verifies from genesis. A rollback keeps the table: the older core appends to the chain without touching it, and the newer core, when it
returns, starts from the old checkpoint and verifies the records written since. Restoring a pre-upgrade backup drops the table with the
rest; a restore of the database from before a checkpoint that a later start wrote cannot be told from a copy without it, which is why a
start refuses a chain shorter than a checkpoint it can read.

The same release adds the background verification (FS-5): at once after a start from a checkpoint and about a minute after a start from genesis, and then `CLEARANCE_VERIFY_INTERVAL`
(chart `core.verifyInterval`, default 24h) after each pass ends, the core re-verifies the whole chain. If it finds a bad record the core refuses every
write with 503 and `/readyz` answers 503 `{"state":"chain-suspect","seq":N,"reason":"..."}`. A restart does not clear it: the
finding is kept as a marker (migration 6, below) and the restarted core starts in chain-suspect until an operator clears it
([Recovering from chain-suspect](#recovering-from-chain-suspect)); if the marker's insert failed (logged at error level), the
barrier lasts only until the core stops and a restart can start writable. Alert on a core whose `/readyz` answers 503 with
`"state":"chain-suspect"` (and on `clearance_chain_suspect == 1` when the metrics listener is on) and on a core that stays unready
([Detecting tampering](install.md#detecting-tampering)). The ledger detects a rewrite only within the size its witnesses have
countersigned; with the ledger off nothing outside the core does, and someone who can write to the database can also delete the
marker. Turn the ledger on where tampering matters ([core.md](core/store.md#the-store-internalstore)). After the upgrade, expect the first
pass to read the whole chain once.

Migration 6 (`chain-suspect`, release 0.65.0) is an expand migration: one new table, `clearance_chain_suspect`, a row per finding of
the background verification (CF-7). The core writes a row when it enters chain-suspect, reads the uncleared rows at every start, and
records a clear in the chain at the next start after `clearance chain clear-suspect`. A core of the release before runs on the new
schema (it never reads the table), so rolling back works, and `internal/store/pg` tests exactly that; but that core ignores the marker (it does not know the table), so after a rollback it can start writable over a finding; its start verifies the whole chain from genesis, so a bad record still there refuses the start; a record changed after that start goes undetected until the next restart, because it has no background pass or chain-suspect state. Do not roll back a core that is in
chain-suspect.

Migration 7 (`sync-stream-readers`, release 0.77.0) is an expand migration: one nullable column, `clearance_sync_streams.readers`,
the read-only callers of a mirrored stream ([sync.md](sync.md#registering-a-stream)). A core of the release before runs on the new
schema, so rolling back works, but it ignores the list: a reader gets `403`, and a `PUT` that has `readers` is `400`. **A `PUT`
without it, on the older core, leaves the stored list alone, so after the upgrade the old readers have access again.** Send each
registration again after upgrading if a reader was meant to be removed.

Migration 8 (`change-ever-cleared`, release 0.77.0) is an expand migration: a nullable column, `clearance_changes.ever_cleared`,
and a partial index of the rows where it is still unset (CF-45). The core sets it when a change is cleared and never unsets it, and
reads it to name only a model that ran in a held model change's reason ([subjects.md](gate/subjects.md)). The index is built by the
migration, before the core serves; it holds each existing change once, so plan for a short wait at the first start on a large
`clearance_changes`. The rows already there are then backfilled in the background, after the core is serving, in batches small
enough for the statement timeout (a batch that fails is retried smaller; one that still fails is logged and the next start goes on),
from each change's state and the chain's `deploy.clear` records; until a row is done, the read answers from the same records. A core
of the release before runs on the new schema (it never reads the column; rows it writes stay unset until the next start of this
release backfills them), so rolling back works. A change that the older core cleared after its row was backfilled, and that is still
cleared when this release returns, counts as cleared: the core reads the row's state as well, and sets the column when the change next
moves. One case remains: if the older core both cleared such a change and moved it on (a newer head superseded it), the column still
says it was never cleared, and a later held model change can name an older model than the one that last ran. The hold and the tier do not
depend on it.

`clearance-observe-k8s` 0.69.0 renames `rules.argoControllerSubject` (`system:serviceaccount:<namespace>:<name>`) to
`argocd.applicationControllerServiceAccount` (`<namespace>/<name>`); the old name is read, and wins, under the rule above.
The same release moves the chart's platform-specific defaults out of the chart (OS-10, a breaking change): an install that
relied on them sets them in its values before it upgrades, or its rule set, noise rules and Crossplane rule change.
[observe-k8s.md](observe-k8s.md#defaults-that-left-the-chart-os-10-a-behaviour-change-for-upgraders) lists each one and the
values that keep the old render byte for byte.

## Restoring from a backup

From release 0.65.0, a restore of the whole database also restores `clearance_verified_checkpoints` as it was when the backup was
taken, so the checkpoints match the chain and the next start does not refuse. The start refuses only when the chain and its
checkpoints no longer match: `clearance_evidence` was restored or truncated without the checkpoint table (a table-level restore, or
a copy of the evidence table into a database that keeps its own checkpoints), or the checkpoint table comes from a newer copy than
the evidence. The refusal reads:

```
pg: the chain is shorter than a signed verified checkpoint: it was truncated or restored from an older copy
```

The refusal is expected in those cases. `clearance_verified_checkpoints` holds checkpoints the core signed for records the
chain no longer has, and the core cannot tell a restore from a truncation. This recovery is for that refusal only (a chain
shorter than a checkpoint). If you restored a shorter chain on purpose, delete the checkpoints past the restored chain's length,
then start the core again:

```sql
DELETE FROM clearance_verified_checkpoints
WHERE count > (SELECT coalesce(max(seq) + 1, 0) FROM clearance_evidence);
```

The next start uses the newest remaining checkpoint, or verifies from genesis if none is left, and then writes a new one. As after any
restore, run `clearance chain verify` (with `--anchor <count>:<head>` from a checkpoint you trust). Its head is the last record's
hash, not a ledger root: with the evidence ledger on, the core compares the restored chain with the last witnessed
checkpoint's root itself (at a start from genesis, otherwise in the first background pass), as described below.

### A chain that disagrees with a checkpoint

At start the core takes the newest verified checkpoint whose signature verifies with a key it holds and reads the stored `hash`
column of the record that checkpoint ends at (seq `count - 1`). When that hash is not the checkpoint's head, the start refuses:

```
pg: the chain disagrees with a signed verified checkpoint: a record it covers was changed (checkpoint count=N: record N-1)
```

This is a mismatch at the checkpoint's boundary row only. It follows a copy of the evidence table from another chain (or from
another point of a diverged one) whose length still reaches the checkpoint, or an edit of that row's hash. An edit of a record's
payload that leaves its `hash` column alone, or of any record below the boundary, does not cause this refusal: the start does not
re-read those records, and the background verification finds them instead (chain-suspect, [core.md](core/store.md#the-store-internalstore)).
Deleting the checkpoints past the chain's length does not clear this refusal, and deleting the checkpoint is not a fix: it removes
the evidence that the chain changed. Treat it as a finding:

1. Stop writers and keep the database as it is for investigation (take a copy before changing anything).
2. Read the anchor the refusal names. The core verified that checkpoint's signature before it refused, so its count and head are
   what the core itself once verified:

   ```sql
   SELECT count, head FROM clearance_verified_checkpoints WHERE count = N;
   ```

3. Check this database and each backup you hold against it, read-only:

   ```
   clearance chain verify --dsn <read-only DSN> --anchor N:<head>
   ```

   It re-hashes the chain from genesis. `ok <count> head <hash>` means the chain verifies and its first `N` records are the ones
   the checkpoint signed; it says nothing about the records after them, so a copy with a different, validly re-hashed suffix also
   prints `ok`. `bad seq S: ...` names the first record that does not verify (an edited row). `history rewritten: anchored head
   does not match` means the chain is valid but its first `N` records are not the signed ones; it does not say where they differ.
   The head `chain verify` prints is the last record's hash, comparable only with another chain head; it never equals the root in
   a witnessed ledger checkpoint, which is a Merkle root over the record hashes.
4. Restore the whole database (evidence and checkpoint tables together) from a backup you trust for reasons of its own (where it
   was kept, when it was taken) and that printed `ok`; the anchor checks only its prefix. Then start the core. With the evidence
   ledger on, the core checks the chain against the witness: it reports `ErrRootMismatch` if the root of the chain's first
   *size* records, *size* being the last witnessed checkpoint's, differs, and `ErrChainBehind` if the chain is shorter
   ([core.md](core/ledger.md#the-volume-and-rebuilding-it)). A chain shorter than the checkpoint is refused at the start. The root
   is checked at the start, which then refuses to serve, only when the store started from genesis; when it started from a
   verified checkpoint the start serves at once and the root is checked by the first background verification, which runs
   at once: do not accept the restored service until that pass has passed (`clearance_chain_verified_count` above 0, or the
   log line `store: background chain verification passed`) and `/readyz` does not answer `chain-suspect`. Records after the witnessed size, and after the newest
   checkpoint that fits, are checked by nothing but their own hashes. No offline command computes the ledger root yet.
5. With no backup that holds the anchored chain, keep this database as the finding: the anchor shows that the chain differs, not
   where, and no tool today finds the first differing record without a copy of the original. To run on this chain anyway (a
   decision to record), run `chain verify --anchor <count>:<head>` for each stored checkpoint and delete the ones that do not
   print `ok`; the core then verifies from the newest remaining one, or from genesis. With the ledger on, if the chain differs
   within the witnessed size, this does not restore service, and no recovery from a witnessed-root mismatch is documented yet.
   What happens depends on the start. From genesis (no checkpoint remains), the start refuses with `ErrRootMismatch`. From a
   checkpoint (an older matching one remains) the start serves only if the retained volume passes its startup audit: a rewrite
   inside the audited range (from that checkpoint's count) is refused at start as `AlteredRow`. An empty or lost volume is rebuilt
   from the rewritten chain, and a rewrite below the audited range is not read at start; in those cases the start serves, and
   the first background pass then reports `ErrRootMismatch` and the core enters chain-suspect (`/readyz` answers
   `chain-suspect`). Do not count a started core as proof that the chain matches the witness.

## Recovering from chain-suspect

A core in chain-suspect (`/readyz` 503 `{"state":"chain-suspect","seq":N,"reason":"..."}`, `clearance_chain_suspect` 1, every
write 503) stays so across restarts: the finding is a row in `clearance_chain_suspect`, and only an operator clears it. (If the
core's log says the marker was not written, the barrier lasts only until that core stops and a restart can start writable: investigate
before any restart.) A PreSync `clearance-wait` that can read the core's `/readyz` stops at once with exit 2 and prints
`clearance-wait: the core is in chain-suspect (first bad record seq N: <reason>); ...` to stderr. Through the chart's core Service
a chain-suspect core is out of the endpoints (its `/readyz` answers 503), so the wait times out (exit 2) without that reason, unless
it reads `/readyz` through the core's `<core name>-status` Service (the `clearance` chart renders it, with
`publishNotReadyAddresses: true`): set `http://<core name>-status.<namespace>.svc:<port>` when the wait runs in the core's cluster;
across clusters the wait needs a route to that Service, which the operator provides. Set it in this order: first the agent chart's
`waitJob.statusURL` (it updates the admission policy's pin), and let that roll out; then the plugin's `CLEARANCE_STATUS_URL`, the same
value. A wait Job with the third variable is refused by the policy until the pin exists (in Deny mode, `gate.enforce: true`; in Warn
mode it is admitted with a warning); Jobs without it stay exempt while the pin is active. With `tls.plainHttp` false the status
Service has no HTTP port: use `https://<core name>-status.<namespace>.svc:<https port>`. The chart's certificate (cert-manager) names
that Service; a certificate you supply (`tls.existingSecrets.core`, with `tls.certManager.enabled` false) must include `<core name>-status.<namespace>.svc` (and the other forms you use),
or the wait's hostname check fails and it reads no reason. Verify the HTTPS status URL before turning HTTP off, from a pod with the CA:
`curl --cacert <ca.crt> https://<core name>-status.<namespace>.svc:<https port>/readyz` answers 200 or 503, not a TLS error. A wait that reaches the core pod directly (for example via port-forward) also stops at once. In every case no decision can be recorded
until the steps below are done, and a new sync waits again afterwards ([The PreSync wait](gate/plugin.md#the-presync-wait)). The recovery:

1. **Investigate.** Keep the database as it is (take a copy first). Read the evidence on the pod itself (the 503 takes it out of
   its Service; use `kubectl port-forward`), and check the chain read-only: `clearance chain verify --dsn <read-only DSN>`, with
   `--anchor <count>:<head>` from a checkpoint you trust ([A chain that disagrees with a checkpoint](#a-chain-that-disagrees-with-a-checkpoint)
   shows how to read one). With the ledger on, its witnessed checkpoints are the reference a database-level rewrite cannot match.
2. **Restore if needed.** If the chain was changed, restore the whole database from a backup you trust
   ([Restoring from a backup](#restoring-from-a-backup)). A backup taken before the finding has no marker; a backup taken after it
   still has the uncleared row.
3. **Clear with a reason.** Say what was investigated and what was done:

   ```
   clearance chain clear-suspect --dsn <DSN> --reason "seq 41 rewritten by a migration script; restored from the 02:00 backup, chain verify ok (evidence chain and --anchor head)" [--by <name>]
   ```

   It needs a writable DSN (the core's), refuses an empty reason and changes nothing then, and prints each marker it cleared.
   On a restored backup that has no uncleared marker (one taken before the finding), the command clears nothing and records
   nothing: it prints "no chain-suspect marker to clear" and exits 0, so keep the reason in your own records. On a backup taken
   before migration 6 the `clearance_chain_suspect` table does not exist: the command fails (exit 1) and records nothing. Keep
   your investigation notes outside the restored database.
   It does not stop the core, and a running core stays in chain-suspect until it restarts. `chain verify` checks the evidence chain
   and, with `--anchor`, its head against the checkpoint you give it; it does not compare the chain with the witnessed ledger, so
   name only the checks you ran.
4. **Restart the core.** A start that succeeds with no uncleared marker left records each clear in the chain (one `audit.event`, action `chain.suspect.cleared`, holding the
   finding and the clear). If that append fails, the start logs the error and goes on without it: the clear is not in the chain
   yet, and the next start tries again, so check the start's log for "was not recorded in the chain" and for "the cleared chain-suspect markers could not be read" (the markers could not be read at all; the next start tries again). The start then runs the usual checks: the start's own verification and, at once after a start from a
   checkpoint, the first background pass. A clear is not a verdict on the chain, and what a record that is still bad does
   depends on where it lies:
   - a bad record in the range the start verifies (after the newest checkpoint that verifies, or anywhere on a start from
     genesis) **refuses the start** with that record's error; no marker is written, so look at the failed start's log, not at `/readyz`;
   - a bad record only the background pass finds puts the core in chain-suspect again, with a new marker;
   - a tail rewritten consistently (every hash link valid) above the newest signed checkpoint and outside the witnessed
     ledger's coverage passes both checks and is not found again: after the clear the core accepts writes and can sign a
     checkpoint over it. Clear only when you have established that the tail is genuine (restored from a trusted backup, or
     checked against evidence outside the database).

## Argo CD provider: the three vocabulary settings

Before this release the Argo CD agent and plugin read three names that were built in: the Application label that names the app,
the label that names the environment, and the annotation a chart renders its release id under. They are settings now, and
empty (the default) is the built-in fallback. The agent resolves an Application's identity from them: with no app label the app is the
Application's name, with no environment label there is no environment label, and the release id is the plugin's own stamp (taken from
`releaseTracking.releaseId` in the value files, otherwise there is none). On an Application the agent switched, the agent writes `PARAM_APP` and
`PARAM_ENV` as the resolved pair; on one configured by hand (left alone by the agent) they stay as set. For the agent the app must then
be a DNS label (at most 63 characters), as the core requires: an Application whose name is not one is reported as blocked with
this reason until `labels.app` names the app. An install that relied on the old names must set them to keep the old behaviour:

| What | Agent chart value | Sidecar environment variable | Former built-in name |
| --- | --- | --- | --- |
| The label that names the app | `labels.app` | `CLEARANCE_APP_LABEL` | `hangar.io/app` |
| The label that names the environment | `labels.env` | `CLEARANCE_ENV_LABEL` | `hangar.io/env` |
| The annotation that carries the release id | `annotations.releaseId` | `CLEARANCE_RELEASE_ANNOTATION` | `hangar.io/release-id` |

Changing `labels.app` or `labels.env` on a running install re-identifies every protected Application at once, just as relabelling
them would: the agent rewrites the plugin source of each Application it switched to the pair the settings now give. An Application configured on the plugin by hand is left alone: update its `PARAM_APP` and `PARAM_ENV` yourself when its derived identity changes. The refusals and outcomes of an Application with exactly one plugin source are attributed to that source's own `app` and `env` parameters, the identity the plugin registers under (between a relabel and the rewrite that follows it, that is still the old pair); with two or more plugin sources they keep the agent's own resolution. The agent's report, by contrast, holds the pair of every plugin source. While an Application asks for protection its old pair stays in the report until the rewrite has landed and been read back (an opt-out removes it first, as before), and the core holds the new pair before the agent rewrites an Application to it (so does the re-gate of an exemption-released Application while the core is reachable, that is, its last call got a 2xx or 4xx answer; a 5xx or no answer counts as unreachable and it is switched at once, since the plugin then registers nothing). A report holds at most 5,000 pairs (the core's cap) and always holds every pair a plugin source still carries, so a fleet whose old and new pairs together pass the cap is moved in batches across passes: the new pairs are added in the order of the Applications' names while there is room, each Application is rewritten once the core holds its pair, and the old pairs leave as the rewrites are read back, making room for the next batch. The agent logs how many wait. The boundary: a carried pair is never dropped to make room, so if the pairs the plugin sources carry fill the cap (5,000 distinct pairs) no new pair can be added, nothing is read back, and no Application moves; past the cap the core also refuses the report. Relabelling fewer Applications at a time does not help there: the cluster must carry fewer than 5,000 distinct app/environment pairs (remove or consolidate protected pairs). Every pair carried stays protected meanwhile. The agent logs the stall each pass with the numbers and shows it under `core/protection-cap` in the state ConfigMap's status (`optin.json`). If your Applications use the
former names, set both to them before upgrading. Changing `annotations.releaseId` is not a re-identification: it changes which
release id is read and part of the plugin's cache and last-known-good keys, so entries stored under the old value are not reused.

Set the sidecar and the agent alike: the agent reads all three and the plugin reads the release annotation, so a pair that
disagrees stamps one release id and reads another. (A plugin release stamp on an object wins over the configured annotation, so settings that disagree only affect objects without a stamp; configure both alike all the same.) The chart's NOTES print the sidecar's variables. The plugin's last-known-good
store is versioned for this change. An entry the previous plugin wrote is served after the upgrade only when the release id
cannot differ (the plugin looks for the former annotation, the one in the table above, as a substring anywhere in the stored stream,
so a comment that contains it counts):

| `CLEARANCE_RELEASE_ANNOTATION` | An old entry is served |
| --- | --- |
| unset | unless its stream contains the former annotation name |
| the former annotation | always |
| any other value | never |

An entry the table allows is served only when last-known-good is enabled (`CLEARANCE_CMP_LAST_KNOWN_GOOD=on`) and the usual checks
pass: the core confirms the remembered change, and the outage policy applies as for any last-known-good. An entry that is not
served leaves that app with no fallback until its next cleared render writes a new entry.

## 0.69.1: the change id covers the app, environment and cluster

From 0.69.1 a change's id is of its repository, pull request, commit, app, environment and cluster
([gate.md](gate/subjects.md#the-change-id)); before, it was of the repository, pull request and commit alone. No migration
runs and no stored change is rewritten:

- A change registered by an older release keeps its id, and is read, cleared and denied under it as before.
- A change an older release denied is not returned to a registration of the same request: that registration computes
  the new id and opens a new change, which starts over. It is classified again, so a denial by policy is reached
  again from the same request; a change a person denied holds and must be denied again. The old denial stays under
  its id and in the evidence chain. No lookup under the old id is made.
- A new registration of the same commit gets the new id, so it is a new change, not the stored one.
- A change cleared for its own app stays cleared: a registration without a pull request (the Argo CD plugin's) is
  matched to it by app, environment, cluster and tree, as before. A pull request's check that registers a head again
  opens a new change, classified as any new change is.
- An app that was only covered by another app's change at the same commit is held for review like any change no one
  has cleared.
- Changes still holding from before the upgrade are superseded by a new head or expire at their TTL, as today.
- A registration whose id names a stored change of another app, environment, cluster or repository (a Terraform
  plan excepted), or a decided change of another tree, is refused `DG-CHANGE-MISMATCH` (409) and changes nothing.
- A holding change registered again with another tree takes that tree, and the approvals it had are set aside: the
  new tree needs its full requirement again.
- A PreSync wait Job created before the upgrade waits on the change id it was rendered with until Argo CD renders the
  Application again. After upgrading, hard-refresh every protected Application (`argocd app get <app> --hard-refresh`,
  or Refresh, Hard Refresh in the UI) so each one registers under its own id.

## 0.71.0: an app held during the upgrade keeps its old wait Job

From 0.71.0 the Argo CD plugin names its PreSync wait Job per Application, `clearance-awaiting-approval-<10 hex>`,
instead of `clearance-awaiting-approval`. An Application that is held while you upgrade keeps the Job it already has:
the new Job is created beside it, and the old one can stay until its deadline, `CLEARANCE_WAIT_TIMEOUT` plus 5 minutes
after it started (24 hours and 5 minutes by default).

0.71.0 and 0.72.0 still recognise the old name, so the out-of-band scan does not report that Job. 0.73.0 does not.
Before you upgrade to 0.73.0, let the old wait Jobs end, then delete any that remain: Argo CD removes a wait Job that
succeeds, but a failed one stays.

```sh
kubectl get jobs --all-namespaces --field-selector metadata.name=clearance-awaiting-approval
kubectl delete job clearance-awaiting-approval --namespace <namespace>
```

## 0.73.0: more agent-definition edits wait for a person

From 0.73.0 a definition review (`POST /v1/definitions/review`) and the gate count some edits to an agent definition as
tier 2 that they used to report as tier 0, "no change in authority", or as tier 1
([clearance-api.md](clearance-api.md#reviewing-a-definition-and-its-release-v0200)). The gate holds a release with such
an edit until a person clears it, where it used to clear it by policy:

- A RabbitMQ `event` trigger replaced by a different one whose fields read the same once joined as text, such as the
  binding key `k|brokerRef=b` replaced by the binding key `k` with the `brokerRef` `b`.
- A repeated trigger of a known type: adding one more, or raising the `maxPerHour` of any of them. Only the last of
  several that differ in `maxPerHour` alone used to count.
- A profile section Clearance does not read (a key the agent-definition schema does not name) added, changed or removed.
- For a section a policy bundle names in `profile_sections`, a change to any field but `apps`; and removing the section,
  emptying its `apps` list, dropping the `apps` key, or changing a missing `apps` to an empty list or back. Removing the
  last app used to be tier 1, which policy also cleared. Removing one app from a list that still names others stays
  tier 1, and adding one stays tier 3.

A person's own edit to such a section waits too, at the agent's release, until it is cleared. If your pipeline or a tool
edits such sections, expect each of those releases to wait for a person. Reordering the keys
of a section is not a change.

Nothing is stored differently and no definition is refused that was accepted before. A change already cleared stays
cleared.

## 0.73.0: Argo CD may not delete a protected namespace

From 0.73.0 the admission policy `clearance-argocd-limits` refuses the Argo CD application controller's delete of a Namespace
that carries the protected label. It is the same rule as for the label, which the controller may not remove: a namespace
deleted and created again without the label would be out of the gate. With `gate.enforce: false` the delete goes through with a
warning and an audit entry. Nobody else's delete is affected, and neither is a namespace without the label.

You are affected if an Application that Argo CD deletes with its resources, or prunes, has a protected Namespace among them.
Before you delete such an Application, a person removes the label; otherwise the Application stays stuck deleting
until someone does. If the agent labelled the namespace, opt the Application out instead, or the agent puts the label back.
The command and the order are in [gate.md](gate.md), "Unprotecting a namespace" and "Retiring a protected namespace". An Application already being deleted during the upgrade is held to the
same rule. An installer that renders the policy itself from `providers/argocd/crd/admission.yaml` gets the rule when it takes the new file.

## 0.73.0: the old wait Job name is no longer recognised

0.73.0 no longer recognises a wait Job with the fixed name `clearance-awaiting-approval`, which releases before 0.71.0 used. One that is
still there is reported as out-of-band. Before you upgrade, look for such Jobs and delete them as described in
[0.71.0](#0710-an-app-held-during-the-upgrade-keeps-its-old-wait-job). If you upgrade from 0.70.0 or older with Applications held, go to
0.72.0 first and let the old Jobs end.

## 0.74.0: name the product domain before the next minor release

Nothing changes its names in 0.74.0. From 0.75.0 no install runs without a [product domain](product-domain.md): set the
legacy domain by name, on 0.74.0, **before** you upgrade past it. The lines are the "existing install" row of the table in
[0.75.0](#0750-name-the-product-domain-on-every-install).

- On 0.74.0 the line changes nothing but the setting: the charts render the same objects and the programs do what they do with it
  unset. The pods it is set on restart once.
- An install that already set another domain keeps it. If you left observe-k8s or the plugin on the legacy names because you are
  at step 1 of the migration, give it the legacy domain by name too.
- If you set `grantAPI` on the observe-k8s chart to another group, set `productDomain` there to that group, not to the legacy
  one. Its start warning and its install notes print the right line.
- The observe-aws and witness charts have no such setting.
- Set it on 0.74.0, not on an older release: with `admission.enabled`, older agent charts refuse the legacy domain by name.

To find what is left, look for `the product domain is not set`: each program logs it once at start, and the plugin writes it
to its stderr each time Argo CD runs it. The install notes of the three charts say it too. Once every place is set, the line
is gone.

## 0.74.0: a change of an agent's first model waits for a person

A launcher runs an agent on the first model its definition lists. From 0.74.0 a definition review (`POST /v1/definitions/review`) and the
gate count any edit that changes which model is first as tier 2, the same as adding a model
([clearance-api.md](clearance-api.md#reviewing-a-definition-and-its-release-v0200)). The gate holds a release with such
an edit until a person clears it. Two edits used to clear by policy:

- Reordering `profile.models` so that another model is first, which was tier 0, "no change in authority".
- Removing the first model so that the next one takes its place, which was tier 1.

A reorder that keeps the first model is still no change. Removing a model that is not the first, or every model, is still
tier 1. A change already cleared stays cleared.

## 0.75.0: name the product domain on every install

**Before you upgrade to 0.75.0, every install names its product domain.** No chart and no program takes a default any more:

| | the clearance, clearance-argocd-agent and clearance-observe-k8s charts | the agent chart, also | the Argo CD plugin sidecar (no chart sets it) | the grant-expiry webhook | a program run without a chart (core, api, agent, webhook, observe-k8s) |
| --- | --- | --- | --- | --- | --- |
| **an existing install** (keeps its names) | `productDomain: clearance.hangar.io` | nothing more | `CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io` | set by the agent chart | `CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io` |
| **a new install** | `productDomain: clearancehq.dev` | `domainMigration: {step: 3}` | `CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev` and `CLEARANCE_DOMAIN_STEP=3` | set by the agent chart | `CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev` (agent and webhook: and `CLEARANCE_DOMAIN_STEP=3`) |

An install that added the line on 0.74.0 (above) has nothing to do: with the legacy domain named each chart renders the
objects 0.74.0 rendered, apart from the setting itself and the install notes, and every name stays (the API group, the
labels and annotations, the predicate type the core signs with).

What happens without the line:

- **The charts refuse to render.** `helm upgrade` (or Argo CD's sync) fails before it touches an object: the running pods,
  their images and every object stay as they were, and the error gives both lines. Add the line and run the upgrade again.
  This matters because the core, the agent (without `ha.enabled`) and observe-k8s are `Recreate`: a new pod that refused
  to start would already have cost the old one.
- **The agent chart also refuses a new domain without a step.** `domainMigration.step` has no default (it was 1). An install
  that is moving to a new domain and ran step 1 by default writes `domainMigration: {step: 1}`.
- **A custom `grantAPI`.** `grantAPI` is empty by default on the agent and observe-k8s charts (the domain's group at `v1`). An
  install whose `grantAPI` names a ClearanceGrant group of its own keeps that group's names and needs no `productDomain`;
  one that set `grantAPI` to the legacy group needs the line like any other.
- **Programs run without a chart** (the core, the api, the agent, the grant-expiry webhook and observe-k8s) exit at start with the
  same two lines, unless they are given a ClearanceGrant group of their own (`--grant-api`). They do not look in the store or on
  the cluster to guess which kind of install they are in.
- **The plugin does not exit**: a sidecar that exits leaves the whole repo-server unready, ungoverned apps included. It
  refuses each render with the lines to add (`CMP-FAULT-CONFIG`), serves no last-known-good render in its place, and renders
  again once the sidecar has the line. `clearance-cmp doctor` fails the setting until then.

What else changes with the default (`clearancehq.dev`, [ADR 0004](adr/0004-permanent-identifiers-on-the-product-domain.md)):
the SDK-1 schemas' `$id`s move to `https://clearancehq.dev/schemas/` (the statement, change-request,
change-attestation and evidence schemas keep theirs), the SDK's reserved first-party kind prefix is
`dev.clearancehq.`, and `clearance verify` and `clearance attest verify` accept `https://clearancehq.dev/change-attestation/v1`
beside the legacy predicate type, which every verifier keeps accepting: packets signed before verify as they did.

**Not moved in 0.75.0, on a new install too:** the namespace labels `/protected`, `/environment` and `/protected-by`, the
Application annotations `/protect` and `/switched` (all under the legacy prefix), and the grant-expiry webhook's name. Moving
them is a second change, with its own release before 1.0.

## 0.76.0: the gate's remaining keys follow the migration step

SEP-18 moves the keys 0.75.0 left on the legacy prefix (the namespace labels `/protected`, `/environment`, `/protected-by`;
the Application annotations `/protect`, `/switched`; the wait Job's `/injected` label; the agent pod's `/gate-rule-checksum`;
the grant-expiry webhook's name; observe-k8s's own `observe-k8s.<domain>/beat`, `/body-stripped`, `/body-dropped-oversize`)
onto the same three steps as the grants ([product-domain.md](product-domain.md#the-migration-of-a-running-install)).
**Readers accept both prefixes at every step; only step 3 writes the domain's keys alone.**

- **The migration step is optional, and the default changes nothing.** An existing install that names the legacy domain
  (the 0.75.0 line) has nothing to add: each chart renders what 0.75.0 rendered and every step setting is ignored.
  Moving to the domain's keys, one step at a time, is up to you: 0.76.0 does not require it. The one line some
  installs must add is observe-k8s's own step when it runs with a domain other than the legacy one (below).
- **The required rename comes later.** The rename that every Go importer must follow (the Go module path) ships in a
  later release, with its own note there. Nothing in 0.76.0 renames a module, an import path, an image or a chart.

| | the legacy domain named | step 1 | step 2 | step 3 |
| --- | --- | --- | --- | --- |
| what you add | nothing | on `clearance-observe-k8s` with a new domain: `domainMigration: {step: N}` (any step; see below) | the same | the same; a new install writes `domainMigration: {step: 3}` on the agent and observe-k8s charts |
| what changes on the cluster | nothing: each chart renders what 0.75.0 rendered | a namespace labelled protected **only** under the domain is protected too (a second webhook entry; `clearance product-domain policy` adds a copy of the legacy policy for it) | the agent writes its labels, the switched marker and the wait Job's label under both prefixes | the domain's keys alone are written; the agent adds them to the namespaces it labelled; the policy is bound once per key; the webhook is named `grant-expiry.<domain>` |
| a key read under the legacy prefix | as before | accepted | accepted | accepted, and counted as deprecated (`D-legacy-gate-keys`, [deprecations.md](deprecations.md)) |

- **The step is per install, and per chart.** `clearance-observe-k8s` gains its own `domainMigration.step`: with a domain other
  than the legacy one (and other than a custom `grantAPI`'s group) the chart refuses to render until it is set, and the
  error says which to write. Clusters may sit at different steps (one at 2, another at 1), and the agent chart and
  observe-k8s in one cluster may differ, because every reader accepts both prefixes.
- **Fail closed.** A namespace labelled `protected=true` under either prefix is protected at every step: through step 2
  the legacy policy selects the legacy label and `clearance product-domain policy`'s copy selects the domain's where the
  legacy one is not `true`; at step 3 `clearance-protected-writes.<domain>` has two bindings, its own (the domain's label)
  and `clearance-protected-writes-legacy-label.<domain>` (the legacy label where the domain's is not `true`). The webhook
  has one entry per key the same way, so no write is checked twice.
- **Audit annotations.** Through step 2 the webhook keeps its legacy name, so its audit annotation does not change; at step 3
  the entry for the domain's label is `grant-expiry.<domain>` (a webhook name needs three segments, so the domain alone
  cannot be one), and its annotation is `grant-expiry.<domain>/expired-grant`. Alerts or audit queries on the old key
  change at step 3.
- **An ApplicationSet** that owns a gated Application preserves the agent's `switched` marker under a key the step writes
  (`spec.preservedFields.annotations`): add `<domain>/switched` before step 3.
- **Your own manifests that name these keys.** Before any cluster reaches step 3, search the repositories you deploy from
  for the legacy keys and add the domain's form beside them. The usual places: an Argo CD `ignoreDifferences` on
  observe-k8s's `/beat` annotation; an ApplicationSet template that sets `/protect` on the Applications it generates (and
  preserves `/switched`, above); a NetworkPolicy whose `podSelector` matches the wait Job's `/injected` label. At step 3
  the wait Job carries only the domain's label, so a selector on the legacy key stops matching and the Job loses its
  network path.
- **Tenants** keep writing `/protect: "true"` under either prefix; the docs show the domain's form. A legacy annotation read
  at step 3 is counted, and stays accepted through every 1.0.x release.
- **Steps 1 and 2 of the installer's policies.** Render `clearance product-domain policy` again for the step: the output
  now holds the legacy policy's copy for the domain's label (`clearance-protected-writes-domain-label.<domain>`). It reads
  the legacy grants, so step 3's removal guard waits until the step-3 render replaces it.

## 0.76.0: upgrade the core and the agent before the wait image

From 0.76.0 the PreSync wait exits 0 on a cleared change only once the agent has reported that an active grant lists it
(CF-38, [the PreSync wait](gate/plugin.md)). Upgrade in this order: the core, then the agent, then the wait image (the
plugin's `CLEARANCE_WAIT_IMAGE`). A new wait image with an older core is not affected (that core answers no `granted` field, so the wait
does not wait for it). A new wait image with an older agent, which does not report, waits out `--granted-timeout`
(default 2 minutes) on every change it waits for and then exits 0 with a warning: syncs are slower, never refused.

## 0.76.0: an opted-in namespace is reported on before its first clear

With the opt-in on, the Argo CD agent's exception scan now watches every in-cluster namespace an Application opts into (the
annotation or the gate rule) that the agent is configured for, from the opt-in, not only from the namespace's first clear. The
label, and so admission's refusal, still waits for the merged grant: only the report starts earlier
([argo-agent.md](gate/argo-agent.md)). No value, flag or field changes.

- **An install that opted in and has no clear yet starts seeing `out-of-band` records** after the upgrade: one
  `deploy.exception` per namespace, reason and writer for the objects already there that no controller owns, including
  what the first sync will later replace: `result` "no grant annotation" for an object with no stamp (except one last
  written by a field manager in `exceptions.ignoreManagers`), "hash listed by no grant" for one that carries a stamp.
  The detail says the namespace is opted in and has no clear yet. Each is reported once; an object that a clear later covers is forgotten.
- To keep that first batch short, clear one change for each opted-in namespace before the upgrade, and list the platform
  controllers that write there in `exceptions.ignoreManagers`.

## 0.76.1: request fields have a fixed size

The core holds these request fields to a size, counted in bytes of UTF-8. No setting, chart value or schema version changes.

| Field | At most |
|---|---|
| `resource.id` and an agent's name on `POST /access/v1/evaluation` | 512 bytes |
| `subject.id` and other principals there | 2048 bytes |
| `context.hold.reason` | 4096 bytes |
| session and task ids | 256 bytes |
| `repo` on `POST /v1/clearances` and `POST /v1/provenance`, `effect.repo` on `POST /v1/decisions/{id}/outcome` | 512 bytes |
| `owner` on `POST /v1/clearances` | 200 bytes |

- **What a caller sees.** A longer value is a `400` that names the field and the limit, and nothing is recorded. From a
  `foreign` provider it is a deny, recorded with the rule `unparsable-request`.
- **A session that is already open with a session or task id over 256 bytes** has its later calls refused. Open a new session
  with a shorter id.
- **A long message is cut, not refused.** A decision's message or a record's `result` over 8192 bytes ends with a mark that
  says so.
- Records written before the upgrade are not changed: they are read, verified and exported as before.

([agent-path.md](agent-path.md))

## 0.77.0: each registering principal gets a config record at its first registration

The core now writes a `deploy.config` record on the first registration it sees from any principal that registers a change
(the Argo CD plugin's, a CI check's, a Terraform gate's or an SDK client's), in either enforcement mode. Before, a principal
that only ever ran in `enforce` never had its mode on the chain ([the config record](gate/plugin.md)). No value, flag or
field changes.

- **An existing install gets one `deploy.config` record for each registering principal that has none yet**, at that
  principal's first registration after the upgrade: `enforcement` is set, there is no `previous_enforcement`, and the result
  reads "enforcement is enforce (first registration from this principal)" (or `record-only`). A principal that already has
  one gets no first record: it gets a record only when its mode changes, as before.
- A stored config record with no `enforcement` string counts as no record, so that principal's next registration writes a
  first record.

## Adding a migration

1. Append to `migrations` in `internal/store/pg/migrate.go`: the next version, a name, `Kind`, `Release` (the release that
   ships it), `MinCore` (unchanged for expand; `Release` for contract, with `Retires`) and the DDL.
2. Add the release's row to `internal/compat/compat.json` (`schema_version`, `min_core`, `no_rollback`, provider ranges).
3. For a contract migration, make sure the shape is in `unused` with the release that stopped using it, a release before.
4. `go test ./internal/store/pg` runs the rules; a contract release's CHANGELOG section says no-rollback and names the
   migration.

## 0.77.0: trusted keys for Argo CD

Optional. The Argo CD plugin, its wait Job and the agent can be given the core's public signing key, and then act only on
a clearance token it signed ([trust-model.md](gate/trust-model.md#argo-cd-the-plugin-the-wait-job-and-the-agent)). An install
that sets no key works as before, with one warning on each plugin run and one when the agent starts. Upgrade in this order:

1. **The core.** From 0.77.0 a registration's answer carries the token. A plugin with a trusted key refuses every change of an
   older core, or of a core without a signing key (`tokenSigning.enabled` in `/readyz`).
2. **The agent chart**, with the admission policy and the grant-expiry webhook: they then accept the wait Job a plugin with
   a trusted key writes.
3. **The wait image** (`CLEARANCE_WAIT_IMAGE`, `waitJob.image`). An older image does not know the new arguments and fails the sync.
4. **The plugin**, still without a key. Run `clearance-cmp doctor`.
5. **The key**: on the agent (`trustedKeys`), then on one plugin, then on all. Take it from the key's source, not from the
   core you are about to check ([getting the pin](gate/trust-model.md#getting-the-pin)).

To go back, remove the key first, from the plugins and then from the agent, and only then downgrade.

Three plugin checks need no key and apply to every install: an answer about another app, environment, cluster, repository or
tree is refused (`CMP-REFUSED-ANSWER`); while the core is unreachable a remembered tree is served only at tiers 0 and 1; and
nothing is served more than 24 hours after the core last confirmed it. **An install whose own outage policy set tier 2 or 3 to
`allow-and-record` holds those tiers in an outage from this release.**

## 0.77.0: `core.correlation.businessKey` needs an HMAC key

Only an install that sets `core.correlation.businessKey` (`CLEARANCE_CORRELATION_BUSINESS_KEY`) has to act. `business_ref`
is now an HMAC-SHA-256 under a key you hold, and there is no unkeyed fallback: without the key the chart does not render
and the core does not start. **Add the Secret before you upgrade:**

```sh
openssl rand 32 > hmac-key
kubectl -n <namespace> create secret generic clearance-correlation --from-file=hmac-key
rm hmac-key
```

and set `core.correlation.hmacKey.existingSecret: clearance-correlation`. A program run without the chart sets
`CLEARANCE_CORRELATION_HMAC_KEY_FILE` to a file of at least 32 random bytes, on the core and on clearance-api. Records
already written keep their unsalted SHA-256, and `?business=` does not find them
([evidence.md](evidence.md#trace-and-business-correlation-oc-1)).
