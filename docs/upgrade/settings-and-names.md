---
summary: "Upgrade steps for renamed chart values, the schema migrations described with them, and the Argo CD provider's three vocabulary settings."
brief: >-
  This page lists the chart values that were renamed and what happens to the old names; what schema migrations 2
  to 6 add and how each behaves on a rollback, including the background chain verification and chain-suspect; and
  the three names the Argo CD agent and plugin once had built in (the application label, the environment label and
  the release id annotation), which are now settings.
audience: [operate]
depth: 3
component: install
---

# Upgrading: chart value renames and vocabulary settings

## Chart value renames

0.79.0 renames more settings. The old names still work; [the upgrade note](notes-by-release.md#setting-names) has the whole
list. The renames below are older.

The group directory's settings have neutral names (0.72.0, [directory.md](../directory.md#deprecated-names)): `backstage.url`,
`backstage.tokenAudience` and `backstage.tokenExpirationSeconds` are now `directory.backstage.url`, `directory.backstage.tokenAudience` and `directory.backstage.tokenExpirationSeconds`, and the core's and the api's
`BACKSTAGE_URL` and `BACKSTAGE_TOKEN_FILE` are now `CLEARANCE_DIRECTORY_URL` and `CLEARANCE_DIRECTORY_TOKEN_FILE`. The old names
work until the removal release in [deprecations.md](../deprecations.md) (`D-backstage-values`, `D-backstage-env`); the new name wins
when both are set. A values file on the old names renders what the release before rendered, plus a deprecation comment in the
core's and the api's env (`internal/tools/charttest` holds that render as a golden file). Moving to the new values changes the env
names the chart renders and nothing else, so the pods restart once.

The chart accepts the old form of a renamed value until the next MAJOR chart version, and says so in its NOTES. No old form is removed
sooner than [the deprecations page](../deprecations.md) says.
`ledger.existingSecret` is now `ledger.key.existingSecret`, and a string `ledger.key` (the file name inside that Secret) is
now `ledger.key.item`; `ledger.key` is a map with `source` (`file` by default, or `minted`), `existingSecret`, `item`,
`store` and `origin` ([core.md](../core/ledger.md#keys)). A values file that sets neither renders the same manifests as the release
before, and one that sets the old names does too: `internal/tools/charttest` holds the previous chart's render as golden files and
compares them byte for byte. Migration 2 (`clearance_ledger_keys`) is an expand migration: a core of the release before
runs on it, and nothing reads it unless `ledger.key.source` is `minted`.

Migration 3 (`sync-streams`, release 0.63.0) is an expand migration too: four tables for the mirrored streams of the sync receiver
(`clearance_sync_streams`, `_records`, `_checkpoints`, `_attestations`, [sync.md](../sync/receivers.md#what-the-receiver-stores)). A core of the release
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
checkpoint it signed (FS-4; [core.md](../core/store.md#the-store-internalstore)). A core of the release before runs on the new schema (it never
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
([Recovering from chain-suspect](restore-and-recover.md#recovering-from-chain-suspect)); if the marker's insert failed (logged at error level), the
barrier lasts only until the core stops and a restart can start writable. Alert on a core whose `/readyz` answers 503 with
`"state":"chain-suspect"` (and on `clearance_chain_suspect == 1` when the metrics listener is on) and on a core that stays unready
([Detecting tampering](../install/chart.md#detecting-tampering)). The ledger detects a rewrite only within the size its witnesses have
countersigned; with the ledger off nothing outside the core does, and someone who can write to the database can also delete the
marker. Turn the ledger on where tampering matters ([core.md](../core/store.md#the-store-internalstore)). After the upgrade, expect the first
pass to read the whole chain once.

Migration 6 (`chain-suspect`, release 0.65.0) is an expand migration: one new table, `clearance_chain_suspect`, a row per finding of
the background verification (CF-7). The core writes a row when it enters chain-suspect, reads the uncleared rows at every start, and
records a clear in the chain at the next start after `clearance chain clear-suspect`. A core of the release before runs on the new
schema (it never reads the table), so rolling back works, and `internal/store/pg` tests exactly that; but that core ignores the marker (it does not know the table), so after a rollback it can start writable over a finding; its start verifies the whole chain from genesis, so a bad record still there refuses the start; a record changed after that start goes undetected until the next restart, because it has no background pass or chain-suspect state. Do not roll back a core that is in
chain-suspect.

Migration 7 (`sync-stream-readers`, release 0.77.0) is an expand migration: one nullable column, `clearance_sync_streams.readers`,
the read-only callers of a mirrored stream ([sync.md](../sync/routes.md#registering-a-stream)). A core of the release before runs on the new
schema, so rolling back works, but it ignores the list: a reader gets `403`, and a `PUT` that has `readers` is `400`. **A `PUT`
without it, on the older core, leaves the stored list alone, so after the upgrade the old readers have access again.** Send each
registration again after upgrading if a reader was meant to be removed. The migration takes a brief exclusive lock on
`clearance_sync_streams`, which is small, and sets no `lock_timeout`: a long backup that is reading the table could delay the
core's start (a migration that takes more than 5 minutes fails the start).

Migration 8 (`change-ever-cleared`, release 0.77.0) is an expand migration: a nullable column, `clearance_changes.ever_cleared`,
and a partial index of the rows where it is still unset (CF-45). The core sets it when a change is cleared and never unsets it, and
reads it to name only a model that ran in a held model change's reason ([subjects.md](../gate/subjects.md)). The index is built by the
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

Migration 10 (`last-applied`, release 0.78.0) is an expand migration: a new table, `clearance_last_applied`, with one row for each
cluster, environment and application, the change last applied there. It changes no existing table, so it waits for no lock on one.
After each start the core fills missing rows in the background, in batches, from the changes and the chain's `deploy.outcome`
records. A core of the release before runs on the new schema (it never uses the table), so rolling back works; on it running
versions lapse after 7 days again, and the next start of this release gives them their token back.

Migration 11 (`commit-changes`, release 0.79.0) is an expand migration: two new tables, `clearance_commit_changes` (the change that
answered a commit registered with an already cleared tree or an already registered plan) and `clearance_deployment_requests` (which change keeps a GitHub
deployment's entry). It changes no existing table, so it waits for no lock on one. A core of the release before ignores both, so
rolling back works; read [the note on 0.79.0](notes-by-release.md#deployment-waits-for-every-change) first.

Migration 12 (`grant-use`, release 0.82.0) is an expand migration: two new tables, `clearance_grant_uses` (the replaced changes whose
token the core keeps because they are, or may be, in use) and `clearance_grant_answers` (whether a cluster's Argo CD agent says so). It
changes no existing table, so it waits for no lock on one. A core of the release before ignores both, so rolling back works; it
revokes the tokens that only those rows kept. Read [the note on 0.82.0](notes-by-release.md#replaced-version-in-use) first.

`clearance-observe-k8s` 0.69.0 renames `rules.argoControllerSubject` (`system:serviceaccount:<namespace>:<name>`) to
`argocd.applicationControllerServiceAccount` (`<namespace>/<name>`); the old name is read, and wins, under the rule above.
The same release moves the chart's platform-specific defaults out of the chart (OS-10, a breaking change): an install that
relied on them sets them in its values before it upgrades, or its rule set, noise rules and Crossplane rule change.
[observe-k8s.md](../observe-k8s/collector.md#defaults-that-left-the-chart-os-10-a-behaviour-change-for-upgraders) lists each one and the
values that keep the old render byte for byte.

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
