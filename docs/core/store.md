---
summary: "The Postgres store with its one writer, coverage reads and background indexes, chain-suspect state, and building and testing the core."
brief: >-
  The store keeps the evidence, changes and definitions tables under a single writer. The page describes them, the
  coverage reads and the background indexes, and the chain-suspect state: when a pass finds a bad record, every
  write fails, no checkpoint is written and readyz answers 503. It ends with how to build and test the core,
  including the boundary package.
audience: [operate, author]
depth: 3
component: core
---

# The Go core: the store, building and testing

## The store (`internal/store`)

- **Same tables.** The core keeps `clearance_evidence`, `clearance_changes` and `clearance_definitions`, with the
  columns, indexes and jsonb shapes the Python core created (`pg.py` SCHEMA, verbatim, `CREATE ... IF NOT EXISTS`
  only). So the Go core can take over the live database at cutover without a migration. C-1 adds two
  tables of its own, created the same way on the next start: `clearance_tokens` (one row per cleared change: the
  cluster, nonce, key id, validity, revocation, the DSSE envelope and the JWT; indexed for the grant feed by
  `(cluster, expires_at)` and for the refresh by `expires_at`, both where not revoked) and `clearance_signing_keys`
  (the public keys the core has signed with). C-10 adds `clearance_feeds` (one row per cluster: the signed grant
  feed and the tokens it lists) and the index `clearance_evidence_app` (`((record->>'principal'), seq)` where the
  principal is `app:%`: the GitHub App installations' records, for clearance-api). The chart's reader role reads them through its default privileges. The gateway's
  tables (sessions, artifacts, inbox, events, holds, results) are not the core's and are left alone.
- **Versioned migrations (N-6).** The DDL above is migration 1 (`baseline`); a database from before N-6 adopts it with no
  DDL change (it is recorded in `clearance_schema`, and nothing else is touched), and later changes are further
  migrations, each in one transaction under the writer lock, forward only. A core refuses to start, with the code
  `schema_requires_newer_core`, when the schema needs a newer core than it is. See [Upgrading](../upgrade.md).
- **One writer.** Opening a writable store takes the advisory lock the Python core takes (`LockKey`, pg.py's
  `"clr0"`) on a dedicated connection and holds it for the store's life. Every write runs on that connection, and a
  second writer, Python or Go, fails to open, because two writers would fork the chain.
- **What the core promises about the chain** (FS-4, FS-5). The core never extends a chain that does not match the last signed
  checkpoint; it verifies every record since that checkpoint before it serves; and it keeps re-verifying the whole chain in the
  background, waiting `CLEARANCE_VERIFY_INTERVAL` (default 24 hours) after each pass ends before it starts the next, and a record
  edited in place is found by the next pass that reads it, after which the core stops writing. The interval is not a bound on
  detection: an edit of a record a running pass has already read is found by the following pass, up to the interval plus two
  passes' length later. Compared with a core that verified the whole chain on every start: an in-place edit of an old record is caught after
  the start, not before it; a consistent rewrite of the chain, which verify-on-open without the ledger could not see, is caught at
  start when it reaches back to the newest signed checkpoint or below it (the record the checkpoint ends at then has another
  hash). A consistent rewrite only above that checkpoint is caught by the evidence ledger, where its witnessed checkpoints cover
  it: at a start from genesis, or by the first background pass after a start from a checkpoint, which enters chain-suspect.
  Without that coverage it is not caught.
  - **At start.** The chain is verified from the newest signed checkpoint (from genesis when there is none, as on the first start
    after an upgrade, with no key, or when no checkpoint verifies), streamed in batches, so an edited, deleted or reordered row
    after it stops the core from starting instead of being extended. The core listens before it verifies, but serves only
    `/healthz` (200) and `/readyz` (503, `{"state":"verifying","verified":N,"of":M}`, then `{"state":"starting"}` for the rest
    of the start) until the chain is verified and the server is built; every other path answers 503. The same port then
    serves the full API without a gap. A stop (SIGTERM) during verification closes the listener and exits cleanly. The hash is the
    Python one byte for byte (`internal/canon`: `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
  - **In the background (FS-5).** Once the core serves, a verifier loop (`internal/core/verify.go`) re-verifies the chain from
    genesis, once after the start (at once after a start from a checkpoint, about a minute after a start from genesis) and then `CLEARANCE_VERIFY_INTERVAL` after each pass ends. A pass verifies up to the count
    the core itself had committed when the pass began (not the table's last row, so rows removed from the tail, or every row, are
    a bad record at the first missing seq, and a tail that reaches that count with another head is a bad record at its last seq), on the read pool, without the writer lock: appends are not blocked while it runs and are not part of that pass
    (the next one covers them). A clean pass writes a signed checkpoint of that count (with a key) and sets
    `clearance_chain_verified_count` and `clearance_chain_verified_timestamp_seconds`. A pass that cannot read the chain (a
    database error) is logged and tried again in ten minutes; it is not a finding.
  - **Chain-suspect.** A pass that finds a bad record puts the store in the chain-suspect state: every write (`Atomic`) returns
    `store.ErrChainSuspect` and the HTTP layers answer 503; no checkpoint is written; the core logs at error level and
    `clearance_chain_suspect` is 1; and `/readyz` answers 503 with `{"state":"chain-suspect","seq":N,"reason":"..."}`, the first bad
    record and why. Reads still answer on the pod itself, but the failing `/readyz` takes the pod out of its Service, so during
    chain-suspect reach the pod directly (for example `kubectl port-forward`) to read the evidence for the investigation. The chart's
    second Service, `<core name>-status` (`publishNotReadyAddresses: true`), keeps the pod's endpoints, for readiness reads only
    (the PreSync wait's `--status-url`, [gate.md](../gate/plugin.md#the-presync-wait)).
    **A restart does not clear chain-suspect.** Where the bad record lies decides what a restart sees. A bad
    record after the newest checkpoint that verifies (or anywhere, when the start is from genesis) is in the part `pg.Open`
    verifies before the core serves, so the restart **refuses to start** with that record's error and the background loop never
    runs: look at the failed start's log, not at `/readyz`. So does a changed hash in the record a checkpoint ends at
    (`ErrCheckpointHeadMismatch`, [Upgrading](../upgrade/restore-and-recover.md#a-chain-that-disagrees-with-a-checkpoint)). Every other finding gets
    past the start's own check, and the marker below keeps the core in chain-suspect.
  - **The chain-suspect marker (CF-7).** When a pass enters chain-suspect, the store also writes a row to
    `clearance_chain_suspect` (`id`, `seq`, `reason`, `found_at`, and `cleared_at`, `cleared_by`, `cleared_reason`, `recorded`)
    on the writer connection. If that insert fails it is logged at error level and the core stays in chain-suspect anyway, but
    only until it stops: with no row, a restart finds no marker and can start writable. At every start, after the migrations and the start's verification, `pg.Open` reads the
    uncleared marker with the lowest `seq`; if there is one the core **starts in chain-suspect** with that `seq` and `reason`:
    every write is refused (503), `/readyz` answers the same 503 body as before the restart, `clearance_chain_suspect` is 1,
    reads still answer, the background loop does not run, and no new change attestation is signed or logged (one already in flight finishes, see below; the outcomes wait in an in-memory queue, with no retry counted; the start after the clear catches up, but its catch-up scans only the chain's last 2,000 records, so an outcome older than that is not queued again and gets no attestation). A background pass that enters chain-suspect while a signing is in flight waits for that one signing and its log entry to finish before it returns; no signing starts after it. The rest of the start runs as usual (with or without a key); the
    writes it would make (publishing the signing key, the directory file's record, the start checkpoint) are refused and logged
    at error level, and do not stop the start. One write does stop it: with the ledger key source `minted` (`CLEARANCE_LEDGER_KEY_SOURCE`) and no key
    row yet, the first key is minted through `Atomic`, a suspect store refuses that, and the start fails with `core: the ledger
    key` instead of serving reads or `/readyz`. A marker table that cannot be read refuses the start. The table is not part of the
    evidence chain, and `clearance chain verify` never reads it. This matters most for a tail rewritten consistently (every
    hash link valid) above the newest signed checkpoint: after a restart the start accepts the rewritten tail as the committed
    head and a pass would verify clean, so without the marker the core would accept writes and sign a checkpoint over the
    rewrite.
  - **A marker from a start.** With the ledger on, a start writes a marker too when a witness cosigned records the chain
    lacks ([The witnesses are asked at every start](ledger.md#the-witnesses-are-asked-at-every-start)). That comparison comes
    before every other write of a start except the migrations, so also before the clears below are recorded.
  - **Clearing it.** Only an operator clears a marker, after investigating:
    `clearance chain clear-suspect --dsn <DSN> --reason "<text>" [--by <name>]` (`--dsn` defaults to `$CLEARANCE_DSN`, `--by` to
    the OS user; the `CLEARANCE_DB_AUTH` settings apply as for `chain verify`). It sets `cleared_at`, `cleared_by` and
    `cleared_reason` on every uncleared marker in one transaction and prints each one it cleared. It refuses an empty reason
    (exit 2, nothing changed), a reason over 512 bytes and a name over 128 bytes or on more than one line, so the record below holds
    them whole. It does not need the core stopped: a running core keeps its in-memory state until it restarts.
  - **What a clear records.** At the next start, for each cleared marker whose `recorded` is false, the core appends one
    `audit.event` record (the existing kind; `provider` the core, `ts`, `tool` and `provider` verified, the rest claimed) and
    sets `recorded`, in one transaction. A clear is recorded only at an open that succeeds with no uncleared marker left: while
    another marker is uncleared, or when the start's verification fails, nothing is recorded and the clear waits for a later start. Its `audit` object is: `action` `chain.suspect.cleared`, `actor`
    `{"type":"operator","id":<cleared_by>}`, `target` `{"type":"evidence-record","id":<seq>}`, `result` `ok`, `occurred_at` the
    clear's time, and `detail` with `marker_id`, `seq`, `reason`, `found_at`, `cleared_by`, `cleared_at` and `cleared_reason`.
    A clear that cannot be recorded is logged at error level and tried again at the next start. A clear is not a verdict on the
    chain: the start and the first background pass run as above, with three outcomes. A bad record in the range the start
    verifies refuses the start, and no marker is written. A bad record only the background pass finds puts the core in
    chain-suspect again, with a new marker. A tail rewritten consistently above the newest signed checkpoint and outside the
    witnessed ledger's coverage passes both and is not found again: after the clear the core accepts writes and can sign a
    checkpoint over it.
  - **The limit.** Someone who can write to the database can also delete or clear the marker. The marker guards against a
    careless or automated restart; the [evidence ledger](ledger.md#the-evidence-ledger-c-3), whose witnessed checkpoints a rewrite cannot
    match, guards against a database-level attacker (it detects a rewrite within the size its witnesses countersigned), together
    with an alert that fires on `/readyz` answering 503 with `"state":"chain-suspect"`, or on `clearance_chain_suspect == 1`
    once the metrics listener is on ([Detecting tampering](../install/chart.md#detecting-tampering)). A rollback to the release before
    ignores the marker (it does not know the table), so it can start writable; its own start verification may still find the
    bad record and refuse the start (it verifies the whole chain from genesis); a record changed after that start goes
    undetected until the next restart, because it has no background pass or chain-suspect state.
  - With no key (no checkpoint can be written) the loop still
    runs and still enters chain-suspect. The `/readyz` 503 takes the core out of its Service: the Kubernetes readiness probe is
    the signal, and the gauge and the log are for alerting.
  - **Gauges** (`StartProgress.WriteMetrics`, on the metrics listener when it is on): `clearance_chain_verified_count` (records
    the last clean pass covered, 0 before the first), `clearance_chain_verified_timestamp_seconds` (when it ended, 0 before the
    first) and `clearance_chain_suspect` (0 or 1).
  - **Alerts (FS-8, Beta).** Chart `core.alerts.enabled: true` renders a `PodMonitor` for the core pods and a `PrometheusRule`
    (Prometheus Operator CRDs needed; `core.alerts.labels` carries the labels your operator selects on). It needs
    `core.metricsListen`: the chart refuses to render without it. Two alerts on the chain (the same rule's `clearance-ledger` group is under [Ledger alerts](ledger.md#ledger-alerts)):
    - `ClearanceChainSuspect` (critical): `clearance_chain_suspect == 1`, `for: 0m`. Writes are refused. The first bad seq is in the
      `/readyz` body (reach the pod directly); a restart does not clear the condition.
    - `ClearanceChainVerificationStale` (warning): `clearance_chain_verified_timestamp_seconds == 0 or time() - clearance_chain_verified_timestamp_seconds > verifiedStaleAfter`
      (default `50h`: two intervals of margin over the default 24h), `for: 2h`. The timestamp is 0 until the first clean pass, so a
      fresh core matches the expression from its start; the 2 h `for` is the room for that first pass. On a 1M-record chain the
      first pass starts at once after a start from a checkpoint (about a minute after a start from genesis) and verifies at about
      30,000 to 60,000 records/s depending on CPU, so it ends in well under a minute; 2 h covers chains of 100M records and
      more at the low rate. There is no `> 0` guard on purpose: a core that never completes a first pass should fire, and a guard
      would silence exactly that. A core whose pass keeps failing fires too. The `for: 2h` hold is by series continuity, not process lifetime: an evaluation that finds no matching series (the target down or gone, or a new pod with new labels) resets the pending timer, while a restart of the container in the same pod does not reset it as long as every evaluation still finds the series with the same labels, so the hold can complete across such restarts.
      `verifiedStaleAfter` must be longer than `core.verifyInterval`; with the alerts on, set the interval there, not as `CLEARANCE_VERIFY_INTERVAL` in `core.extraEnv` (the chart refuses that). A finding does not move the timestamp, which stays at the
      last clean pass, so after a finding the stale alert fires once that pass is older than `verifiedStaleAfter` for 2 h; the
      critical alert fires at once (`for: 0m`). After a restart the timestamp is 0 again (the core keeps it in memory) and a core
      that re-enters chain-suspect never sets it, so the stale alert then fires once the condition has held 2 h (sooner if it was already pending and the series carried across the restart). Route the critical one first.
      Both alerts match only this release's series: the PodMonitor attaches the pod's `app.kubernetes.io/instance` label
      (`app_kubernetes_io_instance`) and the namespace, and the rules select on both.
- **Signed verified checkpoints (FS-4).** After the chain is verified from genesis, the core writes a checkpoint of the verified
  count to `clearance_verified_checkpoints` (`count`, `head`, `origin`, `key_id`, `sig`, `at`), signed by the ledger log key
  when the ledger is on and else by the signing key (`CLEARANCE_SIGNING_KEY_FILE`). With neither key it writes none and says so
  in the log. The table is not part of the evidence chain, and `clearance chain verify` never reads it.
  - **The signed bytes** are four lines, each ending in a line feed: `clearance verified checkpoint v1`, the origin (the
    ledger origin, or the signing key's id; no control character), the count in decimal, and the head (the hash of record
    `count-1`, 64 lowercase hex). The signature is Ed25519 over those bytes (the ledger log key) or ECDSA P-256, ASN.1 DER,
    over their SHA-256 (the signing key). `key_id` names the key: the signing key's id, or the log key's 8-hex signed-note key
    hash. `internal/store/pg/testdata/checkpoint-v1.json` pins the bytes and an Ed25519 signature of one example.
  - **Starting from one.** At open the store takes the newest checkpoint whose signature verifies with a key the core holds
    (the signing key; the log key files, or for a minted log key the key store's generations, never the database's own key
    table), and verifies only the records after it. It first requires the chain to hold record `count-1` and its `hash` column to
    equal the checkpoint's `head`: a chain shorter than a signed checkpoint (truncated, or restored from an older copy) is refused
    with `pg: the chain is shorter than a signed verified checkpoint...` (`ErrCheckpointChainShort`), and a chain whose record
    differs, which is what a rewrite from an earlier record with every hash recomputed leaves, with `pg: the chain disagrees with
    a signed verified checkpoint...` (`ErrCheckpointHeadMismatch`). A checkpoint that does not verify (a key the core does not hold,
    a bad signature, another origin) is skipped and named in the log, and the next older one is tried; with none left the chain is
    verified from genesis, and the log says why. The start is logged: `verified from checkpoint count=... at=...` or `verified from
    genesis why=...`.
  - **When one is written.** After a verification from genesis (the first start of a release that has this, or a start with no
    usable checkpoint), and after every clean background pass (FS-5). A start from a checkpoint writes none. A checkpoint is only as strong as the keys: an attacker who holds the
    signing key or the log key can sign one for a rewritten chain, and one who can delete the checkpoint rows makes the next start
    verify from genesis, as before.
- **Read-only mode** (`pg.OpenReader`) is for clearance-api and `clearance chain verify --dsn`: no lock, no
  migration, every session read-only. Every statement runs under a statement timeout and a context deadline.
- **The ledger's checkpoints** (C-3) are `clearance_ledger_checkpoints` (size, origin, root, the signed note, time), created
  the same way; `store.Ledger` is the interface, implemented by `store/pg` and `store/memory`
  (`PutLedgerCheckpoint` refuses a checkpoint that would shrink or fork the one held; `MarkCheckpointed` then sets
  `assurance = 'checkpointed'` on the rows under it, one primary-key range of at most 5,000 rows per statement and
  transaction, in seq order, resuming where it stopped).
- **The ledger's public keys** (C-19) are `clearance_ledger_keys` (key id, origin, 32-byte public key, `not_before`,
  `not_after`), migration 2 (an expand migration: the previous core runs on it). `store.LedgerKeyReader` and
  `store.LedgerKeyWriter` (on a transaction) are the interfaces; the rules (`store.CheckAddLedgerKey`: one open key per
  origin, a key id and a generation never reused, then a partial unique index as the backstop; `CloseLedgerKey` sets `not_after` once
  and nothing else) are shared by `store/pg` and `store/memory` and run by the conformance suite.
- `store/memory` is the same interface in memory, for `clearance core --memory` and tests.

### Coverage reads and the background indexes

`GET /v1/coverage?scope=` pages the scope's records 1,000 at a time, one kind at a time, and reads the health look-back
(`Store.HealthBefore`) and the audit gaps. Those reads are fast only through the partial indexes the core builds in the
background after it starts, with `CREATE INDEX CONCURRENTLY` (`MapIndexes` in `internal/store/pg/indexes.go`):
`clearance_evidence_obs_page` (observations, assessments, resolutions, verifications and audit gaps),
`clearance_evidence_health_page` (health pages), and `clearance_evidence_health_src` and `clearance_evidence_health_ok`
(the look-back). Until an index is valid the read is slower (without
`clearance_evidence_obs_page` a page reads every record written in the window): **coverage reads are slow until the
indexes are valid**, which on a chain of millions of records can be many minutes after an upgrade. The core logs each
build's start, finish and duration. To check them:

```sql
SELECT c.relname, i.indisvalid
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE c.relname IN ('clearance_evidence_obs_page', 'clearance_evidence_health_page',
                    'clearance_evidence_health_src', 'clearance_evidence_health_ok');
```

Four rows, each `indisvalid = t`, means the plans below apply. A missing row is an index not yet started; `f` is a build
in progress or interrupted (the next start drops and rebuilds an interrupted one). `TestCoverageStatementPlansOnABusyScope`
(`internal/api`) holds the plans on a scope with 20,000 observations and 20,000 assessments in 24 hours and 57,000 older
records: each page is a range scan of the index of its kind with no Sort, and the look-back and the audit-gap read read a
small part of the scope's history. It logs the time of one full statement and asserts no duration.

**Evidence by session or task.** Four more indexes from the same background build serve `GET /v1/evidence` and its counts:
`clearance_evidence_session` and `clearance_evidence_task` (the records of one session or one task, by `seq`), and
`clearance_evidence_session_open` (who opened each task, which every read by a person who is not an auditor looks up)
and `clearance_evidence_session_open_caller` (the same by verified caller and task, which a session reader's read looks
up).
Until they are valid, those reads can scan the whole chain, and on a chain of millions of records they can pass
`statement_timeout` and answer 503. The query above checks them too, with their names in its list.

**A person's evidence pages.** A page of `GET /v1/evidence` for a person who is not an auditor first reads the newest
1,000 records from its cursor and keeps those that the person may see. For a person who sees much, that fills the page.
For the rest of a page that is not full, the store starts from the person: it finds the tasks whose first `session.open`
names the person, and merges the records of those tasks with the records that the person sees through an agent, an app or
their own name, newest first. So the cost follows what the person sees, and not the length of the chain. Four more
indexes from the background build serve this:

| Index | Holds |
| --- | --- |
| `clearance_evidence_open_person` | the `session.open` records with a task, by principal and task |
| `clearance_evidence_person` | the records with no session whose principal is a person (`user:`) |
| `clearance_evidence_agent` | the records that name an agent, by agent |
| `clearance_evidence_app_name` | the records that name an app, by app |

- **While one of them is missing**, the page is one walk along the chain, as before. The answer is the same.
- **A person with many tasks, agents and apps** also gets a walk after the first 1,000 records. The limit is the square
  root of the number of records in the chain, and 1,000 at most. A task that the person opened many times counts once.
- **A read with a filter on** a task, a session, a trace, a business value, an installation or a scope, and the list of
  exceptions, do not use the merge: an index of their own serves them.
- **Cost on write.** A record with an agent and an app adds one entry of about 70 bytes to each of two indexes. Measured
  with 30,000 records of about 1.3 KB, each with an agent and an app, the four indexes together are 4.3 MB of 54 MB. An
  insert in bulk writes 13% more WAL and takes about 23% longer (59 against 48 microseconds for each record).
- An older core does not use these indexes and does not remove them. It runs on the database as before. To get the space
  back after a rollback, drop them with `DROP INDEX CONCURRENTLY`; the next core that knows them builds them again.

## Building and testing

```shell
go build ./cmd/clearance
go test -race ./...          # the Postgres tests need CLEARANCE_TEST_DSN and skip without it
tools/fuzz-all.sh 10s        # every Fuzz* target, as CI runs them
tools/fuzz-all.sh 30s ./providers/argocd/cmp ./internal/argosrc   # only the Argo CD plugin's, as the cmp-fuzz job does
```

CI (`.github/workflows/go.yaml`) runs vet, gofmt, the race tests, the fuzz targets (the Argo CD plugin's run in
`.github/workflows/cmp.yaml`, with its smoke, upgrade, soak and HA jobs: [gate.md](../gate/plugin.md#the-plugins-release-gates-w-34-f7)) and govulncheck, and builds and dry-runs the `register` action. The contract is
regenerated with `go generate ./internal/server`. The release version is the `VERSION` file (`internal/release`):
`tools/pyclient` writes it into the Python client, and the release workflow checks the tag against it
(`go run ./tools/releasenotes -check-tag vX.Y.Z`). The agent-definition schema (`schemas/agent-definition.schema.json`, read by
`internal/profile`) is Clearance's and is published with each release. Its profile names the sections the core reads
(`tierCeiling`, `tools`, `repos`, `models`, `network`, `compute`, `limits`, `apis`); any other profile key is a section a
platform adds for its own policy, which must be an object and which the core passes through unread (`RawProfile`, where
a policy bundle may read it). Unread is not unreviewed: adding, changing or removing such a section is tier 2 in a
definition review and waits for a person at the gate. Its triggers work much the same way: `manual`, `interval`, `alert`
and `event` are closed (a field one does not name is refused), and any other lower-case word is a trigger type a
platform adds, whose other fields are free and which the core passes through unread. A definition review compares such a
trigger whole, so any change to it
is a change in authority ([clearance-api.md](../clearance-api/design.md#reviewing-a-definition-and-its-release-v0200)). A platform
that wants its sections or triggers checked validates its definitions against a stricter schema of its own.

### The boundary (`internal/boundary`)

What the core is not, as tests over its non-test source (`internal/`, `cmd/`, `client/`) and the Python client:

- **No session store, MCP server or tool dispatch.** `go list -deps` of the core names no MCP SDK and no model
  provider's SDK; no package is named for a gateway part (sessions, dispatch, MCP, the model proxy, the inbox,
  runtimes, triggers); no identifier is a session store, dispatcher, MCP handler, tool registry, model proxy or
  inbox; no string literal is the `/mcp` endpoint, an MCP method or a model API route. `SessionState` (a session as
  the gateway reports it in a decision request) and the actions `session.open` and `session.spawn` are decision
  vocabulary and stay. Those are Autopilot's (R-3).
- **No Hangar vocabulary** (R-5): no string literal or identifier, and no line of an embedded data file, names Hangar
  or one of its products, with one recorded exception (`internal/product`, the legacy product names).

Comments are not checked: they may say where a port came from. Each check has a test that it finds what it should. The image (`Dockerfile`) and the Helm chart (`charts/clearance`) are
in [install.md](../install.md); every variable above is a chart value, and `internal/tools/charttest` fails when one is not.
