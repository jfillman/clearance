---
summary: "The Go clearance-api: its routes and roles, the grant feed and token, the person CLI reads, environment and indexes."
brief: >-
  clearance api is a subcommand of the one binary and the chart's two-replica api Deployment; it reads through a
  read-only database role and writes nothing. This page has what you get, the guardrails, every route with its role,
  the grant feed and clearance tokens, cost counts, the gates' reads, reads for the person CLI, differences from the
  Python API, environment variables, indexes, change history and attestations, and verifying against api.py. The
  contract is OpenAPI 3.1 in contract/clearance-api.json.
audience: [operate, author]
depth: 3
component: api-cli-web
---

# clearance-api: routes, roles and environment


Status: **Built and deployed** in Go (R-2b, `clearance api`, `internal/api`): the `clearance-api` Deployment runs it
(cutover 2026-11-03). The Python `api.py` it replaced left the repository in v0.30.0
(the runtime's reads moved to Autopilot's gateway API). This page and [observations and coverage](observations-and-coverage.md) are the Go API; [the design page](design.md)
is the design as built in Python (v0.13.0 to v0.25.0), kept for the record and because every route the Go API kept
has the same path, parameters, answer and status codes.

## The Go clearance-api (R-2b)

`clearance api` is a subcommand of the one `clearance` binary and the chart's `api` Deployment (two replicas). It
reads what the core committed through `pg.OpenReader`: its own read-only DSN, no writer lock, no migration, every
session `default_transaction_read_only`, `statement_timeout` 5 s, a pool of `CLEARANCE_API_POOL` (5) connections.
It writes nothing. After R-3 the Autopilot gateway serves its own read API for the runtime (sessions, runs, agents,
the inbox, trigger history, results), so the Go API serves only Clearance's own reads.

### What you get

- Evidence: list (filters, `seq` cursor), one record, the chain check, counts by rule, tool, agent, app or decision.
  Every record goes through `evidence.Project` (v0-draft rows gain `provider` and `subject`, named in `projected`)
  with `assurance` beside it ([evidence.md](../evidence.md)).
- PR receipts and the agent-gate verdicts (`provenance.verify` records) for a repo or a PR.
- The deployment gate: changes, counts, one change (with its live clearance token, C-1), the grant feed (a
  cluster's cleared changes with their tokens), and the gate's baseline policy.
- The clearance token verification keys (`GET /v1/keys`, public): what a verifier checks tokens with offline.
- The decision policy as data (rules in evaluation order with the bundle each came from as `pack`, the tool registry, and `core` plus the loaded bundles as `packs`) and the
  dry-run explainer, which runs the real engine (`decide.(*Engine).Decide` and the new `decide.(*Engine).Trace`, the
  port of `Policy.trace`) on a fresh session of a definition. Records nothing, spends nothing.
- The agent definitions Clearance decides with (`GET /v1/definitions`): the bundled set and the cluster pins the core
  stored in `clearance_definitions`, each with its `source`; the pins that did not load under `rejected`.

### Guardrails

- GET only; a request with a body is 413, another method on a known path 405, an unknown path 404 (JSON errors).
- Every query parameter is checked against the route's list: an unknown or a repeated one is 400 (api.py ignored
  them). `limit` is capped at 200 (not refused); `since`/`until` must look like ISO times.
- Every route but `/healthz`, `/readyz`, `/v1/keys`, `/v1/ledger/keys`, `/v1/ledger/vkeys` and `/v1/contract` needs a bearer token (`internal/authn.FromEnv`: TokenReview,
  people's OIDC, foreign workloads of another cluster, by public issuer). Roles exactly as api.py ([Who sees what](design.md#who-sees-what); for the observation reads, [Observations and the coverage statement](observations-and-coverage.md#observations-and-the-coverage-statement-o-1)).
- Server timeouts: read-header 5 s, read 10 s, write 30 s, idle 120 s, a 25 s deadline on every handler, 64 KiB of
  headers (the explainer's `args` are capped at 16 KiB).
- One access-log line per request: method, path, status, bytes, duration, principal. Never the query (the
  explainer's `args` are in it), a header or a token. A store failure is 503 `read failed`, the cause logged only.

### Routes: every api.py route, and where it went

| api.py operation | Path | Go `clearance api` |
|---|---|---|
| listEvidence | `GET /v1/evidence` | **ported**; adds `outcomes` (below), `installation` (C-10) and `coverage` (one state or a comma-separated list: `authorized-and-verified`, `observed-not-attributed`, `out-of-band-detected`, `coverage-unavailable`, `break-glass`, `attempted-refused`; unknown is 400), `trace` (OC-1) and `business` (a raw business value, matched by its keyed hash: [evidence.md](../evidence/fields-by-revision.md#trace-and-business-correlation-oc-1)) |
| getEvidence | `GET /v1/evidence/{seq}` | **ported** |
| verifyEvidence | `GET /v1/evidence/verify` | **ported** (auditors) |
| countEvidence | `GET /v1/evidence/counts` | **ported**; takes every list filter but `business` (a 400), adds `outcomes`, `installation` and `coverage`; `by=coverage` totals per state; `by=cost` (A-4, below) |
| getPolicy | `GET /v1/policy` | **ported** |
| explainPolicy | `GET /v1/policy/explain` | **ported** (`decide.(*Engine).Trace`) |
| listReceipts | `GET /v1/receipts` | **ported**; adds `installation` (C-10) |
| listProvenance | `GET /v1/provenance` | **ported**; adds `installation` (C-10) |
| listClearances | `GET /v1/clearances` | **ported**; adds `cluster`, and `cluster=<c>&state=cleared` is the grant feed (C-1, below); adds `awaiting=me` ([below](#reads-for-the-person-cli)) |
| countClearances | `GET /v1/clearances/counts` | **ported** |
| getClearance | `GET /v1/clearances/{id}` | **ported**; adds `token` (C-1) and `attestation` (C-2: the digest, backend and Rekor index of the signed change attestation, or `null`) |
| (new) getClearanceAttestation | `GET /v1/clearances/{id}/attestation` | **new** (C-2): the change's attestation as a Sigstore bundle, for `clearance attest verify`; 404 until a deploy reports an applied outcome ([core.md](../core/tokens.md#change-attestations)) |
| (new) whoami | `GET /v1/whoami` | **new**: who the token is and what the api resolves it to ([below](#reads-for-the-person-cli)) |
| (new) verifyClearanceAttestation | `GET /v1/clearances/{id}/attestation/verify` | **new**: the stored bundle verified server-side ([below](#change-history-and-attestations)) |
| (new) listChangeRecords | `GET /v1/clearances/{id}/records` | **new**: one change's `deploy.*` records in chain order ([below](#change-history-and-attestations)) |
| (new) listAttestations | `GET /v1/attestations` | **new**: the signed attestations, newest first ([below](#change-history-and-attestations)) |
| (new) getAttestationConfig | `GET /v1/attestation-config` | **new**: Rekor's public URL, the keyless identity and issuer, the static key ids, the offline verify command |
| getClearancePolicy | `GET /v1/clearance-policy` | **ported** |
| (new) explainClearancePolicy | `POST /v1/clearance-policy/explain` | **new** (SDK-9, beta), served by the **core** beside the other gate writes (the api's reads take no body): a change description (a built-in kind or one loaded from a signed pack, SDK-2) in, the baseline tier and every rule that set a tier out; stateless, registers nothing, and a hosted recorder answers 501; it explains a change's tier, where `GET /v1/policy/explain` dry-runs an agent's tool call; a person or a delegate naming one ([change-description.md](../change-description.md#explain-lint-and-test-beta)) |
| getContract | `GET /v1/contract` | **ported**; an OpenAPI 3.1 document since C-10, naming `x-clearance-core` (`CLEARANCE_CORE_URL`) and `x-clearance-gateway` |
| (healthz, readyz) | `GET /healthz`, `/readyz` | **ported**; readyz checks the database |
| (new) listDefinitions | `GET /v1/definitions` | **new**: the definitions Clearance holds, api.py's agent view without the gateway's `hold` |
| (new) listExceptions | `GET /v1/exceptions` | **new** (C-6): the packet's exceptions: every `deploy.exception` (`kind=` out-of-band, drift, untraced-apply, digest-mismatch, attempted-refused, monitoring-protection), `deploy.degraded`, `breakglass.open`, `breakglass.close`, and every `coverage-unavailable` record; `tool`, `kind`, `app`, `since`, `until`, `limit`, `after`; newest first, cursor `seq`; (every signed-in person, a delegate for one, an auditor and an observation reader see every exception, O-5; redacted for all but an auditor, see "What a person reads" in [Observations and the coverage statement](observations-and-coverage.md#observations-and-the-coverage-statement-o-1)) ([gate.md](../gate/exceptions.md#the-packets-exceptions)) |
| (new) listObservations | `GET /v1/observations` | **new** (O-1), any signed-in person, a delegate for one, or an auditor (O-5): a scope's `observation` records (`kind=assessment`, `resolution` (every edit of one is a record of its own: the history) or `observation.verification` for those); `scope` required, `source`, `since`, `until`, `limit`, `after`; newest first, cursor `seq` |
| (new) listObservationHealth | `GET /v1/observations/health` | **new** (O-1), any signed-in person, a delegate for one, or an auditor (O-5): a scope's `observation.health` and `observation.audit-gap` records, same parameters |
| (new) getCoverage | `GET /v1/coverage` | **new** (O-1), any signed-in person, a delegate for one, or an auditor (O-5): the three-part coverage statement of a scope and window ([below](observations-and-coverage.md#observations-and-the-coverage-statement-o-1)) |
| (new) listTargets | `GET /v1/targets` | **new** (the Map), any signed-in person, a delegate for one, or an auditor: the declared target registry, the union of every source's published set ([below](observations-and-coverage.md#the-coverage-map-and-the-target-registry)) |
| (new) getMap | `GET /v1/map` | **new** (the Map), same readers: the coverage map in one read, the registry joined with the records ([below](observations-and-coverage.md#the-coverage-map-and-the-target-registry)) |
| (new) getLedgerKeys, getLedgerVKeys | `GET /v1/ledger/keys`, `GET /v1/ledger/vkeys` | **new** (C-19): the evidence ledger's log public keys, from `clearance_ledger_keys` (the core mints the key; [core.md](../core/ledger.md#keys)); public; `503 {"error":"ledger key not minted"}` until there is one |
| (new) getKeys | `GET /v1/keys` | **new** (C-1): the clearance token verification keys, a JWKS, from `clearance_signing_keys`; public |
| (new) getGrantFeed | `GET /v1/grant-feeds/{cluster}` | **new** (C-10): the cluster's **signed** grant feed, for grant-sync (below) |
| (new) listInstallations | `GET /v1/github/installations` | **new** (C-10): the GitHub App's installations as the records name them |
| (new) getBehaviour | `GET /v1/behaviour` | **new**, beta, auditor only: the [behaviour report](../behaviour.md), per agent over a period, from the verified chain |
| (new) streamEvents | `GET /v1/stream` | **new** (C-10): server-sent events of new records and gate state changes |

### The grant feed and the token (C-1)

- `GET /v1/clearances/{id}` adds `token` beside the change: the live clearance token (`{nonce, key_id, issued_at,
  expires_at, dsse, jwt}`), or `null` when the change has none (not cleared, revoked by a new head, lapsed, or a
  core without a signing key). Anyone who may read the change gets it.
- `GET /v1/clearances?cluster=<c>&state=cleared` is the **grant feed** the grant-sync agent (G-ARGO-3) reads: the
  cluster's cleared changes whose token is live now, each with `token`, newest first, paged by `updated_at` like
  the list. Any other list carries no tokens. `cluster` alone filters the list.
- **Feed readers** (`CLEARANCE_API_FEED_READERS`, `<principal glob>=<cluster>` pairs; chart `api.feedReaders`) are a
  role of their own: a grant-sync agent on a protected cluster (for example `prod-cluster/<ns>/<sa>` through the
  foreign-cluster issuer). A feed reader may read only the feed of its own clusters and the changes on them, one at
  a time; any other route or cluster is 403.
- clearance-api never holds the signing key: tokens are signed and refreshed by the core and read here from
  `clearance_tokens`; the keys from `clearance_signing_keys`. The feed is indexed by
  `clearance_tokens_feed (cluster, expires_at) WHERE revoked_at IS NULL` and the token's primary key.
| listAgents, getAgent | `GET /v1/agents`, `/v1/agents/{name}` | **left for the gateway (R-3)**: they carry the trigger hold (control.py) and are the runtime's view; `/v1/definitions` is Clearance's part of them |
| listSessions, getSession | `GET /v1/sessions`, `/v1/sessions/{id}` | **left for the gateway (R-3)**: sessions are runtime state |
| getSessionResult | `GET /v1/sessions/{id}/result` | **left for the gateway (R-3)**: run results |
| getTask | `GET /v1/tasks/{task_id}` | **left for the gateway (R-3)**: the run tree |
| listHumanRequests | `GET /v1/human/requests` | **left for the gateway (R-3)**: the human inbox and its notifier feed |
| listEvents | `GET /v1/events` | **left for the gateway (R-3)**: trigger history |
| listRuntimes | `GET /v1/runtimes` | **left for the gateway (R-3)**: the runtime catalog is Autopilot's |

Nothing was dropped. Of the reads a Backstage portal's Clearance and Autopilot plugins make, the Go API serves `/v1/evidence`, `/v1/evidence/counts`, `/v1/evidence/verify`,
`/v1/policy`, `/v1/policy/explain`, `/v1/receipts`, `/v1/clearances`, `/v1/clearances/{id}`, `/v1/clearances/counts`;
`/v1/agents`, `/v1/agents/{name}`, `/v1/sessions`, `/v1/sessions/{id}`, `/v1/sessions/{id}/result`, `/v1/events`,
`/v1/human/requests` and `/v1/runtimes` move to the gateway's read API with R-3. The Clearance backend's proxy forwards
only the operations in its vendored contract, so its copy is refreshed with R-3/R-4.

### Cost counts (`by=cost`)

Built (A-4, AP-C2). `GET /v1/evidence/counts?by=cost[&per=task|session|agent|principal]` with any of the list's
filters (`task`, `session`, `agent`, `tool`, `principal`, `decision`, `rule`, `app`, `since`, `until`), scoped like
every read. It sums the `model.call` outcome records that carry `usage` and the `run.finish` records that carry
`cost` ([evidence.md](../evidence/fields-by-revision.md#the-flight-recorder-fields-revision-3-ap-c1-ap-c2)); `outcomes` does not apply and
is refused, and `per` is refused with any other `by`. The answer is the counts shape plus `per` and the summed
`cost`; `total` (model calls) and `cost` are over every matching group, not only the page of items; each item's `count` is its model calls and its `cost` is:

```json
{"by": "cost", "per": "task", "total": 4,
 "cost": {"charged_tokens": 215, "input_tokens": 170, "output_tokens": 35, "cache_creation_input_tokens": 0,
          "cache_read_input_tokens": 100, "model_calls": 4, "runs": 2, "wall_seconds": 90},
 "items": [{"key": "t-0", "count": 3, "cost": {"charged_tokens": 175, "...": "..."}}, "..."]}
```

`charged_tokens` is each call's weighted charge as the Autopilot gateway's model proxy metered it, so a task's sum is
what its run tree spent of its budget; a run that overran its budget (its breaker tripped) shows the whole cost,
more than the budget let it count. Items are ordered by `charged_tokens`, largest first, at most
200 (`MaxLimit`). `tool=model.call` leaves the runs out; `per=session&task=<id>` is one task tree's runs.

### The gates' reads (C-10, Built)

**The signed grant feed**, `GET /v1/grant-feeds/{cluster}` (roles `feed`, for its own clusters, and `auditor`). The C-1
feed above is a list of tokens, each verifiable on its own; nothing in it lets a reader tell a whole feed from one a
path in between trimmed or replayed. This route serves one document the core signed for the cluster:

```json
{"cluster": "prod-cluster", "seq": 41, "key_id": "<kid>", "issued_at": "...", "expires_at": "...",
 "feed": {"payloadType": "application/vnd.clearance.grant-feed.v1+json", "payload": "<base64>", "signatures": [...]},
 "tokens": [{"change_id": "ch-...", "nonce": "...", "key_id": "...", "issued_at": "...", "expires_at": "...",
             "dsse": {...}, "jwt": "..."}]}
```

The format, how the core keeps it fresh, and the reader's algorithm are in
[gate.md, The signed grant feed](../gate/release-records.md#the-signed-grant-feed-c-10-built). clearance-api holds no key: it serves the
row the core wrote (`clearance_feeds`), the envelope and the tokens it lists side by side, so a reader never pairs a
feed with tokens re-issued after it. 404 until the core has signed a feed for the cluster (its first token there).

**GitHub App installations**, `GET /v1/github/installations` (person roles). What the App code records
(`internal/githubapp`, `internal/provenance`, `internal/gate/deploy.go`) names an installation as principal
`app:<installation id>`: `app.installation` (target the account, result `<action>: <n> repositories`),
`provenance.verify` (target `repo#pr`) and `deploy.request`. Each item: `id`, `principal`, `account` and `action` of
its last `app.installation` record (null when the chain has none), `status` (`active`, `suspended` after `suspend`,
`removed` after `deleted`), `first_seq`/`last_seq` and `first_ts`/`last_ts`, `records` by tool, and `repos` its checks
ran on (from `provenance.verify` targets). It is the deployment's operator view: every person may read it, as
`/v1/clearance-policy`.

**The installation filter**, `installation=<id>`: on `/v1/evidence` and `/v1/evidence/counts` it keeps the records
`app:<id>` wrote; on `/v1/provenance`, the verdicts it recorded; on `/v1/receipts` (receipts are written by the
gateway, never by the App), the receipts of pull requests that installation checked (a `provenance.verify` by
`app:<id>` targets their `repo#pr`). Viewer scoping applies first, as on every read.

**The stream**, `GET /v1/stream` (`text/event-stream`; person roles, `notifier`, `feed` and, beta, `record-reader`):

- `event: record`, `data:` a record as `getEvidence` serves it; `event: clearance`, `data:` `{seq, tool, ts, change}`
  with the change summary the `deploy.*` record carried (id, app, env, cluster, head, tree, tier, state, objects, and
  `ownerMissing: true` when the change has no owner group): the
  state as of that record. Each has `id: <seq>`; a record and its clearance event share the seq and the id is on the
  second, so a reconnect at that id has both.
- Resume with `Last-Event-ID` (or `after=<seq>`); with neither the stream starts at the head. `types=records`,
  `types=clearances` or both (the default). Delivery is at least once: dedupe by seq.
- **The head (beta).** A stream with `types=records` that an `auditor` or a `record-reader` opens with neither
  `Last-Event-ID` nor `after` begins with a line `id: <seq>`, with no `event` or `data`: the seq it starts after (`-1`
  for an empty chain). A client that keeps it and loses the stream before its first event resumes from it and misses
  nothing.
- Scoping is the reads': records as `/v1/evidence` shows them to the viewer, clearance events for changes the
  viewer may read (`changeVisible`, on the change as stored). A **feed reader** gets clearance events of its clusters
  only (a cue to re-read its signed feed sooner than its interval; the feed stays the authority), and
  `types=records` is 403 for it (and for a `notifier`). A **record reader** (beta) gets every record and asks for
  `types=records` ([its page](../clearance-api/record-reader.md)).
- Cost and bounds: one poller per replica reads the chain's head every second while any stream is open (an indexed
  `ORDER BY seq DESC LIMIT 1`) and wakes the streams only when it moves; each stream then reads what is new for its
  viewer in batches of 200 by `seq`. At most 64 streams per replica and 8 per caller (503 with `Retry-After`), a
  10 s write deadline on every event (a reader that stops reading is dropped, never buffered for), a comment every
  15 s, and the server ends a stream after 10 minutes. The access log line is written when the stream ends.
- The Backstage proxy does not forward it (the contract marks it `x-clearance-stream`; the proxy buffers answers);
  a portal moving from polling to the stream is a follow-up.

### Reads for the person CLI

Built for `clearance` / `clr` ([cli.md](../cli.md)); a portal and the Slack surface can use them too. Both are reads, as visible as
the caller's own view; neither returns a secret.

**`GET /v1/whoami`** (any authenticated caller): who the token is and what the api resolves it to, from the same
viewer resolution every read uses.

```json
{
  "principal": "user:erin",
  "kind": "person",
  "roles": ["person"],
  "role": "person",
  "person": "user:erin",
  "via": null,
  "admin": false,
  "auditor": false,
  "groups": ["group:default/team-gate"],
  "apps": ["gate-api"],
  "agents": [],
  "issuer": "https://dex.example/dex",
  "expires_at": "2026-11-13T13:00:00+00:00"
}
```

`roles` is every role the principal holds; `role` is the one this read resolved to. For a delegate that names a person,
`principal` is the delegate, `person` is who the reads are as and `via` names the delegate. `admin` is whether `person`
matches `CLEARANCE_ADMINS`. `groups`, `apps` and `agents` come from the Directory and catalog (empty without a
[group directory](../directory.md)). `issuer` and `expires_at` are the token's `iss` and `exp` when it carried them; no subject claim, no
token, no key.

**`GET /v1/clearances?awaiting=me`**: the holding changes the caller may clear now, newest first, with the list's other
filters (`app`, `env`, `tier`, `since`, `limit`, `after`; `state`, if given, must be `holding`). The question is the gate's
own: each change the viewer can see is put through `gate.RoleFor`, the function `POST /v1/clearances/{id}/clear` uses to
say which requirement a person satisfies, so a change is listed exactly when that call would not refuse the person for
`DG-PROPOSER` (they proposed it), `DG-TWICE` (they already cleared it), `DG-FILLED` (their side of the requirement is met),
`DG-NO-OWNER` (the change has no owner group, so no one can give its owner clear) or `DG-FORBIDDEN` (in neither the
owner group nor an outside group). The api re-implements none of it. The check is by the
principal and their groups; the gate's session and subject checks (`DG-APPROVER-SAME`) need the approval request itself
and still apply when they act. An admin is listed only if they also qualify as a group member: admins may deny any held
change, but clearing is the groups'. A person's token, or a delegate naming one, is needed (an auditor or a machine is
400). `next` pages as the list does; the filter reads the holding changes the viewer sees a page at a time (at most 2000
per request, and holding changes are few), so it is the same on the in-memory and Postgres stores. The gate's rule also leaves out a change the person is
behind: the proposer, a source author or merger, or the promoter (a change's `source`, [gate.md](../gate/people.md#the-people-behind-a-change-built)).
A change's reads carry `source` (`{authors, mergers, promoter}`) when the verifier registered one and omit it otherwise.

```json
{"items": [{"id": "c-7f3a", "app": "gate-api", "env": "prod", "tier": 3, "state": "holding", "proposer": "user:alice", "...": "..."}], "next": null}
```

### Differences from api.py on the ported routes

- **A person's own records** are found from the chain, not the gateway's `clearance_sessions` (which moves to the
  gateway's database): a record in a session is the person's when the first `session.open` record of its task names
  them. Every session spawned under a run shares its task and its principal, so this is the session row's
  principal; on a 612-record live chain it gives exactly api.py's answers (Verifying, below).
- **Outcome records** (`outcomes`): the Go core writes two records per allowed call, the decision and then the
  outcome the provider reports (`outcome_of`), which copies the decision's tool, agent, rule and app. Counts default
  to `outcomes=exclude`, one per decision or event, and say so in the answer (`"outcomes": "exclude"`); `include`
  counts both, `only` the outcomes. The list defaults to `include` (every record; `exclude` and `only` filter).
  v0-draft rows have no outcomes, so every count over them is unchanged.
- **Counts take every list filter but `business`**, which is a 400 (`task`, `session`, `principal`, `rule` too). api.py ignored them, so a portal's
  Evidence page total with a rule filter counted every rule; now it counts what the list shows.
- **Strict queries**: an unknown or repeated parameter is 400; `since`/`until` on evidence must be ISO times; `/v1/clearances` and `/v1/clearances/counts` both refuse an unknown `state` or a non-ISO `since` (api.py counted them as nothing).
  Comparison is still as text against the record's `ts`, as api.py, so a `ts` with no fraction sorts after every
  fraction of its own second (a JavaScript `toISOString` is second-granular here).
- **Receipts by repo** escape LIKE's `_` and `%` (api.py matched `a_b` as any character).
- **A change whose `requirement.outsideGroups` is JSON null** is scoped as having none (api.py's COALESCE did not
  catch a JSON null, and the query failed for a person).
- **verify** also checks the `seq`, `hash` and `prev_hash` columns against the record (`pg.Reader.Verify`);
  `bad_seq` is the position where the chain broke.
- **503 bodies** say `read failed` without the exception class.
- **notifier**: the gate's changes across everyone, for a notification service ([slack.md](../slack.md)): `GET /v1/clearances` (the list), `GET /v1/clearances/counts` and the stream's `clearance` events, whole scope. Never a change by id (it carries its clearance token), never a token, never an evidence record (`types=records` on the stream is 403), never `awaiting=me` (a person's question).

### Environment (`internal/api` Config)

| Variable | Default | |
|---|---|---|
| `CLEARANCE_API_DSN` | (required) | the read-only role's DSN |
| `CLEARANCE_DB_AUTH`, `CLEARANCE_DB_IAM_PROVIDER`, `CLEARANCE_DB_IAM_REGION`, `CLEARANCE_DB_SSL_ROOT_CERT_FILE` | `password` | `iam` mints a token per connection instead of reading a password from the DSN, with the pinned CA and the refusals of [core.md](../core/decisions-and-auth.md#database-authentication); the connection stays read-only |
| `CLEARANCE_API_AUDITORS` | none | principal globs: every read, the chain check, `full=1` |
| `CLEARANCE_API_NOTIFIERS` | none | principal globs: the notifier role |
| `CLEARANCE_API_SESSION_READERS` | none | principal globs: the `session-reader` role, a gateway that reads the evidence of the tasks it opened (`GET /v1/evidence`, `/v1/evidence/{seq}`, `/v1/evidence/counts`) and nothing else; `*` or a glob with no literal character is refused at start-up (GW-6) |
| `CLEARANCE_API_RECORD_READERS` | none | beta. Principal globs: the `record-reader` role, a service account that reads every evidence record by `GET /v1/stream?types=records` and nothing else; `*` or a glob with no literal character is refused at start-up |
| `CLEARANCE_API_OBSERVATION_READERS` | none | principal globs: the `observer` role, machine pollers that read `GET /v1/coverage`, `/v1/observations`, `/v1/observations/health` and `/v1/exceptions` (whole scope, redacted like a person) and nothing else (O-5) |
| `CLEARANCE_API_FEED_READERS` | none | `<principal glob>=<cluster>` pairs, comma-separated: the grant feed's readers (C-1) |
| `CLEARANCE_ADMINS` | none | principal globs (`user:<login>`), the core's own list: `GET /v1/whoami` reports `admin` from it (the chart sets it for both) |
| `CLEARANCE_DELEGATES` | none | principal globs that may name a person in the on-behalf-of header (`CLEARANCE_ON_BEHALF_OF_HEADER`; default `X-Clearance-On-Behalf-Of`) |
| `CLEARANCE_AGENTS_DIR` | none | the bundled definitions; cluster pins come from `clearance_definitions` |
| `CLEARANCE_API_DEFINITIONS_INTERVAL` | 30 | seconds between re-reads of the stored definitions |
| `CLEARANCE_API_POOL` | 5 | Postgres connections per replica (1 to 50) |
| `CLEARANCE_API_COVERAGE_CONCURRENCY` | 2 | coverage computations in flight at once per replica (1 to 20); a read past it is answered 503 with `Retry-After` ([coverage bounds](observations-and-coverage.md#observations-and-the-coverage-statement-o-1)) |
| `CLEARANCE_API_METRICS_LISTEN` | unset (off) | `host:port` of a separate listener that serves `/metrics` (Prometheus text): Go runtime memory (`go_memstats_heap_alloc_bytes`, `_heap_inuse_bytes`, `_heap_idle_bytes`, `_heap_released_bytes`, `_sys_bytes`, `_next_gc_bytes`), `go_goroutines`, GC cycles and pause, and `clearance_api_coverage_inflight` / `_waiting`. **Unauthenticated numbers** (no memory contents, no request data), so the network is the control: bind to the pod IP or `:PORT` only together with a NetworkPolicy that names who may scrape. The chart declares the port (`metrics`) and, with `networkPolicy.api.metricsFrom` set, adds one ingress rule for that port from those peers only; with the default-deny policy on and no peers named, this chart admits nothing to it. That is this chart's policy only: any other NetworkPolicy that selects the pod adds to it, and Kubernetes lets a pod's own node reach it on most network plugins, so check all applicable policies and your plugin. Never on the service port |
| `CLEARANCE_API_PPROF_LISTEN` | unset (off) | a loopback IP literal `host:port` (`127.0.0.1:6060` or `[::1]:6060`; not `localhost`, which depends on the pod's `/etc/hosts`, and not an IPv4-mapped address) serving the pprof profiles; any other address stops the api at start. Never on the service port ([heap profile](design.md#reading-a-heap-profile)) |
| `CLEARANCE_API_COVERAGE_WAIT_SECONDS` | 3 | how long a coverage read past the concurrency limit waits for a slot before the 503 (0 to 10; 0 refuses at once) |
| `CLEARANCE_API_COVERAGE_CACHE_SECONDS` | 0 (off) | reuse a coverage answer this long (0 to 300); a reused answer carries `Age` |
| `CLEARANCE_BUNDLES`, `CLEARANCE_BUNDLE_SOURCES`, `CLEARANCE_BUNDLE_SOURCE_WAIT`, `CLEARANCE_ENV_*` | none | the policy bundles the core runs ([core.md](../core/decisions-and-auth.md#policy-bundles)), for `/v1/policy` and the explainer; loaded as the core loads them: a source that does not answer leaves the bundle degraded (named in `/readyz` `degraded`, still 200) until it answers |
| `CLEARANCE_ON_BEHALF_OF_HEADER`, `CLEARANCE_V0_PROVIDER` and the rest of the vocabulary | core.md | the header a delegate names a person in, the provider v0-draft rows are projected with ([core.md](../core/configuration.md#configuration)) |
| `CLEARANCE_API_ATTEST_KEY` | none | the attestation signing key's **public** half (PEM) or the core's JWKS: verifies static-key attestations |
| `CLEARANCE_API_ATTEST_TRUST_ROOT`, `CLEARANCE_API_ATTEST_IDENTITY`, `CLEARANCE_API_ATTEST_ISSUER` | none | keyless: a Sigstore `trusted-root.json` (or Fulcio's root and intermediates as PEM, with `CLEARANCE_API_ATTEST_REKOR_KEY`) and the identity and OIDC issuer the certificate must name; the same inputs as `clearance attest verify` |
| `CLEARANCE_API_ATTEST_REKOR_URL` | none | Rekor's public URL, for "open in Rekor" links (`/v1/attestation-config`). The chart: `api.attest.*`, files in an existing ConfigMap mounted at `/etc/clearance/attest-trust` |
| `CLEARANCE_CORE_URL` | none | where Clearance's writes go, named in `/v1/contract` as `core` |
| `CLEARANCE_GATEWAY_URL` | none | where the runtime's writes go, named in `/v1/contract` as `gateway` |
| `CLEARANCE_DIRECTORY_URL`, `CLEARANCE_DIRECTORY_TOKEN_FILE` (deprecated aliases `BACKSTAGE_URL`, `BACKSTAGE_TOKEN_FILE`; [directory.md](../directory.md)) | none, `/var/run/clearance/backstage-token` | a person's groups (memberOf) and the apps they own (Components by `spec.owner`, `backstage.Ownership`) |
| `CLEARANCE_LISTEN` | `:$PORT` | listen address; `PORT` defaults to 8080 |
| `CLEARANCE_TLS_LISTEN`, `CLEARANCE_TLS_CERT_FILE`, `CLEARANCE_TLS_KEY_FILE` | unset | an optional https listener beside the plain one (all three or none); `CLEARANCE_LISTEN=off` drops plain http. [tls.md](../tls.md) |

plus the authenticator's (`authn.EnvVars`: `CLEARANCE_AUDIENCE`, `CLEARANCE_OIDC_*`, `CLEARANCE_FOREIGN_*`,
`CLEARANCE_GITHUB_OIDC_*`). The chart sets each (`api.*` values; `internal/tools/charttest` fails when one is missing).

### Indexes

The schema has the primary key on `seq`, `clearance_evidence_receipt`, `clearance_evidence_app` (C-10: the App
installations' records, `((record->>'principal'), seq) WHERE principal LIKE 'app:%'`, behind
`/v1/github/installations` and the installation filter) and the `clearance_changes` indexes and (C-6)
`clearance_evidence_exceptions`, a partial index on `seq` whose predicate `GET /v1/exceptions` repeats word for word
(`TestExceptionsUseTheIndex`), and, for the change history, `clearance_evidence_change`
(`((record->'change'->>'id'), seq) WHERE record->>'tool' LIKE 'deploy.%'`, behind `GET /v1/clearances/{id}/records` and
the `request` reference) and `clearance_attestations_seq` (`record_seq DESC`, behind `GET /v1/attestations`); both are
in the core's schema (`CREATE INDEX IF NOT EXISTS`), and this package's queries repeat the predicate as written; this
package adds none of its own (the core owns the schema). The stream reads the primary key's range above its cursor; the signed feed is one row
of `clearance_feeds` by its primary key. The list is paged by `seq DESC` on the primary key and every filter is
applied on the way; at a small chain's size that is well inside the statement timeout. Before the chain is large, the
core's schema should gain (a migration, not done here):

- `clearance_evidence ((record->>'task_id'), seq) WHERE record->>'tool' = 'session.open'`: a person's own tasks
  (the `opened` CTE).
- `clearance_evidence ((record->>'agent'), seq)`, `((record->>'app'), seq)`, `((record->>'tool'), seq)`,
  `((record->>'session'))`, `((record->>'task_id'))`, `((record->>'ts'))`: the hot filters (the "Decided" list
  below named them for api.py too; they were never created).
- `clearance_evidence ((record->>'target')) WHERE record->>'tool' = 'provenance.verify'`: verdicts by PR.
- `clearance_changes ((record->>'updated_at'))`: the changes list's order and cursor (api.py orders by the record's
  `updated_at`, not the indexed column).

### Change history and attestations

Built for a portal's change detail and attestation views. All reads; every one is as visible as the change.

- `GET /v1/clearances/{id}/records[?limit&after]`: the change's `deploy.*` records (request, clear, answer, revoke,
  outcome, attestation, exception, ...) in chain order, found by the record's `change.id`. Each item is `{seq, hash,
  tool, ts, principal, record}` (the record as `GET /v1/evidence/{seq}` serves it); `next` is the last `seq` when the page
  is full, pass it as `after`. A person reads them redacted like an exception (secret-bearing `state_change` keys); an
  auditor as stored.
- `GET /v1/clearances/{id}` gains `request: {seq, hash}`, the change's first `deploy.request` (the record
  `POST /v1/clearances` wrote when it registered the change; the `request` the release log carries, [gate.md](../gate/release-records.md#the-release-record-join-g-argo-6-built)),
  or `null`. A change that was registered again can have a newer one, which its decision rests on and which the evidence packet names
  ([more than one request](../evidence/record.md#how-the-envelope-is-built)); `/records` lists them all.
- `GET /v1/attestations[?app&env&since&until&limit&after]`: the attestations of the changes you may see, newest first,
  `since`/`until` bounding when they were signed, cursor `record_seq`. An item: `change_id, app, env, cluster, release_id`
  (the change's `outcome.release`), `tree_digest, signed_at, digest, backend, key_id, rekor_log_index, rekor_uuid,
  outcome_seq, record_seq` (the `deploy.attestation` record's seq) and `verification`.
- `GET /v1/clearances` rows gain `attested` and `attestation` (the reference `GET /v1/clearances/{id}` shows, null for
  none) on every list but the grant feed.
- `GET /v1/clearances/counts?by=attestation`: `attested` (a signed attestation is stored), `pending` (the deploy
  reported an applied outcome and none is stored: the signer is waiting or retrying, or attestation is off) and `none`
  (no applied outcome). The stat tile "applied, not attested" is `pending`. Same `app`, `env`, `state`, `since` filters.
- `GET /v1/attestation-config`: `{verifiable, modes, rekor_url, rekor_entry_url, identity, issuer, key_ids,
  verify_commands}`. Public values only (the keyless identity and issuer, the static keys' ids, Rekor's URL, a
  `rekor_entry_url` with `{log_index}` to fill); no key material. `verifiable` is false when no trust is configured.

**Server-side verification**, `GET /v1/clearances/{id}/attestation/verify`: a pure read (clearance-api has no write
path). It runs `attest.Verify`, the code `clearance attest verify` runs, on the stored bundle, with the trust the api
was started with (`CLEARANCE_API_ATTEST_*`) and the change's cleared digest as the required subject (the tree digest,
or the plan digest for a terraform change). It then holds the bundle to the change: the envelope's digest is the stored
one, and the statement is about this change id. The answer is `{verified, cached, checked_at, digest, subject, mode,
key_id, identity, issuer, rekor: {log_index, integrated_time, verified}, errors}`. A bundle that fails is a 200 with
`verified: false` and the reason in `errors`; 404 is no such change, no attestation, or no trust configured. What it
trusts: only the configured keys, trust root, identity and issuer; the database is not trusted (a stored bundle that
does not verify, or whose digest is not the recorded one, fails). What it does not do is what the CLI does not: it
checks Rekor's signed entry timestamp, not an inclusion proof. A portal says "verified" **only** when this answers
`verified: true`; the lists' `verification` is the last such answer (`{verified, checked_at}`, null if never checked).

The answer is remembered per replica, in memory, by change id and envelope digest (at most 5000, the oldest half
dropped when full), until the replica restarts; `cached: true` says it was not re-run. Verification is offline
cryptography (no Rekor call), so re-running it is cheap, but the list never re-verifies rows. A replica that has not
been asked shows `verification: null`.

### Verifying against api.py

`internal/api` runs every HTTP test on an in-memory read adapter and on Postgres (`CLEARANCE_TEST_DSN`).
`tools/api-golden/golden_py.py` (at v0.29.0 and before; it imported the Python package) loaded a chain dump into a
scratch database (`clr_golden`, with a sessions table as the gateway wrote it), asked Python api.py a list of
requests as an auditor, a person, a delegate and a person with no records, and wrote the answers; `CLEARANCE_API_GOLDEN=<answers.json> go test ./internal/api -run Golden` serves
the same database through the Go API and compares every answer. On a 612-record dump of a live chain (2026-11-03):
368 answers (evidence pages and filters, counts by every key, single records, verify, receipts and verdicts by repo
and PR, the policy, the gate policy, six dry runs), all identical.
