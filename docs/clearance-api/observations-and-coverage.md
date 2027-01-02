---
summary: "The API's observation reads, the coverage statement, the coverage Map and the target registry."
brief: >-
  Two parts of the Go clearance-api: the observations reads and the coverage statement, which say what was watched and
  what was not; and the coverage Map with the target registry, which list the targets sources declare and how each is
  covered.
audience: [operate, author]
depth: 3
component: api-cli-web
---

# clearance-api: observations, coverage and the Map

## Observations and the coverage statement {#observations-and-the-coverage-statement-o-1}

Built. Three reads over the observation kinds ([evidence.md](../evidence/fields-by-revision.md#observations-clearanceevidencev11-o-1)).
Since an owner decision of 2026-11-12, **any signed-in person** may read them (an OIDC user on
`CLEARANCE_OIDC_ALLOWED_USERS`, or a delegate such as a portal's backend acting for one), and an auditor still may.
An observation is about an account or a cluster, not an agent or an app, so a person reads the whole scope rather than
the per-person evidence scope. A person is refused (403) only when the caller is not a person or a delegate acting for
one; no token, or a user the allowlist refuses, is 401. Resolving an observation stays admin-only: `POST
/v1/observations/{seq}/resolution` is on the core and is unchanged.

| Route | Before that decision | After it |
| --- | --- | --- |
| `GET /v1/coverage` | auditor | person, delegate, auditor, observer (machine reader) |
| `GET /v1/observations` | auditor | person, delegate, auditor, observer |
| `GET /v1/observations/health` | auditor | person, delegate, auditor, observer |
| `GET /v1/exceptions` | person, delegate, auditor (a person: only their own runs, agents and apps) | person, delegate, auditor, observer: every exception |
| `POST /v1/observations/{seq}/resolution` (core) | admin, or a delegate naming an admin | unchanged |
| `POST /v1/observations/resolutions` (core, bulk, up to 200; [gate.md](../gate/exceptions.md#bulk-resolution)) | n/a | admin, or a delegate naming an admin |

**What a person reads.** The coverage statement carries no record bodies. The observation lists return the records, and
a person gets each record's `state_change` with the value of every secret-bearing key (`password`, `secret*`, `token`,
`credentials`, `userdata`, `environment`, a `{name, value}` pair whose name is one, and so on) replaced by `[redacted]`,
naming the redacted fields in `redacted` (`["state_change"]`, and `["exception"]` on a `deploy.exception`, whose `objects` can be live objects); an auditor reads the record as stored (the stored hash covers the unredacted
record). The providers also keep secrets out at the source (observe-k8s records a Secret at Metadata with no
`state_change`, the core refuses a Secret observation that carries one, observe-aws strips request keys that carry
credentials), so the redaction is a second line, not the only one. It is by key name: a secret held under an innocuous
key in a non-Secret object is not recognised.

**No scope:** `GET /v1/coverage` (no `scope`) answers `{from, to, scopes: [statement, ...], truncated}`: the statement below for every scope with an observation, audit gap or health record, sorted by scope (each statement names its `scope`; at most 100 scopes, then `truncated`). The scope list is read as distinct names, not as records (`Store.Scopes`: observations and audit gaps in the window, or a health record before its end; at most 1000 names, then `truncated`), and a statement reads health bounded: the records in the window plus, per source, the records before it from the last one the collector wrote as healthy (`Store.HealthBefore`, the most that can still decide a state the window starts in, for instance a flip the core held), not the scope's whole health history; the statement is identical to one built from all of it. With a `scope` the answer is the single statement, unchanged.

**Names only:** `GET /v1/coverage?names=only` (no `scope`; `names` with a `scope`, or any value but `only`, is 400) answers `{from, to, scopes: [{scope: "<name>"}, ...], truncated, names_only: true}` straight from the one `Store.Scopes` read: no statement is built (no evidence or health read per scope), so it stays cheap however many scopes there are. It lists up to 1000 names (then `truncated`), not the 100 a full answer's statements are capped at. Use it to populate a scope picker. A Clearance older than this change answers `names=only` with 400 (an unknown parameter), the signal to fall back to the full scope-less call.

**What bounds a coverage read.** Coverage is the heaviest read (a statement is six record reads and a health read per scope; the scope-less form is one statement per scope), so it is bounded on every side:

- A statement reads each record without its `state_change` and `correlation` (the objects a provider reports, up to 128 KiB an observation, which `observe.Build` never reads): the database drops them (`EvidenceFilter.Slim`), so they are never sent or parsed. The statement is identical to one built from whole records (a test builds both). A statement still holds at most 10000 records of each kind, then says `truncated`.
- Every read of a statement is bounded by seq as well as by time, so its cost is the window's records, not the chain's or the time since the window: the record pages from the seq of the record written an hour (the clock margin) before the window (and, for the kinds that end at `to`, up to the one written an hour after it), and the health look-back before the window (each feed's last healthy record and what follows it) below the seq of the record written an hour after the window's `from`. A window weeks in the past costs what a recent one does.
- The request's context reaches every query and is checked between pages, between kinds and between scopes: a client that goes away, or the 25 s handler deadline, ends the work instead of finishing it for nobody.
- At most `CLEARANCE_API_COVERAGE_CONCURRENCY` (default 2) coverage computations run at once per replica. A read past the bound waits for a slot for up to `CLEARANCE_API_COVERAGE_WAIT_SECONDS` (default 3, 0 to 10; 0 refuses at once), so a page that asks for several scopes at once is served, not refused. The wait ends at once if the client goes away, and at most 4 reads per slot wait (past that a read is refused at once), so waiters cannot pile up. A read that does not get a slot is answered `503`, `Retry-After: 5` and `{"error": "coverage reads are at their limit; retry shortly"}`. A caller that polls should back off on it; `clearance coverage` retries it ([cli.md](../cli.md)).
- Optional cache, off by default: with `CLEARANCE_API_COVERAGE_CACHE_SECONDS` above 0 (at most 300), an answer is reused for that long. The key is the route's `scope`, `names`, `from` and `to` as sent, so every read with no `from` and no `to` shares one entry; it does not include the caller, because coverage is read as an auditor whoever asks and carries no per-person redaction. Staleness: a reused answer is up to that many seconds old, and says so in the `Age` header (seconds since it was computed) and `Cache-Control: private, max-age=<seconds left>`; its `to` is the moment it was computed for, so the body shows the window end it speaks for. A computed answer sends `Age: 0`. Only successful answers are cached, and a refusal (400, 503) never is. With the cache off no `Age` or `Cache-Control` is sent. A `from` or `to` that changes on every call (a browser sending `now`-minus-a-window) never hits the cache, and a caller that varies the raw strings (the same instant spelled differently, or a fresh timestamp each time) fills the 64-entry cache with entries nobody reuses and evicts the oldest ones, so the entries that would have hit are lost: send the same `from` or none.

`GET /v1/coverage?scope=&from=&to=` (RFC 3339; `to` defaults to now and is never in the future, `from` to 24 hours
before it; at most 92 days) answers:

- `cleared_and_verified`: the observations whose latest assessment is `authorized-and-verified` (an operation on
  monitoring never is), with `count`, `by_coverage` and the first 200 `items`;
- `seen_not_cleared`: every other observation, by coverage (`out-of-band-detected`, `observed-not-attributed`,
  `break-glass`, `attempted-refused`, or `unassessed` when no assessment has arrived), each item with its latest
  resolution and cause;
- `could_not_see`: the `segments` of the window a feed was blind or degraded (`reason`: `reported`, `stale` or
  `never-seen`), the `audit_gaps`, and the seconds;
- `source_integrity`: how many of the window's observations had their source verified (`observations`, `verified`,
  `verified_by_record` (the observation's own integrity), `verified_later` (an `observation.verification` about it)
  and `unverified`); each item says `source_verified` and `verified_by` (`self` or `later`), and carries its newest
  resolution's `resolution_seq`, `resolved_by` (the person, or the provider) and `resolved_at`;
- `health`: per source, the worst `state` in the window, the state `now`, the last health record, whether it is `stale`
  and the checks that failed;
- `state` (`healthy`, `degraded` or `blind`: the worst of any source; `blind` when no feed has a health record at all),
  `clean` and `text` (the statement in words, what the packet prints).

A health record holds for twice its `interval_seconds` (default 900); after that the feed is blind until the next one.
`clean` is true only when `state` is `healthy` and nothing was seen uncleared and no read was truncated (10000 records
of a kind): **a clean exceptions list is never printed for a window without a healthy health record**, and a feed that
stops produces a blind window. A window that starts before the feed's first health record is blind (`never-seen`) for the
stretch before it. `TestCoverageIsBlindForAScopeWhoseHealthRecordIsStale` runs this on memory and on Postgres.

A person sets a resolution on the **core**, not here (clearance-api writes nothing):
`POST /v1/observations/{seq}/resolution` ([gate.md](../gate/exceptions.md#a-persons-resolution-of-an-observation-o-5)); the coverage
statement reads the newest resolution record about an observation. The same route resolves a gate `deploy.exception`
(out-of-band, drift, untraced-apply, digest-mismatch), scoped to its destination; `GET /v1/observations?kind=resolution`
lists those too, under the exception's cluster or workspace scope.

Indexes (the core's schema): `clearance_evidence_observed` on `((record->>'scope'), seq)` for the five kinds (and `clearance_evidence_verification` for `observation.verification`), and
`clearance_evidence_event` on provider, kind and `source.event_id` behind the core's de-duplication; `clearance_evidence_written` on `written_at` (the Map's lower bound, 24 hours before the window: a runtime decision's `ts` is its evaluation's `context.now`, which may be ahead of the time it was written by the core's clock-skew setting, at most 24 hours).

## The coverage Map and the target registry

The Map answers "what should be protected, who guards and watches it, and does the evidence agree": the **declared**
registry joined with the **observed** records, so a portal makes one call however many gates and targets there are.

**The registry** is declared, never inferred from records. Each source that publishes (a cluster's gitops render, an
account's bootstrap) sends the whole set of targets it declares with `PUT /v1/targets/{source}` on the core
([provider-protocol.md](../provider-protocol/protocol.md#publishing-declared-targets));
the core validates it strictly, stores it per source (`clearance_targets`) and records a changed set once as
`targets.load` with the set's digest. `GET /v1/targets` serves the union (`source`, `group`, `kind`, `env`, `app`
filter; a target id two sources declare is a `conflicts` entry and the first source's by name is kept):

```json
{"items": [{"source": "prod-cluster", "id": "my-app-prod", "name": "my-app", "kind": "k8s-namespace",
            "group": "prod-cluster", "env": "prod", "app": "my-app", "owner": "group:default/team-a",
            "registry": "catalog", "scope": "prod-cluster",
            "gates": [{"type": "ci-gate", "instance": "my-app-cicd", "mode": "enforce"},
                      {"type": "g-argo", "instance": "argo-gate", "mode": "flag"}],
            "observers": [{"provider": "observe-k8s", "source": "k8s-audit-webhook"}]}],
 "sources": [{"source": "prod-cluster", "digest": "9f2c...", "targets": 25, "updated_at": "2026-11-13T09:00:00Z"}],
 "conflicts": [], "invalid": []}
```

An observer's `source` is the `source.name` its health records carry, not the provider's name: the Kubernetes audit
collector (`observe-k8s`) declares `k8s-audit-webhook`, the AWS collector (`observe-aws`) declares `observe-aws`. The Map
finds an observer's feed by that name, so a source no record carries stays blind; its `reporting_sources` (and the blind
item's detail) then name the sources the scope does report.

A gate's `instance` is the name its records carry: the registered provider's name (`provider.name`), or, for a gate that
registers changes (a CI gate check), the verifier principal that registered them. A target's `scope`
is the coverage scope its observations arrive under (what `GET /v1/coverage?scope=` and `GET /v1/observations/health?scope=`
take), and its `app` and `env` attribute the deployment gate's records to it.

**`GET /v1/map?from&to`** (RFC 3339, default the last 24 hours, at most 92 days; `group=<g>` narrows to one cluster or
account, `expand=<g>[,<g>]` adds an edge to each target of those groups, `target=<id>` is the one-target detail):

```json
{"from": "2026-11-12T12:00:00Z", "to": "2026-11-13T12:00:00Z",
 "registry": {"sources": [...], "conflicts": [], "targets": 25},
 "nodes": {
  "gate_types": [{"id": "gate:g-argo", "type": "g-argo", "instances": 8, "targets": 20,
                  "mix": {"enforce": 5, "flag": 3, "silent": 0}, "status": "attention",
                  "decisions": 412, "refused": 9, "exceptions": 2, "holding": 3,
                  "coverage": {"authorized-and-verified": 380, "out-of-band-detected": 2, "...": 0},
                  "lanes": {"requested": 120, "tiered": 120, "decided": 118, "applied": 110, "applied_matched": 109,
                            "observed": 530, "verified": 498}}],
  "groups": [{"id": "group:prod-cluster", "group": "prod-cluster", "targets": 12, "kinds": {"k8s-namespace": 12},
              "status": "down", "mix": {"enforce": 20, "flag": 3, "silent": 0}, "no_gate": 0, "holding": 3,
              "coverage": {"authorized-and-verified": 380, "observed-not-attributed": 4, "unassessed": 0, "...": 0},
              "verified_pct": 97.1, "observers": {"healthy": 12}}],
  "targets": [{"id": "my-app-prod", "source": "prod-cluster", "name": "my-app", "...": "the declared fields",
               "status": "attention", "coverage": {"...": 0}, "verified_pct": 97.1,
               "lanes": {"...": 0}, "holding": 1,
               "gates": [{"type": "g-argo", "instance": "argo-gate", "mode": "flag", "attributed": true, "silent": false,
                          "decisions": 31, "refused": 2, "exceptions": 1, "holding": 0, "coverage": {"...": 0}, "lanes": {"...": 0}}],
               "observers": [{"provider": "observe-k8s", "source": "k8s-audit-webhook", "state": "healthy",
                              "last_ts": "2026-11-13T11:59:30Z", "stale": false, "failed_checks": []}]}],
  "observers": [{"id": "observer:observe-k8s/k8s-audit-webhook", "provider": "observe-k8s", "source": "k8s-audit-webhook",
                 "targets": 12, "states": {"healthy": 12}, "status": "ok"}]},
 "edges": [{"from": "gate:g-argo", "to": "group:prod-cluster", "kind": "guards", "targets": 12, "volume": 412,
            "refused": 9, "holding": 3, "status": "attention"},
           {"from": "observer:observe-k8s/k8s-audit-webhook", "to": "group:prod-cluster", "kind": "watches", "targets": 12,
            "volume": 0, "refused": 0, "holding": 0, "status": "ok"}],
 "attention": [{"kind": "blind-observer", "severity": "down", "title": "...", "detail": "...", "count": 1,
                "targets": ["acct-prod"]}],
 "partial": [{"field": "lanes.observed,lanes.verified", "reason": "..."}],
 "truncated": false}
```

`status` is `ok`, `attention` or `down` everywhere (a node, an edge, an attention item; attention items also say `info`).
An edge's `volume` is its decisions (the line's width), its `status` the worst state on it (the line's colour). The detail
(`target=`) adds `"target": {"changes": [...], "exceptions": [...], "evidence": [...]}`: the changes moving through the target
(tier, state, age), its exceptions and its recent deployment records.

How each number is derived (all from existing evidence, in a fixed number of aggregate statements; nothing pages a history into Go):

| Metric | From |
|---|---|
| `coverage` mix of a target | the target's `scope`: its `assessment` records in the window by `coverage` (an observation re-assessed counts under each coverage it got), plus `unassessed` (observations no assessment is about). A group counts each of its scopes once. `verified_pct` is authorized-and-verified over the assessed |
| observer `state` | `observe.Build` over the scope's `observation.health` records at the window's end (the newest record per source, blind once a record is stale, the core's monitoring flip held): the `/v1/observations/health` logic. A declared observer with no record is `blind` (never seen); a target with no `scope` is `unknown` |
| `decisions`, `refused` | the deployment gate's `deploy.clear`, `deploy.deny` and `deploy.expire`, and each runtime decision (a core record with a `policy` that is not an outcome); refused is `decision: deny` or coverage `attempted-refused` |
| `exceptions` | `deploy.exception` and `deploy.degraded` |
| no count | a report [that does not count for the change it names](../packet.md#reports-that-are-not-counted). That includes an exception or outage of the target itself that names another destination's change or an unknown one: it is only in the lists of the target's detail, with the reason in `unattached` |
| `holding` | `clearance_changes` in state `holding` now (not windowed), by the registrant, app and env |
| attribution to a gate | a record belongs to a gate instance when its `provider.name` is the instance, or the change it names was registered by it (`registered_by`); to a target when the record's `app` is the target's `app` and its change `env` is the target's `env` |
| `lanes.requested/tiered/decided/applied` | distinct changes with `deploy.request` (tiered equals requested: the tier is decided at registration), `deploy.clear`/`deny`/`expire`, and `deploy.outcome` (`applied_matched`: its `matched`) |
| `lanes.observed/verified` | observations of the target's scope, and the ones assessed authorized-and-verified (a gate type sums its targets' scopes, each once) |

Declared and observed are reconciled, never an error: `no-gate` (a target no gate is declared for), `blind-observer` and
`degraded-observer`, `flag-mode` (a gate type with instances in flag mode), `holding` (changes waiting on a person, by tier),
`gate-silent` (a declared instance no record of the window names; `mix.silent`) and `undeclared-gate` (a registrant or
provider whose records no target declares). The last two are whole-registry facts and are left out of a `group=` or `target=` view.

`partial` says what the records cannot yet say, instead of faking it: `lanes.observed,lanes.verified` are counted from the
target's scope, not joined to each change (a `deploy.outcome` does not yet name the observation that matched it);
targets that declare no `app` have no decisions, holds or lanes (`targets.attribution`); targets that declare no `scope` have
no coverage mix or observer health (`targets.coverage`).

Who sees what: observations and health are whole-scope for every reader (as `/v1/coverage`); gate decisions, holds
and the detail's changes and evidence are the records the viewer may see (the evidence and change scoping of every other
read), and the detail's exceptions are every exception (as `/v1/exceptions`, redacted below an auditor).

**Counts for the Map.** `GET /v1/evidence/counts` also groups by `provider` (the registered provider or gate that wrote the
record) and `boundary`, takes `scope=<scope>` (one observed scope's records, read whole as the observation reads are) and
`bucket=1m|5m|15m|1h|6h|1d` (needs `since`; `until` defaults to now; at most 1500 buckets): each item is then a bucket
(`bucket`, its epoch-aligned start) and a key, in time order, at most 10000 items.

**Budget.** The Map is five fixed statements: `GateActivity` over the window's gate records (preceded by one index probe for the first seq written
since 24 hours before the window), `ScopeCoverage` over the declared scopes' observations and assessments in the window, `HealthBeforeScopes` for their health, and
`Holding` for the changes holding. The four aggregates run at once (it waits for the slowest, not their sum, each under the store's
`statement_timeout`). They hold four reader connections, and the pool defaults to five, so **at most one Map reads at a time**
(`MaxConcurrentMapReads`): another waits for its turn within its own request's deadline, and the other endpoints keep a connection.
A record is TOASTed (about 2 KB compressed), so what a statement costs is how many records it has to fetch and decompress. Each therefore reads
only its own records from a partial index: `clearance_evidence_gate` (the gate records by `ts`), `clearance_evidence_obs_ts` (observations and
assessments by scope and `ts`), `clearance_evidence_obs_page` (the coverage statement's pages: observations, assessments, resolutions, verifications and audit gaps by scope, kind and `seq`,
with `ts` in the index tuple, so each page of `GET /v1/coverage?scope=` is a backward range scan with no sort, within `Store.SeqBounds`, the records written just outside an hour before and an hour after the window, found by two probes of `clearance_evidence_written`; the statement is spelled so that no other partial index can serve it), `clearance_evidence_health` (health records by scope and `seq`), `clearance_evidence_health_page` (health records by scope and `seq` with `ts` in the index tuple: the statement's health pages and the Map's health tail), `clearance_evidence_health_src` (health records by scope, source and `seq`, with `ts`: `Store.HealthBefore`'s per-source skip scan and ranges) and, for the core's flips, `clearance_evidence_health_core`
and `clearance_evidence_health_ok`, each predicate repeated word for word in `mapstore.go`. The window's reads cost the records in the window
(gate records and observations), never the chain's length.

**The indexes are built by the core after it starts, not by the migration.** On a chain of millions of records an index takes minutes, and the
core, the deploy gate's only writer, must neither be down for that nor have its writes blocked. So the core starts and serves at once, then builds
the eight in the background (only in the process that holds the writer lock), one at a time, with `CREATE INDEX CONCURRENTLY IF NOT EXISTS` on its own
connection with no statement timeout (`pg.Store.BuildIndexes`; it logs each index's start, finish and duration). **Until an index exists the Map is
slower:** the gate read is bounded to the records written since 24 hours before the window began (the most a gate record's `ts` can be ahead of its write; with no record written since then the answer is empty without a scan), but the observation and health
reads walk the scope's records (seconds on a chain of tens of thousands, and a 503 `read failed` once a statement passes the 5 s `statement_timeout`).
An interrupted build leaves an `INVALID` index that `IF NOT EXISTS` would skip for ever. At start the core finds an index of these names with
`pg_index.indisvalid = false`; if another backend is still building it (a killed core's connection is noticed late) it waits for that build, so the work
is kept; otherwise it drops it (`DROP INDEX CONCURRENTLY`), logs a warning `rebuilt from zero; previous build did not finish` (repeated warnings mean the
core restarts more often than a build takes) and builds it again. A stopping core cancels its build with a CancelRequest, which leaves an
`INVALID` index for the next start. A failed build is logged and tried again at the next start; it never stops the core. clearance-api (the reader)
owns no DDL.

**Health.** A source's state is the collector's own newest record, except that a flip the core wrote (monitoring forced blind or degraded) holds the
state at the worse of the two until the collector reports healthy. The Map reads the newest 500 health records of each scope, from the newest healthy
collector record among them, **and** every health record the core wrote since the newest healthy collector report of its source, however old: so a
flip is read however many records have passed, and the Map never shows a source better than the core's standing declaration, until the collector
reports healthy (which ends the flip). What the bound still loses is only the collector's own older records: a source with no record among the
scope's newest 500 and no core flip since it last reported healthy reads as never seen rather than stale (both `blind`).
`TestHealthNeverBetterThanTheCoreDeclared` pins this (a flip older than the tail, a flip crowded out by another source of the scope, a flip ended by a
healthy report).
`GateActivity` extracts a record's fields with one
`jsonb_to_record`, so a record is decompressed once.
`TestMapReadsOnlyTheIndexedRecords` (indexes built first) fails if a Map read walks the table or misses one of its indexes (it reads Postgres's own scan
counts, so it holds on any machine); `TestMapStaysUnderABudgetOnALargeChain` holds `GET /v1/map` under a second on 25 000 records
(about 0.2 s) and, with `CLEARANCE_MAP_PERF=1`, under three seconds on 250 000 (about 1.5 s: half of them gate records inside the window).
