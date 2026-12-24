---
summary: "The contract for Clearance's evidence record, clearance.evidence/v1 and v1.1: its schema, the chain rule, observation kinds and versioning rule."
brief: >-
  Every decision Clearance makes, except a model call to a deployment without model routes, and every event a
  registered provider reports, is one evidence record in one hash-chained log, and the Go core is the one
  writer. This page is the record's contract: the chain rule, the full record schema published at schemas/evidence.schema.json, the flight recorder fields, the v1.1 observation
  kinds, the operational class, the surface of a person's write, and the audit.event, sync.stream.register,
  sync.accepted and sync.refused records. It also gives the versioning rule, how rows written before the schema
  froze are projected, and a record check run on a live deployment. The ledger and checkpointed assurance state
  are described in the core page; record signing is a later package.
audience: [audit, author]
depth: 3
component: evidence
---

# The evidence record: clearance.evidence/v1 and v1.1

Every decision Clearance makes, except a model call to a deployment without model routes (it has no record,
`decision_id: null`), and every event a registered provider reports, is one evidence record in one hash-chained log. This page is the record's contract: the schema, the versioning rule, how the rows written before
the schema froze are read, and the record check on records from a live deployment.

Status: **Built** (R-6; v1.1, the observation kinds, O-1: [Observations](#observations-clearanceevidencev11-o-1)). The schema is published at
[`schemas/evidence.schema.json`](https://github.com/jfillman/clearance/blob/main/schemas/evidence.schema.json) (`$id`
`https://clearance.hangarplatform.dev/schemas/evidence/v1.json`, embedded in the Go binary as
`github.com/jfillman/clearance/schemas.EvidenceV1`). The Go core is the one writer
(`internal/evidence.Seal`, used by `store/memory` and `store/pg`). Until v0.29.0 the Python gateway (`audit.py`
`seal`) wrote the same v1 envelope; that package left the repository in v0.30.0, and its fixtures below are frozen. The api projects v0-draft rows. The Tessera ledger and the `checkpointed` assurance state are built (C-3, off unless
configured: [core.md](core/ledger.md#the-evidence-ledger-c-3)); record signing is a later package.

## What you get

- **One record shape for both boundaries.** A tool call, a model call, a session open, a gate clearance and a
  provider's deployment outcome are the same record: the event's own fields plus one envelope.
- **Every field tagged.** `verified` lists the fields the writer established itself, `claimed` the fields something
  else asserted. A control assertion may rest only on verified fields.
- **Who wrote it.** `provider` names the registered provider and its version. The writer sets it from its own
  registration; an event cannot.
- **What it is about.** `subject` is the thing the record binds to, in in-toto style: a kind (`tool-call`,
  `manifest-tree`, `terraform-plan`, `definition`, `model-call` from revision 3) and digests keyed by algorithm (`sha256`, `gitCommit`).
- **Intent redacted by default.** Free text an agent or a change gives as its reason is stored only as a SHA-256;
  the text is kept only where the deployment opts in (`Writer.intent_capture = "full"`).
- **One chain across versions.** The chain rule did not change, so the 612 v0-draft rows of one live deployment and every v1
  record after them verify as one chain, in Python and in Go.

## The chain rule (unchanged since v0-draft)

- `seq` counts from 0 with no gaps.
- `prev_hash` is the previous record's `hash` (64 zeros for seq 0).
- `hash` is SHA-256 over the canonical JSON of the record without `hash`: keys sorted by code point, no
  whitespace, UTF-8, only `"`, `\` and control characters escaped, floats in Python's repr
  (`internal/canon`, byte for byte `audit.canonical`).
- The assurance state is **not** in the record. It is a column beside it (`clearance_evidence.assurance`), because
  it changes after the record is written (`recorded-not-checkpointed` until a witnessed checkpoint covers it, then `checkpointed`: [the evidence ledger](core/ledger.md#the-evidence-ledger-c-3); always `recorded-not-checkpointed` while the ledger is off).

## The record

A v1 record is **flat**: every field is a top-level key, so every existing query (`record->>'tool'`, the receipt
index on `record->'effect'`) works on v0-draft and v1 rows alike, and `verified`/`claimed` name fields by key. The
architecture's field groups are a property of each key (`x-clearance-group` in the schema). Fields not in the
schema are allowed and are claimed unless the writer verified them.

| Group | Fields | Notes |
| --- | --- | --- |
| Identities | `provider`, `principal`, `agent`, `session`, `parent`, `task_id`, `initiator`, `surface`, `model_version` | `provider` {name, version[, conformance]} is required (`conformance` from the provider's registration, C-1); `initiator` {sub, iss} optional; `surface` {via, ref} optional (revision 7, G4, claimed: [the surface of a person's write](#the-surface-of-a-persons-write-revision-7-g4)); `model_version` optional (revision 3, AP-C1): on a run's records the model its definition lists first, on a `model.call` outcome the model that answered ([which to read](#the-flight-recorder-fields-revision-3-ap-c1-ap-c2)) |
| Source | `subject`, `tool`, `args_sha256`, `change`, `source` | `subject` required (null when there is none); `tool` is the operation or event type; arguments are never stored, only their digest |
| Target | `boundary`, `target`, `app`, `destination` | `boundary` is `runtime` or `deployment`; `destination` {cluster, environment, application} optional |
| Provenance | `provenance` | optional {level, signals[{name, tag}]} |
| Decision | `decision`, `tier`, `rule`, `rules`, `reason`, `policy`, `approvals`, `token`, `preflight` | verdict, tier, rule fired; `policy` {ref, engine, version}, filled by R-5 for runtime decisions (engine `cel-go`) and by C-8 for deployment decisions (plus `verdict` and `bundle`: the offline admission engine's result and rule set; [gate.md](gate.md) "The policy in the record"); `approvals` [{sub, iss, via, at}] (C-1: on `deploy.clear`, with `person` and `role`, and on the App's `deploy.request` and `deploy.answer` once cleared); `token` the clearance token's nonce (C-1: `deploy.clear`, `deploy.revoke`); `attestation` {digest, backend, outcome_seq, rekor_log_index, ...} (C-2: `deploy.attestation`, [core.md](core/tokens.md#change-attestations)); `preflight` {result: pass\|fail\|not-run, definition, cases} optional (revision 3, AP-C1): the Preflight result of a run's definition |
| Outcome | `result`, `effect`, `refusal`, `outcome` | `result` keeps its v0 meaning (the result line, or a deny's reason); `effect` is the receipt of a write the writer made; `refusal` {rule, message} optional (revision 2): a handler's refusal on an outcome, after the core allowed; `outcome` {applied, observed_revision, digests, health, rollback} optional; `exception` {kind, objects, addresses, actor, expected, observed, state, detected_at, detail} on `deploy.exception` (revision 3, C-6); `usage` (revision 3, AP-C2) on a `model.call` outcome: {input_tokens, output_tokens, cache_creation_input_tokens, cache_read_input_tokens, charged_tokens}; `cost` (revision 3) on `run.finish`: the run's own summary |
| Coverage state | `coverage`, `outage`, `outage_policy`, `breakglass`, `window`, `changes`, `reported`, `truncated`, `limitations` | `coverage`: `authorized-and-verified` (default), `observed-not-attributed`, `out-of-band-detected`, `coverage-unavailable`, and from v1.1 `break-glass`, `attempted-refused` and `recorded-not-gated`; the core sets it on `deploy.exception` from the kind. Revision 3 (C-6): `outage` {from, to} on `deploy.degraded` (claimed) and `outage_policy` {action, source, conforms} (verified, the core's); `breakglass` the window on `breakglass.open`/`.close`, or its id on an exception inside it (verified); `window`, `changes`, `reported`, `truncated`, `limitations` on `breakglass.close` (verified) ([gate.md](gate/exceptions.md#protected-environments-the-outage-policy-states-exceptions-and-break-glass-c-6-built)) |
| Assurance state | `assurance` | beside the record, never hashed: `checkpointed`, `recorded-not-checkpointed`, `not-recorded`; a reader adds it |
| Intent | `intent` | {capture: redacted\|full, sha256[, text]}; only when the event has an intent |
| Integrity | `schema`, `seq`, `ts`, `prev_hash`, `hash`, `verified`, `claimed`, `projected`; v1.1: `integrity`, `times`, `completeness_supported` on an observation | `projected` is read-only, added by a reader (below). A signature and a checkpoint reference attach beside the record when the ledger exists, like `assurance` |

Required in every v1 record: `schema`, `seq`, `ts`, `prev_hash`, `hash`, `boundary`, `coverage`, `provider`,
`subject`, `tool`, `verified`, `claimed`.

### How the envelope is built

One function builds it. The Python writer built the same bytes for the same event and Writer:
`internal/evidence/testdata/python-v1.jsonl` is what it wrote (by `python_chain.py`, at v0.29.0 and before), and
Go's `TestPythonV1Identical` must reproduce it byte for byte:

- An event may set `boundary`, `coverage`, `subject` and `intent`. It may not set `seq`, `schema`, `verified`,
  `claimed`, `prev_hash`, `hash` or `provider`. Unknown `boundary` or `coverage` values are refused (v0-draft
  accepted any string).
- `subject`, when the event does not give one, is derived: a gate record's `change` with a tree digest gives
  `manifest-tree` (`sha256` = the tree, `gitCommit` = the head, name `app/env`); a `definition.*` record gives
  `definition` (the digest of the pin); a `model.call` record with a `target` gives `model-call` (revision 3: name =
  the target, the model alias asked for, `sha256` = `args_sha256`, derived from `tool`, `target` and `args_sha256`;
  a v0-draft row is still projected as `tool-call`, so no served row changes); any other runtime record gives
  `tool-call` (name = tool, `sha256` = `args_sha256`); a deployment record with no tree has `null`. A derived subject is verified when the fields it came
  from are; an event's own subject is claimed unless the writer verifies `subject`.
- Since G-TF-1 the deployment gate gives every `deploy.*` record its subject itself, from the change's `subject`
  ([gate.md](gate/subjects.md#the-terraform-plan-subject-g-tf-1)): `manifest-tree` (name `app/env`, `sha256` = the
  manifest-tree digest, `gitCommit`), `definition` for an agent definition's release (name = the agent), or
  `terraform-plan` (name `app/env`; `sha256` = the saved plan, `planJson` = the redacted plan JSON, `variableSet` =
  the variable-set hash, `gitCommit`). A placeholder tree is left out: the subject then carries `gitCommit` only. The
  subject is claimed (the verifier described the change). The packet carries it as `changes[].subject`, and the
  offline verifier checks that each change's signed attestation names the same commit and tree or plan digest
  ([verify.md](verify.md), step 6).
- `verified` and `claimed` together name every field outside the chain's own (`seq`, `schema`, `boundary`,
  `coverage`, `verified`, `claimed`, `prev_hash`, `hash`).

### The writer (what R-1d calls)

The Go core's routes do not build records; they call `store.Tx.Append(ctx, event, evidence.Writer)`, which seals
through `evidence.Seal`:

```go
type Provider struct{ Name, Version string }
type Writer struct {
    Provider      Provider        // from CLEARANCE_PROVIDERS, after the caller authenticated
    IntentCapture string          // "redacted" (default, also "") or "full"
    Verified      map[string]bool // nil = evidence.GatewayVerified
}
func Seal(head Checkpoint, event map[string]any, w Writer) (record map[string]any, canonical []byte, err error)
func DeriveSubject(r map[string]any) (subject map[string]any, sources []string)
func Project(r map[string]any) map[string]any
func Stored(r map[string]any) map[string]any
```

- The core's own decision records (POST /access/v1/evaluation, the gate routes): the core's provider and
  `GatewayVerified` (the v0 verified set plus `provider`).
- The change-bound outcome (POST /v1/clearances/{id}/outcome, G-TF-2): the core seals `deploy.outcome` itself with
  `GatewayVerified` plus `matched` (the core compared the applied plan digest with the cleared one); `outcome`
  {applied, digests, changes, started_at, finished_at, error} is the reporter's claim. A mismatch adds a
  `deploy.exception` (`exception.kind: digest-mismatch`, `expected`, `observed`; `coverage: out-of-band-detected`).
- A registered provider's record that names its own event (`source.event_id`, optionally `source.name`) is
  **de-duplicated** (O-1): the core looks for an earlier record of the same provider, kind, `source.name` and
  `source.event_id` and, if there is one, writes nothing and answers `200` with that record's `{seq, hash}` and
  `duplicate: true`. At-least-once adapters can therefore post again after a restart. The check and the write are one
  step (one writer, one lock), and `clearance_evidence_event` indexes it. A record with no `source.event_id` is never a
  duplicate. This is the R-9 line "de-duplicate POST /v1/records (idempotency by provider, kind and the provider's
  own event id)"; the Argo agent and the Traefik Hub adapter key their own state rather than send an event id, so they
  are unchanged.
- A registered provider's own records (POST /v1/records: session.open, run.launch, run.finish, deploy.outcome,
  ...): that provider's name and version, and `evidence.ProviderVerified` (only `provider` is verified; everything
  the provider says is claimed). Pass the provider's `subject` in the event. A `tool.call` record from a provider is
  an outage read (`coverage: coverage-unavailable`): a T0 read the provider ran while the core was unreachable,
  posted on recovery. Its `tool` is the tool called and its subject the derived tool-call digest, both claimed. It
  is not a decision, and it carries no `rule`, `effect` or `outcome`.
- A federated source's record (POST /v1/records, kind `federated.decision`; the Traefik Hub adapter,
  [federate-traefik-hub.md](federate-traefik-hub.md)): a decision another gateway's own PDP made, sealed with that
  provider and `ProviderVerified` (everything but `provider` and `ts` claimed). Its coverage is always
  `observed-not-attributed`, even with a correlated `task_id` (a claim, flagged `source.correlated`); it carries
  no `rule`, `tier`, `effect`, `outcome` or `change`.
- Definitions a provider publishes (PUT /v1/definitions): `definition.load`, `definition.unload` and
  `definition.reject`, sealed by the core with `caller`. Verified: `provider`, `ts`, `caller`, `tool`, `decision`,
  `rule` (and the null session fields). Claimed: the pin's `principal` (`pin:<ns>/<xr>`), `agent`, `target`,
  `args_sha256`, `result` and so the subject, because the core decided the pin but did not fetch the file. The
  Python gateway's loader, which fetched it, wrote the same fields verified; the Go core's are tagged for what it
  knows.
- Packets and recipients (P-1, [assurance.md](assurance.md)), sealed by the core, `boundary` `deployment`, `target` `packet:<id>`: `packet.publish`
  (`packet` {id, digest, size, view, from, to, mappings, chain, checkpoint?}; `principal` the admin, `initiator`, `delegate`), `packet.deliver`
  (`packet` {id, digest}, `delivery` {recipient, scope, from, to, engagement?}; its seq is the delivery id `dl-<seq>`), `packet.fetch`
  (`principal` `recipient:<name>`, `decision` allow or deny, `rule` the refusal's `PK-*` rule, `delivery`, `fetch` {part?, scope, bytes}) and
  `statement.issue` and `statement.revoke` (P-3, [statement.md](statement.md): `principal` the admin, `target` `statement:<id>`, `packet` {id, digest}, `statement` {id, profile,
  request_sha256, payload_sha256, envelope: the signed DSSE envelope, supersedes?} for an issue, {id, reason, payload_sha256} for a revoke; written before the answer, and no
  anonymous read of the public page writes one), `packet.receipt` (`packet`, `delivery`, `receipt` {verdict, engagement, payload_sha256, key_id, key, envelope}: the DSSE envelope as received,
  `args_sha256` its payload digest), the revocations (`packet.revoke` {`delivery` {id, recipient, packet}, `revocation` {kind `delivery`, reason}}; `assurance.key.revoke`
  {`revocation` {kind `recipient-key`, recipient, key_id, as_of, reason}}; `token.key.revoke` {`revocation` {kind `token-key`, key_id, reason}}: the admin is the `principal`; written before the answer,
  only the core writes them, [assurance.md](assurance.md#revocation)), and, from P-2 ([sampling.md](sampling.md)), `packet.sample` (`principal` `recipient:<name>`, `decision` allow or deny,
  `rule` the refusal's `PK-*` rule, `delivery`; an allowed one carries `sample` {id, n, seed, stratify, effective_seed, method,
  sample_sha256, population_sha256, population, eligible, checkpoint_size, selected: the sampled clearing-record seqs}). The core verifies the signature and bindings itself; the recipient's words (verdict, notes) are the
  recipient's, signed. Additive: no schema change.
- Targets a provider publishes (PUT /v1/targets/{source}): `targets.load`, one per changed set, sealed by the core with
  `caller`. `principal` is `provider:<name>`, `target` is `targets:<source>`, `args_sha256` is the set's digest (sha256
  of its canonical JSON, sorted by id) and `result` says how many targets and the digest it replaced. Verified: `provider`,
  `ts`, `caller`, `tool`, `decision`, `target`, `args_sha256` and `result`, because the core validated and addressed the
  body itself. It records that a source declared these targets, never that the declaration is true.
- Protected pairs a cluster's agent reports (PUT /v1/protection/{cluster}, G-ARGO-10c): `protection.report`, one per changed set, sealed
  by the core with `caller`. `principal` is `provider:<name>`, `target` is `protection:<cluster>`, `args_sha256` is the set's digest
  (sha256 of its canonical JSON, sorted by app then env) and `result` says how many pairs, the digest it replaced, the pairs added
  and removed (a removed pair that `CLEARANCE_PROTECTED_ENVIRONMENTS` still protects is marked) and the agent's reason, which is
  claimed. Verified: `provider`, `ts`, `caller`, `tool`, `decision`, `target`, `args_sha256` and `result`, as for `targets.load`. It
  also writes `protection.refused` (a report whose number is not above the held one and whose set differs: nothing applied), and a report that carries a reason is recorded even when its set did not change (`(unchanged)` in the result). It records that an agent on that cluster said these pairs are protected, and that a pair was removed, never that the Application
  is what the annotation says.
- Errors: `ErrEnvelopeField` (an event set a reserved field), `ErrInvalid` (a value outside the schema),
  `ErrNotStorable` (a value Postgres jsonb would change).

The Python equivalents are `audit.Writer`, `audit.Provider`, `audit.seal`, `audit.derive_subject`,
`audit.project` and `audit.stored`; the gateway's writer is `audit.gateway_writer()`
(`autopilot-gateway` at the package version).

## The flight recorder fields (revision 3: AP-C1, AP-C2)

Built (A-4). What a run ran on, how its definition scored, and what it cost, in the chain itself. Every one is
claimed: the core sees neither the model provider's answer nor the run's clock, only the provider that reported them
(`internal/server/cost.go`).

| Field | On | Set by the Autopilot gateway from |
| --- | --- | --- |
| `model_version` | `session.open`, `run.launch`, `run.finish`, `run.delete` (provider records) | its definition's first model through the deployment's model route (`MODEL_ROUTES` alias to upstream model), as the gateway recorded it. It does not prove which model the run used: the run's `model.call` outcomes name the model that answered |
| `model_version` | a `model.call` outcome | the model that answered, as the provider named it in its answer (`model` in the Messages API response), else the route's upstream model |
| `preflight` | a run's records, as `model_version` | the definition's Preflight result: `pass` or `fail` once A-6 scores definitions, `not-run` until then, with `definition` (its name) and `cases` |
| `usage` | a `model.call` outcome | the provider's usage block (input, output, cache write, cache read tokens, every one present, 0 when absent) and `charged_tokens`, the call's weighted charge: `ceil(input + output + 1.25 * cache_creation + 0.1 * cache_read)` (Autopilot `modelproxy.USAGE_WEIGHTS`). The session's `model_tokens` budget counts it up to its limit; a call that overruns the budget trips the session's breaker, and the record keeps the whole charge, so a run's sum equals its budget used unless it overran |
| `cost` | `run.finish` | the session's usage summed over its calls, `model_calls`, `tool_calls`, `wall_seconds` (open to finish) and `compute` (the definition's compute class) |

The core refuses `usage` and `model_version` on the outcome of anything but a model call, `model_version` and
`preflight` on a record that is not a run's, `cost` on anything but `run.finish`, a negative or non-integer count,
and any count over 2^40.

`GET /v1/evidence/counts?by=cost` (clearance-api) sums these per task tree (`per=task`, the default), run
(`per=session`), agent or principal: tokens from the `model.call` outcomes' `usage` only, runs and wall seconds from
the `run.finish` records' `cost`, so a run is never counted twice. A partial index on the records that carry either
field (`clearance_evidence_cost`) keeps it off a chain scan.

## Observations: clearance.evidence/v1.1 (O-1)

Built. A provider that watches an environment rather than gating it (a cloud audit trail, a Kubernetes audit webhook,
a configuration recorder) reports what it *saw*. Seeing is not clearing: every observation is
`observed-not-attributed` until an assessment says otherwise, and a feed that stops is `blind`, not clean. The change
is **additive**: the schema file is the same, `x-clearance-revision` is 4, and a record says
`clearance.evidence/v1.1` only when it is one of the kinds below or its coverage is `break-glass` or
`attempted-refused`. Every other record is still `clearance.evidence/v1`, byte for byte, and one chain holds v0-draft,
v1 and v1.1 (`TestChainVerifiesAcrossTheV1ToV1_1Boundary`: the fixture chain shaped like it, extended with v1 then v1.1
records, `clearance chain verify` ok).

**Seven coverage states.** The four of v1, plus `break-glass` (inside a declared break-glass window),
`attempted-refused` (an operation something tried and a control refused: nothing landed) and `recorded-not-gated` (a change
a provider registered in record-only mode: the record says what Clearance would have decided, and nothing was held, refused
or cleared; [gate.md](gate/plugin.md#record-only-mode-os-3-built-live-check-pending)). A record whose coverage is `recorded-not-gated` also says v1.1.

**Six kinds.** A provider posts five of them through `POST /v1/records`, and only when its registration names them in
`kinds` (a provider with no `kinds` writes every kind *but* these: a registered observed provider is one that opted
in). The sixth is the core's.

| Kind | Written by | What it is | Fields (all claimed unless noted) |
| --- | --- | --- | --- |
| `observation` | provider | The normalized event | `scope` (account, cluster or workspace), `source` {`name`, `event_id`, `level`?}, `resource` {kind, name or id, namespace, region, ...}, `actor` {`subject` (the subject the source verified), `chain` (who assumed whom), `issuer`, `client` (self-reported), `attributes`}, `action` {`verb`, `api`, `succeeded`, `refused_reason`?, `admission_audit`?, `protects_monitoring`?}, `state_change` {before, after} where a state service has it, `correlation` {grant, plan, task_id, run_id, operation_id}, `integrity` {`sourceVerified`, `completenessClaimed`, `method`?}, `times` {requested, observed, delivered}. The core adds `coverage` (`observed-not-attributed`), `tier` (3 for an operation on monitoring, verified) and `completeness_supported` (verified) |
| `assessment` | provider | What was made of an observation | `about` {seq}, `scope`, `coverage` (the assessed state: any of the six), `tier`, `rule_set` {version}, `attribution` {signal, detail?, grant?}: the signal that decided it |
| `resolution` | provider | How an observed change ended | `about` {seq}, `scope`, `resolution` {`state`: `reverted`, `ratified`, `declared-break-glass` or `still-live`; `cause` on a revert only: `agent-caused`, `policy-triggered`, `human-initiated`, `automated-remediation`, `requirement-changed`, `external-dependency`, `unattributed`} |
| `observation.health` | provider (and the core, below) | A feed's state per scope and source | `scope`, `source` {name}, `health` {`state`: `healthy`, `degraded` or `blind`; `checks` [{name, ok, detail?}], `interval_seconds`?} |
| `observation.verification` | provider | A feed's later proof that an observation it already reported was delivered unaltered (O-5, revision 6) | `scope`, `source` {`name`, `event_id` (`<event id>/verification`)}, `about` {seq}: an observation of the same source, `verification` {`method`, `verified`: true, `reference`?}. A record of its own: the observation is not rewritten, not counted twice and raises no second exception |
| `observation.audit-gap` | the core | A feed dropped | `scope`, `source` {name}, `gap` {state, reason, health_seq, since?} (verified), coverage `coverage-unavailable` |

**Resolutions are append-only; a person may set one (O-5).** The first resolution of an observation is its collector's
(`still-live`, or `reverted` when the collector saw the revert). A collector that sees the revert after it posted `still-live` posts
a later `reverted` for the same seq: the newest wins. A person sets what a person knows (why it happened,
or that it was ratified) with `POST /v1/observations/{seq}/resolution` on the core ([gate.md](gate/exceptions.md#a-persons-resolution-of-an-observation-o-5)):
a `resolution` record about the same seq, in the same shape, naming the person (`principal`, `initiator` {sub, iss}, and
`resolution.by`; a record written by the bulk route also carries `resolution.batch` `{id, size}`, [gate.md](gate/exceptions.md#bulk-resolution)). An edit is another record; **the newest record about a seq is the resolution when it is read**
(the coverage statement, the packet and the verifier all read it that way), and every earlier one stays in the chain,
so who set which cause and when is never lost. `GET /v1/observations?kind=resolution` is the history.
The same route resolves a gate `deploy.exception` (kinds out-of-band, drift, untraced-apply, digest-mismatch): the
record's `about.seq` names the exception and its `scope` is the exception's destination (cluster, else workspace
`backend/key#name`), since an exception has no scope of its own; the core's reference check accepts that and no other
scope ([gate.md](gate/exceptions.md#a-gate-exception-is-resolved-the-same-way)).

**Source integrity is not completeness.** `integrity.sourceVerified` says the delivered log files were verified
unaltered (a trail's digest chain). When the feed that delivered an event first could not verify it and another feed later
did, an `observation.verification` says so and the coverage statement counts the observation verified once, by either.
`integrity.completenessClaimed` says the provider believes the feed delivered
everything for the period. Neither is the core's finding; the core adds `completeness_supported` (verified): true only
when the scope and source's latest health record was `healthy` and not stale when the observation arrived. A claim of
completeness over a feed that was blind reads `completenessClaimed: true`, `completeness_supported: false`.

**Health.** Conventional checks by source kind: a Kubernetes audit feed, *audit policy present* and *webhook
delivering*; a cloud trail, *trail enabled*, *regions and accounts covered*, *event selectors as expected*, *digests
arriving* and *digests validating*; a configuration recorder, *recorder running*, *rules enabled* and *collector
current* (a check name is a lowercase name the provider chooses; the core holds the state to the checks, not the
names). `healthy` means every check passed: a healthy record with a failed check, or a degraded or blind one with none
failing, is refused. A health record holds for twice its `interval_seconds` (default 900); after that the feed is
**blind** until the next one arrives. When a feed goes from healthy (or unseen) to degraded or blind, the core writes an
`observation.audit-gap` record in the same transaction; it writes no second while the feed stays down.

**Operations on monitoring.** An operation that turns off, narrows or deletes the controls that watch the environment is
a tier 3 observation whether or not it succeeded, and flips the scope's health: blind when it succeeded, degraded when
it was refused, with an audit gap, written by the core with a check named `monitoring-protection`. Which operations
are such is **configuration**, not code: `CLEARANCE_MONITORING_PROTECTION_OPS` (chart `vocabulary.monitoringProtectionOps`),
globs on `action.api` or `<source>:<api>`, default none; a provider may also mark one itself
(`action.protects_monitoring`). Only the provider's next `healthy` health record, produced by its own checks, clears the
flip: a `degraded` or `blind` record the collector reports in between (its routine report, the trail still being stopped)
does not end it, and while the flip holds each such record counts as the worse of its own state and the flip's. The
statement, `/v1/coverage` and the packet's degraded windows all read health this way (a core-written health record that
has not been followed by a healthy collector record holds). The matching `deploy.exception` kinds are `monitoring-protection` and `attempted-refused`
([gate.md](gate/exceptions.md#the-packets-exceptions)).

**Secrets are observed at Metadata only.** An observation of a Secret (`resource.kind` Secret, Secrets or SecretList)
must say `source.level: Metadata` and carries no `state_change`; and no observation carries a Secret's body anywhere
in what the provider reported (an object of kind Secret with `data`, `stringData`, `apiVersion` or `metadata`, or any
`stringData` key): the core refuses it with `400`. A provider that cannot filter at the source cannot post it.

**References.** An assessment's or resolution's `about.seq` must name an existing observation (a resolution may also
name an assessment) in the same `scope`, or the core refuses it. Nothing is rewritten: the latest assessment of an
observation, and the latest resolution, win when read.

**Reading it.** clearance-api (any signed-in person, since O-5; an auditor reads the records unredacted) lists observations and health by scope (`GET /v1/observations`,
`GET /v1/observations/health`) and answers `GET /v1/coverage?scope=&from=&to=` with the three-part statement the packet
prints (C-5): *cleared and verified*, *seen, not cleared* (by coverage state, with each one's resolution and cause) and
*could not see* (the blind and degraded stretches and the audit gaps), with the health of each feed (`clearance packet` builds the same statement per scope from the chain itself, [packet.md](packet.md)). `clean` is true only
when nothing was seen uncleared and every feed was healthy for the whole window; a window with no health record, or
whose last record has gone stale, is `blind` and never clean ([clearance-api.md](clearance-api.md#observations-and-the-coverage-statement-o-1)).

## The operational class (revision 5: I-1)

Two optional Decision-group fields, additive (`x-clearance-revision` is 5; the `schema` string is unchanged): `operational_class`
(a non-empty array of `availability`, `privilege`, `data-integrity`, `security-boundary`, `credential-exposure`, `model-change`, or
exactly `["none"]`) and `class_mapping` (the mapping version, `opclass/2`). They sit beside `tier` and `policy`, are
verified, and are on every `deploy.*` record about a registered change. The tier is the customer's policy; the class is
the only axis a cross-tenant comparison may use. The mapping, the `none` result and what is not classified are in
[gate.md](gate/release-records.md#the-operational-class-i-1-built).

## The surface of a person's write (revision 7: G4)

One optional Identities-group field, additive (`x-clearance-revision` is 7; the `schema` string is unchanged):
`surface` {`via`, `ref`?}. A person's write may say where it came from in two headers, `X-Clearance-Via` (`cli`, `web`,
`slack`, `api`, or a surface name the deployment configured in `CLEARANCE_VIAS_EXTRA`, such as its portal; anything else
is 400 `DG-VIA`) and `X-Clearance-Surface-Ref` (printable text of at most 512
bytes, such as a Slack permalink; it needs a `via`, else 400 `DG-SURFACE-REF`). The core records them on
`deploy.clear`, `deploy.deny`, `resolution` (single and bulk: every record of the call), `breakglass.open` and the
`breakglass.close` of an early close, exactly as said. It is **claimed**: `surface` is not in `verified`, so it is
listed in `claimed`, and nothing is checked about it. It tells an auditor which tool a person used, never who they are: the
person is the verified `principal`, `initiator` and approval `sub`/`iss`. A write that sends no `via` records none.
A delegate (a portal's backend) sends its own configured name for the person it names. A clear's optional `reason` is
recorded on `deploy.clear`, also claimed.

## The caller of a decision (revision 11: GW-6)

One Identities-group field, additive (`x-clearance-revision` is 11; the `schema` string is unchanged): `caller`
{`provider`, `principal`}. The core has always written it on the decision records of an evaluation (and on the records it
writes for definitions, targets, protection and outcomes). Revision 11 adds it to every record written through `POST /v1/records`, so a
gateway's `session.open` carries it; the core sets it from the authenticated request over anything the body sends. It is **verified**: it is the provider and the principal the
core authenticated on the call, not text the caller sent. It is not `principal`, which is the subject the decision is about
(a person a gateway runs an agent for). The session-reader role of the evidence API ([clearance-api.md](clearance-api.md#the-session-reader-role-gw-6))
reads the tasks its own principal opened. The revision number is the next free one at the time the change merges.

Task ownership is per caller: the session reader's task is the pair (`caller.principal`, `task_id`), so two callers that
use the same `task_id` have two separate tasks, and a record is visible only to the caller it names. The caller chooses
the id, so choose it at random, with at least 128 bits from a cryptographically secure random number generator (for
example 32 hex characters). A `session.open` that asks for no `task_id` gets `t-<session id>` (a leading `s-` removed),
which is only as unguessable as the session id the caller sent. A person's read is keyed differently: the claimed
`principal` of the first `session.open` of the `task_id`, whichever caller wrote it.

## The audit.event kind (C-23)

One optional Source-group field, additive (`x-clearance-revision` is 9; the `schema` string is unchanged, so a record is
still `clearance.evidence/v1`): `audit`, on a record whose `tool` is `audit.event`. It is a generic event about the
instance that a registered provider recorded: `audit` is `{action, actor {type, id}, target {type, id}, before_sha256,
after_sha256, result (ok, refused, failed), detail, occurred_at}`, all claimed, with the provider's name and its idempotency
key in `source` `{name, event_id}`. The fields sit in one object because `action`, `actor` and `target` are other kinds'
top-level fields with other types. It carries no coverage, tier or decision: it says a provider said something, never that
Clearance decided. It is written through the sync entries route ([sync.md](sync.md#the-entries-receiver)), which also holds the
sender's time as `source.sent_at` (claimed); `POST /v1/records` does not accept it in this release. `TestAChainVerifiesAcrossTheAuditEventKind` extends the fixture chain with audit.event records and
verifies it whole against this schema.

The core writes the kind itself for two events, with itself as `provider` and no `source`: `chain.suspect.cleared` and
`ledger.state` ([core.md](core/ledger.md#the-state-in-the-evidence-chain)).

## The sync.stream.register and sync.accepted records (C-25)

The core's own records of a mirrored stream ([sync.md](sync.md#the-mirrored-stream-receiver)), `tool` `sync.stream.register` and
`sync.accepted`, each with `principal` (verified: the admin who registered the stream, the caller who sent the batch) and `sync`
(the stream, and for a registration its origin, binding, keys, principals and anchor with its frontier, plus `readers` when the stream has or had any, `[]` when the change cleared them; for a batch its first and last
`seq`, its count, the stream's head hash after it and the RFC 6962 root over the batch's record hashes). The mirrored records
themselves are not in this chain. `sync.accepted` is written in the transaction that stores the batch.

## The sync.refused record (C-24)

The core's own record of an authenticated appender's refused request on the entries route ([sync.md](sync.md#the-entries-receiver)):
`tool` `sync.refused`, `principal` (verified: the authenticated caller) and `sync` `{route, provider, code, index, reason,
suppressed}` (on the mirror routes `{route, stream, code, index, seq, reason, suppressed}`), with the receive `ts` and the writer all verified. At most one per (provider, code) per refusal interval;
`suppressed` counts the refusals the previous interval left out. The reason names an index and a reason, never an entry's
content.

## The kind of a change (revision 10: SDK-2)

One optional Decision-group field, additive (`x-clearance-revision` is 10; the `schema` string is unchanged): `kind`
on every `deploy.*` record about a registered change. It is `{name, pack_version, pack_digest}`: for a kind
loaded from a signed pack, the kind's `version` and the `sha256:` digest of the pack file it came from; both empty for a
built-in kind (`manifest-tree`, `terraform-plan`). It is verified. `subject.kind` now also takes a pack kind's
reverse-DNS name. An agent definition's release carries no `kind`. See
[change-description.md](change-description.md#kind-packs-sdk-2-beta).

## The serving models of a registration (revision 14: CF-43)

Two optional fields, additive (`x-clearance-revision` is 14; the `schema` string is unchanged, so a record is still
`clearance.evidence/v1`, or `v1.1` for a record-only one):

| Field | Group | On | Tag |
|---|---|---|---|
| `serving_models` | source | a registration record (`deploy.request`, `deploy.recorded`) whose change adds or changes an `InferenceService`: a list, one entry per such object, `{apiVersion, kind, namespace, name, values: [{field, value}]}`, each value the one the change sets, redacted as the change's object values are (a URL's login and query values never shown) | claimed: the values are what the verifier sent |
| `would_have.reasons` | decision | `deploy.recorded` (record-only mode, OS-3): the classification's reason texts at the change's tier, so the record says which model it would hold. The list is at most 8192 bytes in all, and `rule` and `text` 8192 each: what is over is cut and marked, and later entries are left out. Revision 14 also lists `would_have` itself (`decision`, `tier`, `rule`, `text`), which OS-3 added unlisted | verified: the core's own classification |

The core reads `serving_models` back (`store.Reader.LatestModel`): for an Argo CD plugin registration, which has no base
render, it takes, per `InferenceService`, the newest registration of a pushed commit (`pr: 0`) of the same app,
environment and cluster that names the object and whose model ran, and fills the `from` the plugin could not send
([subjects.md](gate/subjects.md)). A model ran when its change was ever cleared (a change cleared and later superseded
counts) or it was recorded in record-only mode (CF-45). A pull request's check registration is not read, and neither is
one whose change was never cleared: held and then denied, expired or superseded. The read runs
inside the registration's transaction, so it is bounded: it looks only at the target's newest 500 registration records
that carry `serving_models` (`store.LatestModelWindow`; every one counts, whatever object, state or pull request it
names), newest first. An object named only further back reads as none, so the reason says `model is` as for a first
registration: that fails safe, since the tier and the hold do not depend on the read, and a model from further back may
long since have been replaced. The field is not
`model`, which a decision record already uses for a run's model. Revision 13 is SDK-8's
([the CLI gate's outcome members](#the-cli-gates-outcome-members-revision-13-sdk-8)).

## The foreign-profile fields (revision 12: GW-2, OC-1)

Optional fields, additive (`x-clearance-revision` was 12 for them, and is 15 with
`business_ref_key`; the `schema` string is unchanged, so a record is still
`clearance.evidence/v1`), one revision for the foreign profile ([core.md](core/binary-api.md#the-foreign-profile-gw-2)) and for
trace correlation:

| Field | Group | On | Tag |
|---|---|---|---|
| `profile` | decision | a decision made for a gateway registered with `profile: foreign`; absent on a native one | verified |
| `skipped_rules` | decision | the same: `[{rule, name, reason}]`, each rule that reads a gateway's session (`reason: foreign-profile`). It runs against a synthetic session built for the call that it cannot fire on, so the call is not held to it | verified |
| `args_complete` | decision | the same: `false` when the gateway sent a partial body (a rule that needs the arguments then denies) | claimed |
| `gateway_claimed` | decision | the same, when the request carries `context.gateway` (a string of at most 512 characters): the calling gateway's identity as it says it. Absent when the request has none, or when the value is empty, not a string, longer than 512 characters, or contains a control character or invalid UTF-8 | claimed |
| `outcome_state` | outcome | the same: `not-observed`. (`outcome`, the deployment result object, is a different field.) | verified |
| `reason` | decision | already optional; a foreign refusal's code (`unknown-agent`, `approval-required`, a rule's name, ...) | verified |
| `trace_id`, `span_id`, `business_ref` | provenance | a record the gateway reports a trace or a business object for (OC-1) | claimed |
| `business_ref_key` | provenance | revision 15 (OC-3): a record whose `business_ref` is hashed: the id of the key it was hashed with | verified |

On a foreign decision `principal` is the identity the gateway asserted, so it is **claimed**; the `caller` (the provider and
the principal it authenticated as) and the `agent` the core resolved from a definition are verified. `gateway_claimed`, `trace_id`, `span_id`
and `business_ref` are claimed and never feed a rule or a control assertion. The core reads a valid `context.gateway` and
records it as `gateway_claimed`; `trace_id`, `span_id` and `business_ref` come from the request's headers
([below](#trace-and-business-correlation-oc-1)).

### Trace and business correlation (OC-1)

`trace_id`, `span_id` and `business_ref` are the **claimed** correlation group (provenance): the caller's word about
which trace a decision belongs to and which business object (a ticket, an order, a case) it concerns. The core never
checks them. They are written on every decision it records, native and foreign, from the request's HTTP headers:

| Field | Read from | Recorded as |
|---|---|---|
| `trace_id`, `span_id` | the W3C `traceparent` header (`00-<32 hex>-<16 hex>-<2 hex>`) | the 32-hex trace id and 16-hex parent span id, as sent |
| `business_ref` | the `baggage` header's one key named by `core.correlation.businessKey` (`CLEARANCE_CORRELATION_BUSINESS_KEY`; unset by default, so no baggage is read) | the HMAC-SHA-256 (hex) of the value under the core's correlation key; the value itself only when the calling provider has `intent_capture: full`, as for `intent` |
| `business_ref_key` | the correlation key | the first 16 hex of SHA-256 over the key, on every record with a hashed `business_ref` |

- `business_ref` is a **keyed** hash (revision 15): without the key, a reader of records cannot confirm a guessed order
  or ticket number by hashing it. The key is a file of at least 32 random bytes
  (`CLEARANCE_CORRELATION_HMAC_KEY_FILE`, chart `core.correlation.hmacKey.existingSecret`), and the core does not start
  with `businessKey` set and no key. Whoever holds the key, or may ask the lookup below, can still test a guess.
- **Rotation.** Change the key and restart the core and clearance-api. Records written from then on carry the new
  `business_ref_key`. Earlier records are not rewritten, and the lookup below does not find them by value.
- Records that 0.76.x wrote have an unsalted SHA-256 in `business_ref` and no `business_ref_key`. They stay as written.
- A malformed `traceparent` (wrong length or separators, not lowercase hex, version `ff`, an all-zero trace or span id,
  or more than one header) is **ignored**: nothing is recorded, the call is decided as it would have been, and the
  core logs that a correlation header was ignored. So is an unusable baggage value (empty, over 256 bytes, not UTF-8, a
  control character, a bad percent escape, or a header over 8192 bytes). It is never an error.
- The answer to `POST /access/v1/evaluation` repeats the valid `trace_id` as `trace_id`.
- Nothing reads the group back into a decision: no rule, control assertion, gate rule or CEL input can see it. The
  engine decides before the headers are read, and a test fails if the packages that evaluate rules or controls name the
  fields.
- Finding a record from a trace: `GET /v1/evidence?trace=<trace id>` and `clearance evidence --trace <trace id>` list
  the records that carry it (newest first, within what the caller may see).
- Finding a record from the business value: `GET /v1/evidence?business=<value>` and `clearance evidence --business
  <value>` take the **raw** value. clearance-api hashes it with its current key and lists the records whose
  `business_ref` and `business_ref_key` match, newest first, within what the caller may see. It does not find records
  written under an older key, records that keep the value itself (`intent_capture: full`), or records from 0.76.x.
  Without the key the filter is refused (400). Clearance does not log the value, but it is part of the request's URL, so
  a proxy or load balancer in front of clearance-api may log it.

A gateway ties its own span to the record the other way round: the answer's `decision_id` is the record's `seq`, so it
sets it as an attribute of the span that made the call (for example `clearance.decision_id`), and a person goes from
that span to the record with `clearance evidence` or `GET /v1/evidence/<decision_id>`. Going the other
way, from a trace id to the record, is `clearance evidence --trace <trace id>`.

## The CLI gate's outcome members (revision 13: SDK-8)

Two optional members of `outcome`, the deployment result object, additive (`x-clearance-revision` is 13; the `schema`
string is unchanged, so a record is still `clearance.evidence/v1`). The CLI gate ([cli-gate.md](cli-gate.md)) writes
them on every `deploy.outcome` it reports:

| Member | On | Tag |
|---|---|---|
| `outcome.mode` | a `deploy.outcome` from `clearance gate report` (`steps`) or `clearance gate run` (`run`) | claimed |
| `outcome.exit_code` | the same: the apply's exit status, an integer (127 when the apply did not start) | claimed |

`outcome.applied` is what the gate's `report.applied` read from the exit status and the log; `exit_code` is the raw
status beside it. Both are the gate's word, like every member of `outcome`.

## The apply path of a change (revision 16: SDK-10, experimental)

One optional Assurance-group field, additive (`x-clearance-revision` is 16; the `schema` string is unchanged):
`apply_path` on every `deploy.*` record about a change whose registration declared an apply path (`applyPath` in the
request; the generic CLI gate sends its `gate.yaml` value). It is `{declared, status, environment?, detail?}`:

- `declared` is what the gate says forces every apply through it: `github-environment`, `role-trust`, `admission` or
  `none` ([cli-gate.md](cli-gate.md#the-apply-path)).
- `status` is `claimed` (declared, and the core either saw it hold or could not look), `failed` (the core looked, and
  the path does not hold) or `none` (the gate declared none). The core does not record `verified` yet: a path its own
  GitHub read saw hold is recorded `claimed`, with a `detail` that says so. A later revision records `verified`.
- `environment` is the GitHub environment the check read, from the caller's verified workflow token; `detail` says why.

The field is claimed: it is not in the record's `verified` list. A registration that declares no apply path has no
`apply_path`.

## Versioning rule

- The `schema` string names the record shape a writer emitted. It changes only for a breaking change: a field
  removed or renamed, a meaning changed, a field moved between verified and claimed for an existing writer, a new
  required field, an enum value removed.
- Additive changes inside v1 (a new optional field, a new optional property inside an optional object, a new enum
  value for a reserved field) bump `x-clearance-revision` in the schema file and are listed in the changelog. No
  stored record changes. The operational class (revision 5) is such a change too. v1.1 (revision 4) is such a change: the `schema` string of a record that uses what it adds
  says `clearance.evidence/v1.1` (a reader that accepts v1 records and ignores unknown fields reads the rest of a v1.1
  record), and everything else is still written as v1.
- Rows are never migrated. A row stays exactly as written, because its bytes are hashed; readers project old
  versions into the current shape.
- The chain rule is version independent, so one chain holds every version.

## v0-draft rows: the projection

A live deployment's seq 0 to 611 were written as `clearance.evidence/v0-draft`. They are not rewritten (that would break
every hash after them). clearance-api serves every record through `audit.project`:

- A v0-draft row is returned as written, plus `provider` = `{"name": "autopilot-gateway", "version":
  "unrecorded"}` (every v0 row was written by the Python gateway process, which named no version) and `subject`
  (derived as above), and `projected: ["provider", "subject"]`.
- A v1 record is returned as written plus `projected: []`.
- `assurance` is added beside every record, as before.
- `schema` is never rewritten: a projected row still says `clearance.evidence/v0-draft`.
- To re-check a served record's hash, drop `assurance`, `projected` and every field `projected` names
  (`audit.stored`, `evidence.Stored`).

The routes that serve records (`GET /v1/evidence`, `GET /v1/evidence/{seq}`, `GET /v1/receipts`,
`GET /v1/provenance`) project; filters and counts read the stored fields, which both versions share. The contract
(`contract/clearance-api.json`) is unchanged.

The Go clearance-api (R-2b, `internal/api`) does the same: it runs every served record through `evidence.Project` and adds `assurance`
beside it; `evidence.Project` is byte-identical to `audit.project` on all 612 rows of that deployment (below).

## The record check (a live deployment, 2026-11-03)

The architecture (chapter 01) asks for one real record held against the six questions an auditor asks of every
sampled change. It was run on a dump of that live chain: 612 records, seq 0 to 611, all
`clearance.evidence/v0-draft`, `clearance chain verify --file` `ok 612 head
08cf40674262c1d5e7b7d236dd991c9c6d11cbb4c114f6508bb7058ab1d2a918`. Records of each kind:

| seq | kind | what it says |
| --- | --- | --- |
| 0 | session.open | nightly-reviewer, principal `autopilot-runs/nightly-reviewer`, task `t-fbd9fbf5728a`, allow |
| 3 | tool call (deny) | repo.pr.open, tier 1, target `lower`, deny R006 "tool is not permitted for this session" |
| 139 | tool call (write) | repo.pr.open by triage-agent, tier 1, allow; `effect` {repo example-org/my-app, pr 32, commit 5348e71, paths [app.js]} |
| 141 | provenance verdict | provenance.verify of example-org/my-app#32: `identity:confirmed scope:in-scope`, same task `t-59cf28628f59` as 139 |
| 16 | model call | model.call, target `claude-sonnet-5-5`, allow, result ok |
| 236 | human.answer | principal `user:erin` answered h-01b274e4bd90 for coding-agent |
| 335, 336 | deploy.request, deploy.clear | checks-only-scratch to a protected environment, tier 0 cleared by policy; `change` with head 25216f9 and tree 8b191d0c… |
| 397 | deploy.request | DG-UNREGISTERED: deployment run 41274084765 to prod rejected, no change registered |
| 405 | deploy.answer | the App's answer, deployment run 41274084765 approved; change tree is 64 zeros |

The six questions against those records:

| # | Question | v0-draft record today | v1 field that answers it | Who fills it |
| --- | --- | --- | --- | --- |
| 1 | What changed: rendered manifest digest, diff, repos and clusters touched | **Runtime: no.** A tool call has only `args_sha256` (seq 3, 139) and the PR it opened (139 `effect`); no manifest. **Deployment: partly.** 335/336 carry the tree digest and head in `change`, claimed; 402 to 405 have a zero tree (a hand-made registration by a pipeline service account on 2026-11-01, not `clearance register`, whose own registrations, 468 to 474 and 641, carry a real tree; since G-TF-1 a placeholder tree is flagged `tree:unbound` or refused `DG-UNBOUND`), and 397 has no change at all | `subject` (manifest-tree: sha256 + gitCommit), `source`, `destination` | the deployment gate; `clearance register` must send a tree |
| 2 | Who or what initiated it, with confidence | **Yes, strongest at runtime.** principal + agent + session + task_id are verified on every record (seq 0, 3, 16, 139); 141 adds a provenance level for the PR, as a result string | `principal`, `agent`, `task_id`, `initiator`, `provenance` {level, signals} | both; the gateway has the strongest signal |
| 3 | Was it authorized before it went live: policy, tier, approver, approver is not author | **Partly.** decision, rule and tier are verified (seq 3: deny R006, tier 1); 336 says "cleared by policy" in `result`. No policy version, no approver identity (405's principal is `app:177375213`, the App, not a person) | `policy` {ref, engine, version}, `rules`, `reason`, `approvals` [{sub, iss}], `token` | both; the shared core |
| 4 | Was it tested: CI run and results | **No.** Nothing in any record | a provider's claimed `outcome`/`source` from the PR and pipeline (CI attestation reference) | the deployment gate, from the PR and pipeline |
| 5 | What actually deployed: sync result with a digest matching the cleared one | **No.** 405 says the GitHub deployment was approved, not what landed | `outcome` {applied, observed_revision, digests, health} on deploy.outcome, compared with the cleared `subject`; for a Terraform plan the core compares them itself (`matched`, G-TF-2) and a mismatch is a `deploy.exception` | the deployment gate (R-1d deploy.outcome, G-ARGO; G-TF-2's outcome route) |
| 6 | Rollback available and whether it was used | **No** | `outcome.rollback` {available, used, to} | the deployment gate |

Result, as the architecture predicted: the runtime record answers 2 well and 3 in part, and has nothing for 1, 4,
5 and 6. It is a decision record. Two findings beyond the prediction: question 3's approver half is missing even on
deployment records (405 names the App installation, not the person who approved), and question 1 is unanswered for
the `clearance register` changes (402 to 405 carry a zero tree), so a GitHub deployment cleared that way binds to
the commit only. v1 adds the fields for every question; filling them is the work of R-1d (decision and outcome
records), R-5 (`policy`), G-ARGO and G-TF (`subject`, `outcome`) and A-4 (`model_version`, `preflight`).

Projected, the 612 rows have subjects `tool-call` 576, `definition` 17, `manifest-tree` 14 and none for 5
(397, 402, 403, 404, 405, the findings above); every projected row is valid against the v1 schema.

## Across the v0 to v1 boundary (on a copy of that chain)

Run on 2026-11-03 against copies of the dump; the dump itself is not in the repo.

| Check | Result |
| --- | --- |
| Python `AuditLog` over a copy, two v1 records appended by the gateway writer, Python `audit.verify` | `(True, None)` 614, head `3dbfdd49…7f`; seq 610-611 v0-draft, 612-613 v1 |
| Go `clearance chain verify --file` on that file | `ok 614 head 3dbfdd4904533104dfeb067c1a4d178c06e01b0ca332dcbcde9bba903384d77f` |
| Go `store/memory` loaded with the copy, two v1 records appended (`TestV0ChainExtendedWithV1` with `CLEARANCE_LIVE_CHAIN`) | `clearance chain verify --file`: `ok 614 head 2cfdce964d9b490180e066101ff59eb7086af1e3d16e93a0bcc2eab59359ae74`; `python_chain.py verify --schema`: `ok schema-valid-v1 2 614` |
| Postgres: the 612 rows inserted into a scratch database, Python `PgAuditLog` opened (verified) and appended two v1 records, then Go `store/pg` opened as writer (verified) and appended two more (one as a registered provider) | Go `clearance chain verify --dsn`: `ok 616 head 3cb43a52d1899d7edf0feccb05ba3a27486bd81b6f286214b897964d8e5b437c`; Python `PgAuditLog` reopen: `(True, None) 616`, same head, providers autopilot-gateway, autopilot-gateway, clearance, argo-gate |
| Projection of all 612 rows | Python `audit.project` and Go `evidence.Project` byte-identical on 612 of 612; `stored(project(r))` re-verifies the chain; 0 schema errors |

In CI the same boundary runs on the four-record v0-draft fixture (`internal/evidence/testdata/python-chain.jsonl`):
`TestPythonV1Identical`, `TestExtendPythonChain`, `TestV0ChainExtendedWithV1` and the store conformance suite. (The
Python checks in the table, and `python_chain.py`, ran at v0.29.0; they left with the Python package in v0.30.0.)

To repeat it on a fresh dump:

```sh
psql "$CLEARANCE_DSN" -Atc "select record::text from clearance_evidence order by seq" > chain.jsonl
CLEARANCE_LIVE_CHAIN=$PWD/chain.jsonl CLEARANCE_LIVE_OUT=$PWD/extended.jsonl \
  go test -count=1 -run TestV0ChainExtendedWithV1 ./internal/store/memory/
go run ./cmd/clearance chain verify --file extended.jsonl
```
