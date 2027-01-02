---
summary: "The fields each schema revision added to the evidence record, and the v1.1 observation kinds."
brief: >-
  What each revision of the evidence record added: the flight recorder fields, the v1.1 observation kinds, the
  operational class, the surface of a person's write, the caller of a decision, the audit.event, sync.stream.register,
  sync.accepted and sync.refused records, the kind of a change, serving models, foreign-profile fields, trace and
  business correlation, the CLI gate's outcome members, the apply path, the readback of a
  change, the own change check of an approval and the source of a sign-in time.
audience: [audit, author]
depth: 3
component: evidence
---

# The evidence record: fields by revision and observations

## The flight recorder fields (revision 3) {#the-flight-recorder-fields-revision-3-ap-c1-ap-c2}

Built. What a run ran on, how its definition scored, and what it cost, in the chain itself. Every one is
claimed: the core sees neither the model provider's answer nor the run's clock, only the provider that reported them
(`internal/server/cost.go`).

| Field | On | Set by the Autopilot gateway from |
| --- | --- | --- |
| `model_version` | `session.open`, `run.launch`, `run.finish`, `run.delete` (provider records) | its definition's first model through the deployment's model route (`MODEL_ROUTES` alias to upstream model), as the gateway recorded it. It does not prove which model the run used: the run's `model.call` outcomes name the model that answered |
| `model_version` | a `model.call` outcome | the model that answered, as the provider named it in its answer (`model` in the Messages API response), else the route's upstream model |
| `preflight` | a run's records, as `model_version` | the definition's Preflight result: `pass` or `fail` once definitions are scored, `not-run` until then, with `definition` (its name) and `cases` |
| `usage` | a `model.call` outcome | the provider's usage block (input, output, cache write, cache read tokens, every one present, 0 when absent) and `charged_tokens`, the call's weighted charge: `ceil(input + output + 1.25 * cache_creation + 0.1 * cache_read)` (Autopilot `modelproxy.USAGE_WEIGHTS`). The session's `model_tokens` budget counts it up to its limit; a call that overruns the budget trips the session's breaker, and the record keeps the whole charge, so a run's sum equals its budget used unless it overran |
| `cost` | `run.finish` | the session's usage summed over its calls, `model_calls`, `tool_calls`, `wall_seconds` (open to finish) and `compute` (the definition's compute class) |

The core refuses `usage` and `model_version` on the outcome of anything but a model call, `model_version` and
`preflight` on a record that is not a run's, `cost` on anything but `run.finish`, a negative or non-integer count,
and any count over 2^40.

`GET /v1/evidence/counts?by=cost` (clearance-api) sums these per task tree (`per=task`, the default), run
(`per=session`), agent or principal: tokens from the `model.call` outcomes' `usage` only, runs and wall seconds from
the `run.finish` records' `cost`, so a run is never counted twice. A partial index on the records that carry either
field (`clearance_evidence_cost`) keeps it off a chain scan.

## Observations: clearance.evidence/v1.1 {#observations-clearanceevidencev11-o-1}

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
or cleared; [gate.md](../gate/plugin.md#record-only-mode-os-3-built-live-check-pending)). A record whose coverage is `recorded-not-gated` also says v1.1.

**Six kinds.** A provider posts five of them through `POST /v1/records`, and only when its registration names them in
`kinds` (a provider with no `kinds` writes every kind *but* these: a registered observed provider is one that opted
in). The sixth is the core's.

| Kind | Written by | What it is | Fields (all claimed unless noted) |
| --- | --- | --- | --- |
| `observation` | provider | The normalized event | `scope` (account, cluster or workspace), `source` {`name`, `event_id`, `level`?}, `resource` {kind, name or id, namespace, region, ...}, `actor` {`subject` (the subject the source verified), `chain` (who assumed whom), `issuer`, `client` (self-reported), `attributes`}, `action` {`verb`, `api`, `succeeded`, `refused_reason`?, `admission_audit`?, `protects_monitoring`?}, `state_change` {before, after} where a state service has it, `correlation` {grant, plan, task_id, run_id, operation_id}, `integrity` {`sourceVerified`, `completenessClaimed`, `method`?}, `times` {requested, observed, delivered}. The core adds `coverage` (`observed-not-attributed`), `tier` (3 for an operation on monitoring, verified) and `completeness_supported` (verified) |
| `assessment` | provider | What was made of an observation | `about` {seq}, `scope`, `coverage` (the assessed state: any of the six), `tier`, `rule_set` {version}, `attribution` {signal, detail?, grant?}: the signal that decided it |
| `resolution` | provider | How an observed change ended | `about` {seq}, `scope`, `resolution` {`state`: `reverted`, `ratified`, `declared-break-glass` or `still-live`; `cause` on a revert only: `agent-caused`, `policy-triggered`, `human-initiated`, `automated-remediation`, `requirement-changed`, `external-dependency`, `unattributed`} |
| `observation.health` | provider (and the core, below) | A feed's state per scope and source | `scope`, `source` {name}, `health` {`state`: `healthy`, `degraded` or `blind`; `checks` [{name, ok, detail?}], `interval_seconds`?} |
| `observation.verification` | provider | A feed's later proof that an observation it already reported was delivered unaltered (revision 6) | `scope`, `source` {`name`, `event_id` (`<event id>/verification`)}, `about` {seq}: an observation of the same source, `verification` {`method`, `verified`: true, `reference`?}. A record of its own: the observation is not rewritten, not counted twice and raises no second exception |
| `observation.audit-gap` | the core | A feed dropped | `scope`, `source` {name}, `gap` {state, reason, health_seq, since?} (verified), coverage `coverage-unavailable` |

**Resolutions are append-only; a person may set one.** The first resolution of an observation is its collector's
(`still-live`, or `reverted` when the collector saw the revert). A collector that sees the revert after it posted `still-live` posts
a later `reverted` for the same seq: the newest wins. A person sets what a person knows (why it happened,
or that it was ratified) with `POST /v1/observations/{seq}/resolution` on the core ([gate.md](../gate/exceptions.md#a-persons-resolution-of-an-observation-o-5)):
a `resolution` record about the same seq, in the same shape, naming the person (`principal`, `initiator` {sub, iss}, and
`resolution.by`; a record written by the bulk route also carries `resolution.batch` `{id, size}`, [gate.md](../gate/exceptions.md#bulk-resolution)). An edit is another record; **the newest record about a seq is the resolution when it is read**
(the coverage statement, the packet and the verifier all read it that way), and every earlier one stays in the chain,
so who set which cause and when is never lost. `GET /v1/observations?kind=resolution` is the history.
The same route resolves a gate `deploy.exception` (kinds out-of-band, drift, untraced-apply, digest-mismatch): the
record's `about.seq` names the exception and its `scope` is the exception's destination (cluster, else workspace
`backend/key#name`), since an exception has no scope of its own; the core's reference check accepts that and no other
scope ([gate.md](../gate/exceptions.md#a-gate-exception-is-resolved-the-same-way)).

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
([gate.md](../gate/exceptions.md#the-packets-exceptions)).

**Secrets are observed at Metadata only.** An observation of a Secret (`resource.kind` Secret, Secrets or SecretList)
must say `source.level: Metadata` and carries no `state_change`; and no observation carries a Secret's body anywhere
in what the provider reported (an object of kind Secret with `data`, `stringData`, `apiVersion` or `metadata`, or any
`stringData` key): the core refuses it with `400`. A provider that cannot filter at the source cannot post it.

**References.** An assessment's or resolution's `about.seq` must name an existing observation (a resolution may also
name an assessment) in the same `scope`, or the core refuses it. Nothing is rewritten: the latest assessment of an
observation, and the latest resolution, win when read.

**Reading it.** clearance-api (any signed-in person; an auditor reads the records unredacted) lists observations and health by scope (`GET /v1/observations`,
`GET /v1/observations/health`) and answers `GET /v1/coverage?scope=&from=&to=` with the three-part statement the packet
prints: *cleared and verified*, *seen, not cleared* (by coverage state, with each one's resolution and cause) and
*could not see* (the blind and degraded stretches and the audit gaps), with the health of each feed (`clearance packet` builds the same statement per scope from the chain itself, [packet.md](../packet.md)). `clean` is true only
when nothing was seen uncleared and every feed was healthy for the whole window; a window with no health record, or
whose last record has gone stale, is `blind` and never clean ([clearance-api.md](../clearance-api/observations-and-coverage.md#observations-and-the-coverage-statement-o-1)).

## The operational class (revision 5) {#the-operational-class-revision-5-i-1}

Two optional Decision-group fields, additive (`x-clearance-revision` is 5; the `schema` string is unchanged): `operational_class`
(a non-empty array of `availability`, `privilege`, `data-integrity`, `security-boundary`, `credential-exposure`, `model-change`, or
exactly `["none"]`) and `class_mapping` (the mapping version, `opclass/2`). They sit beside `tier` and `policy`, are
verified, and are on every `deploy.*` record about a registered change. The tier is the customer's policy; the class is
the only axis a cross-tenant comparison may use. The mapping, the `none` result and what is not classified are in
[gate.md](../gate/release-records.md#the-operational-class-i-1-built).

## The surface of a person's write (revision 7) {#the-surface-of-a-persons-write-revision-7-g4}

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

## The caller of a decision (revision 11) {#the-caller-of-a-decision-revision-11-gw-6}

One Identities-group field, additive (`x-clearance-revision` is 11; the `schema` string is unchanged): `caller`
{`provider`, `principal`}. The core has always written it on the decision records of an evaluation (and on the records it
writes for definitions, targets, protection and outcomes). Revision 11 adds it to every record written through `POST /v1/records`, so a
gateway's `session.open` carries it; the core sets it from the authenticated request over anything the body sends. It is **verified**: it is the provider and the principal the
core authenticated on the call, not text the caller sent. It is not `principal`, which is the subject the decision is about
(a person a gateway runs an agent for). The session-reader role of the evidence API ([clearance-api.md](../clearance-api/design.md#the-session-reader-role-gw-6))
reads the tasks its own principal opened. The revision number is the next free one at the time the change merges.

Task ownership is per caller: the session reader's task is the pair (`caller.principal`, `task_id`), so two callers that
use the same `task_id` have two separate tasks, and a record is visible only to the caller it names. The caller chooses
the id, so choose it at random, with at least 128 bits from a cryptographically secure random number generator (for
example 32 hex characters). A `session.open` that asks for no `task_id` gets `t-<session id>` (a leading `s-` removed),
which is only as unguessable as the session id the caller sent. A person's read is keyed differently: the claimed
`principal` of the first `session.open` of the `task_id`, whichever caller wrote it.

## The audit.event kind {#the-auditevent-kind-c-23}

One optional Source-group field, additive (`x-clearance-revision` is 9; the `schema` string is unchanged, so a record is
still `clearance.evidence/v1`): `audit`, on a record whose `tool` is `audit.event`. It is a generic event about the
instance that a registered provider recorded: `audit` is `{action, actor {type, id}, target {type, id}, before_sha256,
after_sha256, result (ok, refused, failed), detail, occurred_at}`, all claimed, with the provider's name and its idempotency
key in `source` `{name, event_id}`. The fields sit in one object because `action`, `actor` and `target` are other kinds'
top-level fields with other types. It carries no coverage, tier or decision: it says a provider said something, never that
Clearance decided. It is written through the sync entries route ([sync.md](../sync/receivers.md#the-entries-receiver)), which also holds the
sender's time as `source.sent_at` (claimed); `POST /v1/records` does not accept it in this release. `TestAChainVerifiesAcrossTheAuditEventKind` extends the fixture chain with audit.event records and
verifies it whole against this schema.

The core writes the kind itself for two events, with itself as `provider` and no `source`: `chain.suspect.cleared` and
`ledger.state` ([core.md](../core/ledger.md#the-state-in-the-evidence-chain)).

## The sync.stream.register and sync.accepted records {#the-syncstreamregister-and-syncaccepted-records-c-25}

The core's own records of a mirrored stream ([sync.md](../sync/receivers.md#the-mirrored-stream-receiver)), `tool` `sync.stream.register` and
`sync.accepted`, each with `principal` (verified: the admin who registered the stream, the caller who sent the batch) and `sync`
(the stream, and for a registration its origin, binding, keys, principals and anchor with its frontier, plus `readers` when the stream has or had any, `[]` when the change cleared them; for a batch its first and last
`seq`, its count, the stream's head hash after it and the RFC 6962 root over the batch's record hashes). The mirrored records
themselves are not in this chain. `sync.accepted` is written in the transaction that stores the batch.

## The sync.refused record {#the-syncrefused-record-c-24}

The core's own record of an authenticated appender's refused request on the entries route ([sync.md](../sync/receivers.md#the-entries-receiver)):
`tool` `sync.refused`, `principal` (verified: the authenticated caller) and `sync` `{route, provider, code, index, reason,
suppressed}` (on the mirror routes `{route, stream, code, index, seq, reason, suppressed}`), with the receive `ts` and the writer all verified. At most one per (provider, code) per refusal interval;
`suppressed` counts the refusals the previous interval left out. The reason names an index and a reason, never an entry's
content.

## The kind of a change (revision 10) {#the-kind-of-a-change-revision-10-sdk-2}

One optional Decision-group field, additive (`x-clearance-revision` is 10; the `schema` string is unchanged): `kind`
on every `deploy.*` record about a registered change. It is `{name, pack_version, pack_digest}`: for a kind
loaded from a signed pack, the kind's `version` and the `sha256:` digest of the pack file it came from; both empty for a
built-in kind (`manifest-tree`, `terraform-plan`). It is verified. `subject.kind` now also takes a pack kind's
reverse-DNS name. An agent definition's release carries no `kind`. See
[change-description.md](../change-description.md#kind-packs-sdk-2-beta).

## The serving models of a registration (revision 14) {#the-serving-models-of-a-registration-revision-14-cf-43}

Two optional fields, additive (`x-clearance-revision` is 14; the `schema` string is unchanged, so a record is still
`clearance.evidence/v1`, or `v1.1` for a record-only one):

| Field | Group | On | Tag |
|---|---|---|---|
| `serving_models` | source | a registration record (`deploy.request`, `deploy.recorded`) whose change adds or changes an `InferenceService`: a list, one entry per such object, `{apiVersion, kind, namespace, name, values: [{field, value}]}`, each value the one the change sets, redacted as the change's object values are (a URL's login and query values never shown) | claimed: the values are what the verifier sent |
| `would_have.reasons` | decision | `deploy.recorded` (record-only mode): the classification's reason texts at the change's tier, so the record says which model it would hold. The list is at most 8192 bytes in all, and `rule` and `text` 8192 each: what is over is cut and marked, and later entries are left out. Revision 14 also lists `would_have` itself (`decision`, `tier`, `rule`, `text`), which was added unlisted | verified: the core's own classification |

The core reads `serving_models` back (`store.Reader.LatestModel`): for an Argo CD plugin registration, which has no base
render, it takes, per `InferenceService`, the newest registration of a pushed commit (`pr: 0`) of the same app,
environment and cluster that names the object and whose model ran, and fills the `from` the plugin could not send
([subjects.md](../gate/subjects.md)). A model ran when its change was ever cleared (a change cleared and later superseded
counts) or it was recorded in record-only mode. A pull request's check registration is not read, and neither is
one whose change was never cleared: held and then denied, expired or superseded. The read runs
inside the registration's transaction, so it is bounded: it looks only at the target's newest 500 registration records
that carry `serving_models` (`store.LatestModelWindow`; every one counts, whatever object, state or pull request it
names), newest first. An object named only further back reads as none, so the reason says `model is` as for a first
registration: that fails safe, since the tier and the hold do not depend on the read, and a model from further back may
long since have been replaced. The field is not
`model`, which a decision record already uses for a run's model. Revision 13 is the CLI gate's
([the CLI gate's outcome members](#the-cli-gates-outcome-members-revision-13-sdk-8)).

## The foreign-profile fields (revision 12) {#the-foreign-profile-fields-revision-12-gw-2-oc-1}

Optional fields, additive (`x-clearance-revision` was 12 for them, and is 15 with
`business_ref_key`; the `schema` string is unchanged, so a record is still
`clearance.evidence/v1`), one revision for the foreign profile ([core.md](../core/foreign-profile.md#the-foreign-profile-gw-2)) and for
trace correlation:

| Field | Group | On | Tag |
|---|---|---|---|
| `profile` | decision | a decision made for a gateway registered with `profile: foreign`; absent on a native one | verified |
| `skipped_rules` | decision | the same: `[{rule, name, reason}]`, each rule that reads a gateway's session (`reason: foreign-profile`). It runs against a synthetic session built for the call that it cannot fire on, so the call is not held to it | verified |
| `args_complete` | decision | the same: `false` when the gateway sent a partial body (a rule that needs the arguments then denies) | claimed |
| `gateway_claimed` | decision | the same, when the request carries `context.gateway` (a string of at most 512 characters): the calling gateway's identity as it says it. Absent when the request has none, or when the value is empty, not a string, longer than 512 characters, or contains a control character or invalid UTF-8 | claimed |
| `outcome_state` | outcome | the same: `not-observed`. (`outcome`, the deployment result object, is a different field.) | verified |
| `reason` | decision | already optional; a foreign refusal's code (`unknown-agent`, `approval-required`, a rule's name, ...) | verified |
| `trace_id`, `span_id`, `business_ref` | provenance | a record the gateway reports a trace or a business object for | claimed |
| `business_ref_key` | provenance | revision 15: a record whose `business_ref` is hashed: the id of the key it was hashed with | verified |

On a foreign decision `principal` is the identity the gateway asserted, so it is **claimed**; the `caller` (the provider and
the principal it authenticated as) and the `agent` the core resolved from a definition are verified. `gateway_claimed`, `trace_id`, `span_id`
and `business_ref` are claimed and never feed a rule or a control assertion. The core reads a valid `context.gateway` and
records it as `gateway_claimed`; `trace_id`, `span_id` and `business_ref` come from the request's headers
([below](#trace-and-business-correlation-oc-1)).

### Trace and business correlation {#trace-and-business-correlation-oc-1}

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

[clearance-otel](../core/otel.md) (optional) sends a span for each runtime decision.

## The CLI gate's outcome members (revision 13) {#the-cli-gates-outcome-members-revision-13-sdk-8}

Two optional members of `outcome`, the deployment result object, additive (`x-clearance-revision` is 13; the `schema`
string is unchanged, so a record is still `clearance.evidence/v1`). The CLI gate ([cli-gate.md](../cli-gate.md)) writes
them on every `deploy.outcome` it reports:

| Member | On | Tag |
|---|---|---|
| `outcome.mode` | a `deploy.outcome` from `clearance gate report` (`steps`) or `clearance gate run` (`run`) | claimed |
| `outcome.exit_code` | the same: the apply's exit status, an integer (127 when the apply did not start) | claimed |

`outcome.applied` is what the gate's `report.applied` read from the exit status and the log.

## The apply path of a change (revision 16, experimental) {#the-apply-path-of-a-change-revision-16-sdk-10-experimental}

`apply_path`, `{declared, status, environment?, detail?}`, is optional and additive: it is on every `deploy.*` record about a
change whose registration declared an `applyPath`, and on no other. It is claimed, never in the record's `verified` list. Its
values, and why `status` is not `verified` yet: [cli-gate.md](../cli-gate.md#the-apply-path).

## The readback of a change (revision 17, experimental) {#the-readback-of-a-change-revision-17-sdk-24-experimental}

`deploy.readback` is a record of its own: what a gate's readback compared after the apply. It carries `change.id`, `app`,
`destination` and `readback`, all claimed: the core verifies `provider`, `caller` and `ts` only.

- `status` is `ran` or `failed`, `at` when the target was read. A failed one has a `reason` from a closed list and no `values`.
- `values` holds `{type, id, pointer, check, matched}` for each value this change set and the readback compared. `check` is
  `value`, or `presence` for a sensitive field. `truncated: true` is a cut list: at most 2,000 entries, differences first.
- It has no member for a value, a digest or a message, and the core refuses any other member.

Only the provider that registered the change writes it (403), after an applied outcome (409), and each entry must be one of the
change's declared values (400). It moves no state and, unlike the other `deploy.*` records, repeats no kind, class or apply path.
The packet's lines: [packet.md](../packet.md#what-the-readback-checked).

## The own change check of an approval (revision 18)

One optional member of an entry in `approvals`, additive: `own_change_check` is `compared`, `not-comparable` or `no-person`. It
says whether the approver's name could be compared with the people behind the change
([what each value says](../gate/people.md#own-change-check)). A record written before v0.79.0 does not have it.

## Where a sign-in time came from (revision 19)

One optional field, additive: `sign_in_source` on `deploy.clear`, `breakglass.open` and `breakglass.close`, when
[a limit on the sign-in's age](../core/tokens.md#sign-in-time-not-sent) was checked for that write. The core writes it, so it is
in `verified`.

| Value | The time was |
| --- | --- |
| `auth_time` | the token's `auth_time`: the provider says when the person signed in |
| `iat` | the time the token was made; the provider does not say when the person signed in |
| `delegate` | forwarded by the delegate that named the person: its word, not proven |
| `dev` | a token of `core --insecure-dev-auth` |

A write without a limit, or by a delegate that is exempt from it, does not have the field.
