---
summary: "Protected environments, the outage policy, the state machine, exceptions, degraded-mode reports, break-glass, and a person's resolution of an observation."
brief: >-
  The gate protects the environments the deployment lists; a caller cannot opt one out. The page sets out what a
  provider does with a change when it cannot reach the core (the outage policy, by tier), the states a change
  moves through, and the records a provider posts: deploy.exception for a change seen with no grant, and
  deploy.degraded for what it did during an outage. It covers break-glass windows, the packet's exceptions, the
  rule ids added, and what is not built. The closing sections explain how a person resolves an observation or
  exception, one or in bulk.
audience: [operate, author, audit]
depth: 3
component: gate
---

# The deployment gate: protected environments, outage, exceptions and break-glass

## Protected environments, the outage policy, states, exceptions and break-glass (Built) {#protected-environments-the-outage-policy-states-exceptions-and-break-glass-c-6-built}

This section makes the gate's edges explicit: which environments it protects, what a provider does when it cannot reach the
core, every state a change can be in, the records a provider files when something lands outside a clearance, and a
recorded break-glass path. Everything here is in the core (`internal/gate`: `protected.go`, `outage.go`,
`states.go`, `exception.go`, `breakglass.go`) and clearance-api; the providers that act on it are the Argo CD and Terraform gates.

### What you get

- **Protection is Clearance's decision.** The deployment lists the environments it protects; a caller cannot opt a
  change out (`protected: false` is refused, `DG-PROTECTED`). A change elsewhere is cleared at tier 0 with the reason
  `unprotected`, and recorded like any other.
- **Fail closed when unconfigured.** An empty list protects every environment.
- **An outage policy per tier**, tighten-only per repo: tiers 0 and 1 allow-and-record, 2 and 3 hold.
- **One state machine** with every edge listed and tested; a token is live only while its change is cleared, and
  every edge out of cleared revokes it in the same transaction.
- **Exceptions as first-class records** (`deploy.exception`, four kinds) and **degraded-mode reports**
  (`deploy.degraded`), both acting on the change they name, and both in the packet's exceptions
  (clearance-api `GET /v1/exceptions`).
- **Break-glass for admins only**, bounded (at most 4h), recorded before any effect, reconciled when it ends.

### Protected environments

`CLEARANCE_PROTECTED_ENVIRONMENTS` (chart `gate.protectedEnvironments`) is a comma-separated list of
`<cluster glob>/<env glob>` entries (fnmatch: `prod-*/*`, `*/prod`, `workload/*`). An entry may name a subject
kind first, `<kind glob>:<cluster glob>/<env glob>` (`com.example.db-*:*/prod`): it then protects only changes of that kind.
An entry with no kind covers every kind, so a list written before kinds could be named means what it did. For a kind loaded from a pack,
the description's `target.scope` is the cluster position and `target.environment` the env position; an empty scope
matches only a `*` cluster glob ([change-description.md](../change-description.md#kind-packs-sdk-2-beta)).

| Configured | A change to `cluster/env` |
| --- | --- |
| **Empty (the default)** | **Every environment is protected.** A deployment that has not said which environments it protects fails closed: everything is tiered and held as before. |
| Listed and matching | Protected: tiered by the baseline and the repo's `clearance.yaml`, held or cleared as before. `protected: true` in the view. |
| Listed, not matching, and the app/environment is **not** a pair the cluster's agent reported | **Cleared at tier 0**, one reason `{subject: "<cluster>/<env>", rule: "unprotected", tier: 0}`, `cleared_by: policy`, `protected: false`, a token issued, and recorded (`deploy.request`, `deploy.clear` "tier 0: cleared (<cluster>/<env> is not a protected environment)"). |

With the annotation opt-in, a second source adds to the list: the app and environment pairs a cluster's agent reports as protected
([Protected pairs from the agent](annotation-safety.md#protected-pairs-from-the-agent)). A change is protected if the list protects its environment
or its cluster's agent reported its app and environment; the list never shrinks because an agent says less, and a break-glass window is
available for an environment either source protects. A report the core cannot read counts as protected.

The caller's `protected` field: `true` (what a CI check typically sends) or absent is accepted and decides
nothing; `false` is refused 400 `DG-PROTECTED`, so a caller cannot unprotect a change and nobody reads a stored
`protected: false` as the caller's say-so. The design left ignore-or-refuse open; refusing was chosen
because no known caller sends `false`, so it breaks nothing and makes a caller that tries visible.

### The outage policy

What a deployment-gate provider does with a change while it cannot reach the core:

| Tier | Platform baseline | `clearance.yaml` `outage:` may set |
| --- | --- | --- |
| 0 | `allow-and-record` | `hold` |
| 1 | `allow-and-record` | `hold` |
| 2 | `hold` | `hold` only |
| 3 | `hold` | `hold` only |

`allow-and-record`: the provider lets the change through and keeps what it did; once the core answers it posts a
`deploy.degraded` record (below). `hold`: nothing lands until the core is back. A tier the provider cannot know (it
never reached the core to classify the change) is held. The block is tighten-only like the rest of `clearance.yaml`:
`outage: {"1": "hold"}` is accepted, `outage: {"2": "allow-and-record"}` is `DG-POLICY`. The baseline is in
`GET /v1/clearance-policy` (`outage`), and each change carries its own action (`outage`, its tier under its
effective policy) so a provider that cached the change knows what to do with it.

**A gate that trusts only a verified token holds every tier, unless it already holds a valid signed token for that exact
change.** The tier and the action above are the core's unsigned word. A gate built on `sdk/gate` that pins the core's
key or requires a token therefore holds tiers 0 and 1 too while the core is unreachable and it has no such token, and
refuses an outage table that says otherwise
([What a gate trusts](trust-model.md#when-the-core-does-not-answer)). A hold always conforms to the policy.

This is the deployment boundary's outage policy. The runtime gateway's (fail closed, T0 reads only with
`GATEWAY_OUTAGE_ALLOW_READS`, replayed as `tool.call` `coverage-unavailable`) is unchanged.

### The state machine

| From | To | What moves it | Token |
| --- | --- | --- | --- |
| (new) | `holding` | register: tier 2 or 3, or tier 1 waiting on its checks | none |
| (new) | `cleared` | register: tier 0 or 1 cleared by policy, or an unprotected environment | issued |
| (new) | `denied` | register: denied by policy (`DG-PROVENANCE`, `DG-POLICY`, `DG-DEFINITION`) | none |
| `holding` | `cleared` | the requirement is met by people, or a re-registration clears by policy | issued |
| `holding` | `denied` | a person or an admin denies it, or a re-registration denies by policy | none |
| `holding` | `expired` | its TTL passes | none |
| `holding` | `superseded` | a new head registers (same PR; for a push, same app, env and cluster; from a verifier bound to an app, only that app's changes and those its verifiers registered) | none |
| `holding` | `degraded` | a provider reports it let the change land during an outage (`deploy.degraded`, `allow`) | none |
| `holding` | `exception` | a `deploy.exception` names it | none |
| `cleared` | `superseded` | a new head registers (as above) | **revoked** (`deploy.revoke`), unless the change was applied or may be in use (below) |
| `cleared` | `exception` | a `deploy.exception` names it (drift, a digest mismatch, out of band) | **revoked** (`deploy.revoke` "token revoked: exception: <kind>") |

A pull request can hold the changes of several apps, each registered by a pipeline of its own. A
[verifier bound to an app](people.md#the-people-behind-a-change-built) then replaces that app's changes and those that app's verifiers registered (a
Terraform plan may name another app), and no other. So when a new
head no longer changes an app, that app's older change stays as it is until it expires. Every other registrar (the Argo CD plugin,
one CI account for all apps, a workflow) replaces every older change of the pull request.

`denied`, `expired`, `superseded`, `degraded` and `exception` are final: nothing moves a change out of them, and a new
head registers a new change. "Held" in the card is the state `holding`; a provider that held a change during an
outage (`deploy.degraded`, `deny`) leaves its state as it was. A cleared change a provider let through during an
outage stays cleared. `gate.Transitions` is the table; any other move is a bug the gate refuses to write (the
operation fails and nothing commits). The GitHub App's deployment answer for `degraded` and `exception` is
`rejected`, with the reason in the comment.

**An applied change stays valid for the objects it stamped until its successor applies.** When a new head supersedes a
cleared change that already has a recorded `deploy.outcome` (applied; a later sync of it may have failed), its objects are live on the cluster and carry its
stamps. The change moves to `superseded` and its token stops being a clearance (the clearance read serves none; the
nonce check refuses it as a replay, so the old head cannot re-sync or render as cleared), but the token is not revoked
yet: it stays in the signed grant feed, re-issued like any live token and past the change's horizon, so the agent's
`ClearanceGrant` for it stays and its stamps stay listed by a valid grant. The Argo CD agent therefore raises no
`deploy.exception` for live objects while the newer head still holds. When a later change for the same app,
environment and cluster (an applied change of another kind does not end a manifest tree) records an applied `deploy.outcome`, the older change's token is revoked (`deploy.revoke`,
"successor <id> applied") and its stamps stop being valid. A change superseded without an applied outcome is revoked
at once, unless it may be in use (next). Everything that reads the feed's grants (the Argo CD agent, the observe-k8s collector's
`ClearanceGrant` lookups) follows this with no change of its own: the feed's shape and signature are unchanged.

**A change that may be in use is asked about.** A new head can be registered while Argo CD still applies the version before it, or
before that version's outcome has arrived. The core then does not know whether that version runs. If it revoked the token at
once, the running version would lose its grant. So from 0.82.0 it keeps the token and asks the cluster's Argo CD agent, in the
answer to its [grant report](argo-agent.md#is-a-replaced-version-in-use). The state is `superseded` at once, and as above the token
is no clearance any more: the read serves none and the nonce check refuses it. What ends the question:

| What happens | The token |
| --- | --- |
| The agent finds live objects of that version | stays, by the rules of a replaced version that runs: until a later change is applied, or an outcome shows another tree |
| The agent finds none | **revoked** ("not in use on the cluster") |
| The version's applied outcome arrives | stays, by the same rules: the outcome is attached although the change is superseded |
| A later change is applied | **revoked** ("successor <id> applied") |
| An outcome shows that an older change was applied | stays, and the agent is asked again, also when it had said that the version is in use: the outcome can be a late one. After the change's horizon the token is **revoked** |
| A `deploy.exception` names the change (`attempted-refused` excepted) | **revoked** ("exception: <kind>"). Once the agent has said that the version is in use, the exception is recorded and the token stays |
| The agent reports for 15 minutes and gives no answer | **revoked**. Time in which no agent reports does not count |
| The agent is replaced by one that does not answer | **revoked** at its first report |
| The change's horizon from before it was superseded passes | lapses |

The core asks only when the change was cleared and its token still lives, and only for a cluster whose agent sends `in_use` in its
reports (0.82.0 or later). At most 16 changes of one app, environment and cluster can wait for an answer. In every other case the token
is revoked at once. A revocation is final: no answer and no outcome brings a token back.

Two behaviour changes from the clearance token, both to keep the token consistent with the state: a new head now moves a **cleared**
older head to `superseded` (it stayed `cleared` with a revoked token), so a GitHub deployment of the old head is
rejected `DG-UNREGISTERED`; and a pushed commit (`pr` 0) supersedes only the holding and cleared changes of the same
app, environment and cluster (it superseded every holding pushed commit of the repository).

### Exceptions: `deploy.exception`

A registered provider posts it through `POST /v1/records` (kind `deploy.exception`; principal, target, result,
`exception` and `destination` required: {cluster, environment}, or for a Terraform plan, which has no cluster,
{workspace: {backend, key, name}}, never both). The `exception` object:

| `exception.kind` | Must carry | Coverage the core sets | Written by |
| --- | --- | --- | --- |
| `out-of-band` | `objects` [{apiVersion, kind, namespace, name, rendered?, grant?}] (at least one) | `out-of-band-detected` | the Argo agent: objects with no grant, or a hash no grant lists |
| `drift` | `addresses` or `objects` (at least one) | `observed-not-attributed` | the Terraform detector's scheduled `terraform plan -detailed-exitcode` (**Built**); live drift |
| `untraced-apply` | `actor` (the principal behind the write) | `out-of-band-detected` | the Terraform detector's state-backend watch: S3 object versions and CloudTrail (**Built**) |
| `digest-mismatch` | `expected`, `observed` and `change.id` | `out-of-band-detected` | the Terraform plan's outcome route; the CMP's applied-tree check |
| `attempted-refused` | `actor` and `detail` (the operation) | `attempted-refused` | An operation something tried and a control refused. Nothing landed, so a change it names (`change.id`) is **not** moved to exception. Also the Argo agent: a clearance that [fits no grant in a protected namespace](argo-agent.md#a-clearance-must-fit-the-namespace) |
| `monitoring-protection` | `actor` and `detail` (the operation) | `out-of-band-detected` | An operation on the controls that watch the environment (a trail, an audit policy, a recorder), tier 3 whether or not it succeeded ([evidence.md](../evidence/fields-by-revision.md#observations-clearanceevidencev11-o-1)); moves a change it names to exception like any other |
| `gate-exemption` | `exemption` {state, application, entry, rule, rule_digest, reason, expires, ref?, why?}, `app`, and no `change.id` | `coverage-unavailable` | the Argo agent's gate rule: the platform has exempted one Application from the rule until a date. Decided by the core, see [Gate exemptions](#gate-exemptions-the-cores-decision); it never moves a change |

Optional on every kind: `state` {backend, key, version}, `detected_at` (RFC 3339), `detail`. Unknown fields are
refused. A provider's `coverage` must be absent or the kind's. The core adds `breakglass` (verified) when an open
break-glass window covers the destination. When `change.id` names a holding or cleared change, the change moves to
`exception` (its `ended` names the record's seq, tool and kind), and a cleared change's token is revoked, in the same
transaction as the record.

```json
{"provider": "argo-gate", "kind": "deploy.exception", "record": {
  "principal": "kubernetes-admin", "target": "apps/v1/Deployment/app-my-app-prod/my-app",
  "result": "applied without a grant", "app": "my-app",
  "destination": {"cluster": "workload", "environment": "prod"},
  "exception": {"kind": "out-of-band", "objects": [{"apiVersion": "apps/v1", "kind": "Deployment",
    "namespace": "app-my-app-prod", "name": "my-app"}]}}}
```

#### Gate exemptions: the core's decision

A `gate-exemption` record is an Argo CD agent saying that its gate rule's `exempt` entry lets one Application out of
the gate until a date ([The gate rule](annotation-opt-in.md#the-gate-rule-w-42)). The core **decides** each one; the agent honours an
exemption only after the core has taken its `requested` record, and asks again whenever anything it is keyed to
changes and every few minutes.

| `exemption` field | Meaning |
| --- | --- |
| `state` | `requested` (the agent asks), `active` (honoured, reposted at most once a day), `expiring` (seven days before `expires`), `expired` (lapsed, revoked or stale: `why` says which), `refused` (the agent records a refusal it was given) |
| `application` | `<namespace>/<name>` of the Application |
| `entry` | the exempt entry's `application` glob, as written in the rule file |
| `rule` | the name of the rule entry that selects the Application |
| `rule_digest` | sha256 of the rule file the agent read |
| `reason` | the entry's reason, 10 to 500 characters |
| `expires` | RFC 3339; at most 90 days after the record's time |
| `ref`, `why` | optional, at most 200 characters |

There is no approver field: who added the exemption is the pull request that changed the rule file.

**Refusals (409, `refused: <reason>`).** A `requested`, `active` or `expiring` record is refused, and nothing is
written, when:

- `static`: `CLEARANCE_PROTECTED_ENVIRONMENTS` protects the record's cluster and environment. No exemption lifts the
  list. An **empty** list protects every environment, so it refuses every exemption.
- `too-long`: `expires` is more than 90 days away.

`expired` and `refused` records are always taken: they close or explain one. The decision is made before the
provider's `source.event_id` is looked up, so an agent that asks again with the same event id is decided again (the
list may have changed) and, when taken, gets the earlier record back (`duplicate: true`). A malformed record is 400.

**Another cluster's exemption (403).** A `requested`, `active` or `expiring` record from a provider that
[may not speak for the cluster](../upgrade/notes-0-80-to-0-81.md#reports-own-cluster) is refused whatever the list says. The attempt is
recorded once for its event id, with the reason in `unattached`, and counted in `clearance_reports_not_acted_on_total`. The agent ignores
the exemption, and the Application stays gated.

**Removal reports.** `PUT /v1/protection/{cluster}` takes an optional `exempted` list: the pairs the report removes
because an exemption released their Application. A pair still in `pairs` is 400, always. A pair not in the held report is 400, except in the held report sent again with
its own number (a retry after a lost answer), which is taken as it was (a reason it carries is recorded again). The static check below runs
first even then: if the list changed after the report was taken, its retry is refused 409 too; a pair whose environment the list
protects is refused 409 (`refused: static`), exactly as its exemption would be. The `protection.report` record names
the exempted pairs ("removed for a gate exemption ...").

In the packet a `gate-exemption` record is a row of its own class, `gate-exemption`, listed in `by_class` only when the
window has one (an older packet reads exactly as before); its resolution is the exemption's state.

### Degraded-mode reports: `deploy.degraded`

When a provider could not reach the core and acted on the outage policy, it posts what it did once the core answers:
`POST /v1/records`, kind `deploy.degraded`, with principal, target, app, result, `decision` (`allow`: it let the
change land; `deny`: it held it), `coverage: coverage-unavailable`, `outage` {from, to} (RFC 3339, `to` not in the
future) and `destination`; optionally `tier` (what it believed), `change.id`, `subject`. No `rule`: the core decided
nothing. The core adds `outage_policy` (verified): `action` (the named change's `outage`, else the baseline for the
claimed tier, else `hold` for an unknown tier), `source` (`change`, `baseline`, `unknown-tier`) and `conforms`
(`decision` was `deny`, or the action was `allow-and-record`). A non-conforming report is still recorded; it is a
finding. An `allow` naming a holding change moves it to `degraded`.

### Break-glass

| Route | Who | What |
| --- | --- | --- |
| `POST /v1/breakglass` `{reason, ttl, cluster, env, app?}` | a person matching `CLEARANCE_ADMINS`, or a delegate (`CLEARANCE_DELEGATES`) naming one in the on-behalf-of header | Opens a window on one protected environment. `ttl` is a Go duration, 1m to `CLEARANCE_BREAKGLASS_MAX_TTL` (default and ceiling 4h). The named user is the authenticated admin (or the one the delegate names): never a free-text field (an unknown field is refused). The answer comes after `breakglass.open` and the window's row commit together, so the record precedes every change it covers. |
| `POST /v1/breakglass/{id}/close` | an admin (or a delegate naming one) | Closes the window early and reconciles it at once. |
| `GET /v1/breakglass[?cluster=]` | a registered provider, or an admin | The windows open now: what a provider that honours break-glass (the Argo agent's marker) reads. |

Break-glass clears nothing and applies nothing: Clearance holds no write credential to a protected environment. A
change made in the window is still an exception when a provider sees it, and each `deploy.exception` and
`deploy.degraded` inside the window carries the window's id (`breakglass`) (a window that names an app tags only that app's reports; one
window per environment either way). When the TTL ends, the expiry loop
(`CLEARANCE_EXPIRE_SECONDS`) closes the window with a `breakglass.close` record: `window` {from, to}, `changes` (the
deployment records the store holds about that cluster and environment, and app when the window names one, written
while it was open: `deploy.exception`, `deploy.degraded`, `deploy.outcome`, `deploy.clear`; at most 200 listed),
`reported` (the full count), `truncated`, and `limitations`, the statement of what the store cannot know:

> Lists only what a provider reported to Clearance in the window. A change made directly (kubectl, a cloud console,
> a script) appears only if an exception detector watches this environment and reported it; a report that arrived
> after the window closed is not listed.

Refusals: `DG-BREAKGLASS` (403, not an admin), `DG-BREAKGLASS-TTL` (400), `DG-BREAKGLASS-SCOPE` (400: not names, or
an environment Clearance does not protect: there is no glass to break), `DG-BREAKGLASS-OPEN` (409, a window is
already open there), `DG-REASON`, `DG-DELEGATE`, `DG-PERSON`, `DG-UNKNOWN` and `DG-STATE` (close). A refused request
records nothing. Windows are kept in `clearance_breakglass`.

### The packet's exceptions

clearance-api `GET /v1/exceptions` is the list the packet's Exceptions section ([packet.md](../packet.md)) is built from (the job reads the chain itself and applies the same rules): every
`deploy.exception`, `deploy.degraded`, `breakglass.open` and `breakglass.close`, and every record whose coverage is
`coverage-unavailable` (the runtime's outage reads too), newest first, scoped by viewer like the evidence list, on the
partial index `clearance_evidence_exceptions`. Filters: `tool`, `kind` (an exception kind), `app`, `since`, `until`,
`limit`, `after` ([clearance-api.md](../clearance-api.md)).

### Rule ids and reasons added

| Id | Where | Meaning |
| --- | --- | --- |
| `DG-PROTECTED` | `POST /v1/clearances`, 400 | `protected: false` is refused: Clearance decides protection |
| `unprotected` | a change's reason (tier 0) | the environment is not on `CLEARANCE_PROTECTED_ENVIRONMENTS` |
| `DG-POLICY` (outage) | `clearance.yaml` | an `outage:` entry that loosens the baseline, or not a tier 0 to 3 |
| `DG-PROPOSER` | clear, 403 | the person is the proposer, a source author or merger, or the promoter ([the people behind a change](people.md#the-people-behind-a-change-built)) |
| `DG-NO-OWNER` | clear, 403 | the change has no owner group (its app has no owner in the directory and no fallback answered), so no one can give its owner clear; set the app's owner and register the change again ([directory.md](../directory.md#an-app-with-no-owner)) |
| `DG-SOURCE-LIMIT` | `POST /v1/clearances`, 409 | the tree's (or change's) people would pass 256 in a role; nothing was registered |
| `DG-PEOPLE-WINDOW` | clear, 409 | the target has more than 64 recent people records; break-glass is the path |
| `DG-APPLY-PATH` | `POST /v1/clearances`, 403 | reserved: the target requires a verified apply path, the change is tier 2 or above and its apply path is not verified. The core does not start with that requirement set yet, so this is not seen today ([cli-gate.md](../cli-gate.md#the-apply-path)) |
| `DG-VERIFIER-APP` | `POST /v1/clearances`, 403 | a verifier `app-<app>-cicd/<sa>` registering a manifest tree, a definition release or a described change for another app, or registering again a Terraform plan that is for another app and that no verifier of its own app registered |
| `DG-CHANGE-MISMATCH` | `POST /v1/clearances`, 409 | the change stored under the registration's id is of another kind (a definition release and a manifest tree of one commit and target have one id), of another agent's release, of another app, environment, cluster or repository (not compared for a Terraform plan), is decided for another tree, or is of the same Terraform plan described with other resources; nothing was registered ([the change id](subjects.md#the-change-id)) |
| `DG-BREAKGLASS` | `POST /v1/breakglass`, `/close`, 403 | not an admin |
| `DG-RESOLUTION` | `POST /v1/observations/{seq}/resolution`, 403 | not an admin |
| `DG-BREAKGLASS-TTL` | `POST /v1/breakglass`, 400 | the TTL is not a Go duration from 1m to the deployment's maximum (at most 4h) |
| `DG-BREAKGLASS-SCOPE` | `POST /v1/breakglass`, 400 | cluster, env or app are not names, or the environment is not protected |
| `DG-BREAKGLASS-OPEN` | `POST /v1/breakglass`, 409 | a window is already open on that environment |
| `DG-AUTH-NOT-FRESH` | clear (by the change's tier), `POST /v1/breakglass`, `/close`, 401, with `max_age` and `age` | the person's sign-in is older than `CLEARANCE_FRESH_AUTH_*` allows for the action ([core.md](../core/tokens.md#fresh-sign-in-and-the-surface-g3-g4)); the CLI says "sign in again" (exit 4). With `sign_in_time: "not-sent"` and no `age`: the provider [does not say when](../core/tokens.md#sign-in-time-not-sent), and a new sign-in does not help |
| `DG-VIA`, `DG-SURFACE-REF`, `DG-AUTH-TIME` | any person write, 400 | a malformed `X-Clearance-Via`, `X-Clearance-Surface-Ref` or `X-Clearance-Auth-Time` header |
| `DG-PERSON-ALLOWED` | any delegate-named write, 403 | the person a delegate names is outside `CLEARANCE_DELEGATE_PERSON_ALLOWED` |

### Not yet

- The providers that file these records: the Argo agent's exceptions and break-glass marker. Terraform
  drift and untraced-apply detection is **Built** ([terraform-gate.md](../terraform-gate.md#exception-detection-g-tf-5-built-a-stage-of-observe-aws-since-o-4)).
  A report located by workspace is not tagged with a break-glass window (windows are per cluster and environment).
  The change-bound outcome route that writes `digest-mismatch` itself is
  **Built** ([below](subjects.md#hold-release-and-outcome-for-a-plan-g-tf-2-built)): it writes the record in this
  shape and moves the change to `exception` with the same edge.
- The packet itself is **Built** ([packet.md](../packet.md)), with its coverage statement (counts by coverage and assurance, degraded windows, per-scope observation health); its offline verifier is not.
- A report that arrives after its break-glass window closed is not tagged with it.

## A person's resolution of an observation {#a-persons-resolution-of-an-observation-o-5}

`POST /v1/observations/{seq}/resolution` on the core, for an observation record (`GET /v1/observations` lists them).
The caller is a person who is an admin (`CLEARANCE_ADMINS`), signed in, or a delegate (a portal's backend, say) naming one in
the on-behalf-of header: the same authentication and the same `person` resolution as `deny` and break-glass, so a
service, an agent or a person who is not an admin is refused (403). The body is `{state, cause?, note?}` and nothing
else (a field the route does not take is 400): `state` one of `reverted`, `ratified`, `declared-break-glass`,
`still-live`; `cause` only for `reverted`, and one of the seven (`agent-caused`, `policy-triggered`, `human-initiated`,
`automated-remediation`, `requirement-changed`, `external-dependency`, `unattributed`): the same check
(`observe.Check`) a collector's resolution gets, so no other value is stored. An unknown seq, or a seq that is not an
observation, is 404.

It writes a `resolution` record about the observation's seq, in the observation's scope, in one transaction, and answers
`{seq, about, scope, state, cause, note, by, via, ts}`. The record names the person: `principal` is the person,
`initiator` is `{sub, iss}` (`iss` is `delegate:<delegate>` when a delegate asked), `resolution.by` is the person; when the
person signed in themselves the core marks `initiator` verified, and when a delegate named them it does not. Append-only:
an edit is another record about the same seq, the newest wins when read, and the earlier ones stay in the chain
([evidence.md](../evidence/fields-by-revision.md#observations-clearanceevidencev11-o-1)). Tested: `TestAPersonSetsAResolutionCauseAndTheRecordNamesThem`.

### Bulk resolution

`POST /v1/observations/resolutions` on the core resolves many at once, for a person with a long list of old exceptions to
ratify. Same caller (an admin, or a delegate naming one; anyone else is 403 `DG-RESOLUTION`), and the body is `{items:
[seq...], state, cause?, note?}`: 1 to 200 seqs (an empty list or more than 200 is 400; send larger selections as several
calls), and the single route's state, cause and note for every one. The validation is the single route's: a `state` or
`cause` outside the vocabulary, or `reverted` without a cause, refuses the whole call (400) before anything is written.

**One record per item, never one for many.** Each recorded item gets a `resolution` record of its own, exactly as the
single route would write it (about that seq, in its scope, `principal`, `initiator` and `resolution.by` naming the
person, the same `verified` rule for a delegate), so the newest-wins reading, the packet and the verifier see nothing new.
What is new is `resolution.batch` = `{id, size}` on every record of the call: the same `id` (`bulk-<hex>`), and `size`
the number of records the call wrote. They are written in one transaction (all or none).

The answer is `{batch, state, cause, note, by, via, ts, recorded: [{seq, record_seq, scope}], skipped: [{seq, reason}],
failed: [{seq, error}]}`. An item is **skipped**, not failed, when it is not an observation or a resolvable exception (the
single route's 404 reasons: a refused or monitoring-protection exception, an unknown seq) or when it is named twice. The
core does not look up each item's newest resolution (that would walk the chain inside the gate's lock): a repeated call
records again, which is harmless because the newest resolution wins; a caller that wants to skip unchanged rows (a portal UI
can) compares with the history it already read. `failed` is an
item whose record the vocabulary check refused after the call-level check passed; a store error rolls the whole call back
and is an error response. Tested: `TestBulkResolutionWritesOneRecordPerItem`.

### A gate exception is resolved the same way

The same route takes the seq of a gate `deploy.exception` (`GET /v1/exceptions` lists them): the Argo CD agent's
out-of-band report ("a hash no grant lists") has no change id, so no later clearance ever resolves it, and a report that is
false would print "none recorded" in the packet forever. Same caller (an admin, or a delegate naming one; anyone else is
403 `DG-RESOLUTION`), same body, same validation, same append-only `resolution` record naming the person, newest wins. Two
rules are specific to an exception:

- **Which kinds.** `out-of-band`, `drift`, `untraced-apply` and `digest-mismatch`: a change landed and a person can say
  what it was. `attempted-refused` (nothing landed) and `monitoring-protection` (a tier 3 operation on the controls
  themselves) are 404: a person does not wave those through, and the packet keeps showing them as they are.
- **Scope.** An exception carries no `scope`, so the resolution is written in the scope of its `destination`: the
  cluster, else the Terraform workspace as `backend/key#name` (the name the packet gives it). That is the scope
  `GET /v1/observations?scope=<cluster>&kind=resolution` lists it in. An exception that names neither is 404. A
  provider that writes a `resolution` through `POST /v1/records` about a `deploy.exception` seq is held to the same
  rule: the record's `scope` must be the exception's destination scope.

The packet's Exceptions row for that exception then shows the newest resolution (`resolution`, `cause`, `resolved_by`,
`resolution_seq`) instead of "none recorded", beside any break-glass window it was inside. Tested:
`TestAPersonResolvesAGateException`, `TestAPersonsResolutionOfAGateExceptionIsTheRowsResolution`.

For example, to ratify a false out-of-band report (seq 9723 on the prod cluster):

```
curl -sS -X POST "$CLEARANCE_CORE/v1/observations/9723/resolution" \
  -H "Authorization: Bearer $PERSON_TOKEN" -H "Content-Type: application/json" \
  -d '{"state": "ratified", "note": "false out-of-band report: the hash is listed by the grant"}'
```
