---
summary: "The older design of the read API as built in Python: endpoints, person controls, definition review and who sees what."
brief: >-
  The design of clearance-api as built in Python (v0.13.0 to v0.25.0), kept for the record: why, the shape, the
  endpoint list, person controls and definition review that are gateway routes, definitions from the cluster, the
  deployment gate routes, who sees what, the contract, deployment shape, phases and what was decided, with a note on
  reading a heap profile.
audience: [operate, author]
depth: 3
component: api-cli-web
---

# clearance-api: the design as built in Python

## Why

Clearance today serves agents (MCP at `/mcp`) and two narrow routes (`POST /v1/provenance` for the agent gates,
`/v1/human/*` for the human inbox). A portal needs far more: sessions and runs, budgets, the evidence chain, receipts,
agent definitions, the inbox as a feed. Serving those reads from the gateway is wrong for two reasons:

1. **The gateway is single-writer.** Every gateway operation holds one lock (`SerializedGateway.lock`), and only
   one process may hold Postgres's writer lock (`pg.LOCK_KEY`). Reads from a busy portal page would queue behind
   agents' tool calls, and the gateway cannot scale out.
2. **The people API has no feed.** A portal's notification poller asks once per catalog user per minute because there
   is no "what's new for anyone I can notify" call.

## Shape

- **Same package, separate process.** `clearance api` (a new entry point; Autopilot's gateway also starts it as `autopilot-gateway api`)
  serves HTTP only: no MCP, no tool handlers, no run backend, no model proxy.
- **Its own Deployment**, `clearance-api`, two or more replicas, behind its own Service and route
  (`clearance-api.<domain>`).
- **Read-only Postgres.** A CloudNativePG managed role `clearance_reader` with `SELECT` on the `clearance_*`
  tables and nothing else, via its own Secret. The API never takes the writer lock, never migrates, never
  writes. A gateway down (or restarting) does not take the API down.
- **Committed state only.** It reads what the gateway has committed (each gateway operation commits its evidence
  and sessions together), so it can lag the gateway by one in-flight operation, never show a half-written one.
- **Writes stay on the gateway.** Answering a human request (`POST /v1/human/requests/{id}/answer`) and any future
  operator write (close a session, trip or reset a breaker) go to the single writer, so the evidence chain has one
  author. The API documents the gateway URL for them.
- **Agent definitions** come from the same definitions directory the gateway loads (`CLEARANCE_AGENTS_DIR`, the
  same image), not from the database.

## Endpoints (v1, GET only)

All list endpoints are cursor-paginated (`limit`, max 200; `after`), newest first unless noted.

| Endpoint | Returns |
|---|---|
| `GET /v1/agents`, `/v1/agents/{name}` | definitions: `description` (one line, what it is for), `runsIn` (`cluster`: a runtime image runs it as an AgentRun; `client`: no image, a person's MCP client is the loop and Clearance enforces the envelope), kind, identity, owner, tier ceiling, tools, repos/apps scope, limits, triggers (never instructions' full text by default; `?full=1` for auditors) |
| `GET /v1/sessions` | sessions: `agent`, `principal`, `task`, `state` (`live`, `recent`, `closed`, `expired`), `since` filters; each with limits, budget used, breaker, run, parent, expiry |
| `GET /v1/sessions/{id}` | one session, with its children; `input` (v0.25.0: what an in-cluster run was asked, `{prompt, started_by}`) and `outcome` once it ended: `{status, finished_at, turns, tool_calls, not_ok, reason, result, via}`, where status is the runtime's `done`, `budget`, `expired` or `error`, or `no-result` (the run ended without handing one back; `run_phase` says how) or `expired` (the deadline came first), and `result` is the kept answer's `{bytes, sha256, truncated, expires_at}` |
| `GET /v1/sessions/{id}/result` (v0.25.0) | a finished in-cluster run's answer, kept **30 days**: `{status, final_text (at most 16 KiB, `truncated` if cut), turns, tool_calls: [{tool, ok, rule}], reason, written_at, expires_at}`; 404 before the run finishes, when it kept none, or after it expired. Scoped like the session |
| `GET /v1/tasks/{task_id}` | the run tree: every session in the task, parent links, totals |
| `GET /v1/evidence` | records filtered by `task`, `session`, `agent`, `tool`, `principal`, `decision`, `rule`, `app`, `since`, `until`; cursor is `seq` |
| `GET /v1/evidence/{seq}` | one record, with its hash and assurance state; every served record is in the clearance.evidence/v1 shape, a v0-draft row with the `provider` and `subject` the api derived named in `projected` ([evidence.md](../evidence.md)) |
| `GET /v1/evidence/verify` | the chain checked from genesis (or `from`/`to`): `ok`, `count`, `head`, first bad `seq` |
| `GET /v1/evidence/counts` | records you may see counted by `by` (rule, tool, agent, app, decision, coverage), same filters as the list but `business`: the 7-day hits on the Policy page. `by=cost` sums what runs cost instead, `per` task tree (default), session, agent or principal ([cost counts](reference.md#cost-counts-bycost)) |
| `GET /v1/policy` | the policy in force: deny rules in evaluation order (id, name, CEL, message, hint, and the bundle it came from as `pack`), the tool registry with tiers, `core` plus the loaded bundles as `packs` |
| `GET /v1/policy/explain` | "would this be allowed?": `agent`, `tool`, `args` (JSON); the real policy on a fresh session of that definition, the decision and every rule's verdict in order (the path). Records nothing, spends nothing |
| `GET /v1/receipts` | PR receipts (`repo`, `pr`): what Clearance's agents opened, the commit, the paths |
| `GET /v1/provenance` | the agent-gate verdicts recorded for a PR (`provenance.verify` records) |
| `GET /v1/human/requests` | the inbox: for a person, what they may answer (as today); for a `notifier`, every pending request with who may answer it (owner and group), `since` for "new since" |
| `GET /v1/events` | the trigger bridge's history (v0.15.0): every event it received, newest first, with what it did per agent (`launched`, `deduped`, `braked`, `refused`, `launch-failed`, with the session and run); filters `app`, `agent`, `source`, `key` (routing key), `subject` (the event's subject id, e.g. a PipelineRun name), `since`, `until`; cursor is `received_at`. Kept 30 days. The trigger dry run, an agent's trigger statistics and Tower's run marks read it |
| `GET /v1/contract` | the API contract (below) |
| `GET /healthz` | liveness; `GET /readyz` checks the database |

Later (phase 3): `GET /v1/stream`, server-sent events of new evidence records and inbox changes (the same shape as a CI API's event feed), so a portal stops polling. (`/v1/events` is the trigger bridge's history, above.)

Never returned: tool arguments (only their digest is stored), artifact contents, tokens, model prompts.

## Person controls: the write path (v0.17.0)

Decided 2026-10-31: people write through the **delegate model**, the same one the human inbox uses. A person
calls the gateway with their own sign-in, or a portal's backend calls as itself and names them in
the on-behalf-of header (`X-Clearance-On-Behalf-Of` by default). Clearance decides who may act: the agent's owner group (the definition's `owner`, resolved
by the catalog directory), a platform admin (`CLEARANCE_ADMINS`, principal globs), and for a session, the person whose
session it is. Every control is an evidence record naming the person and the delegate. These are gateway routes
(on the gateway's host), not clearance-api's: the read API never writes.

| Route | Does | Record |
|---|---|---|
| `POST /v1/sessions/{id}/freeze` `{reason}` | trips the session's breaker (and its children's): every further call is refused, the run stays for a person to read | `session.freeze` |
| `POST /v1/sessions/{id}/end` `{reason}` | closes the session and its children; the budget is settled; the run's pod ends with its AgentRun's TTL | `session.end` |
| `POST /v1/agents/{name}/hold` `{reason, hours}` | holds the agent's triggers: `open_triggered` refuses with **R024** until `until` (24 h by default, 336 at most; renewing replaces the hold) | `trigger.hold` |
| `POST /v1/agents/{name}/runs` `{input?}` (v0.23.0) | starts an in-cluster run of a **task** agent with a runtime image, as the person: a session opened in their name, then the AgentRun with `input` (at most 2000 characters) as its task. The agent's owner group or a platform admin; **R001** for an agent that runs in the client or is not a task agent, **R024** while held. 201 `{agent, session, task_id, run, by, via}` | `session.open`, `run.launch` |
| `DELETE /v1/agents/{name}/hold` | lifts a hold early | `trigger.release` |

A hold is an emergency brake, not a policy: anything meant to last ("turn this agent off", "weekdays only") is a
definition PR. `GET /v1/agents` and `/v1/agents/{name}` carry the active hold as `hold` (`by`, `via`, `reason`,
`since`, `until`), or `null`. Refusals carry a `rule` (`CT-FORBIDDEN` 403, `CT-UNKNOWN` 404, `CT-CLOSED` /
`CT-TRIPPED` 409, `CT-REASON` / `CT-HOURS` 400, `CT-NOHOLD` 404, `CT-OFF` 404 when the deployment keeps no holds).

Not yet: replay a past event, launch a run by hand, open the definition PRs (A3).

## Definitions from the cluster (v0.18.0)

Autopilot M4: an agent definition no longer has to ship in the gateway's image. An **`Agent` XR** (airframe
`xrds/agent.yaml`, in the app's `tenants/<app>/xr-requests/`) pins one commit of a definition file in the app's own
repository (`agents/<name>.yaml`). The gateway's loader (autopilot `agent_xrs.py`) lists the XRs, fetches each pinned
file through the agents' GitHub App (the broker allows an onboarded app's own repositories only), and hands the
documents to `definitions.py`, which decides whether a pin becomes a definition:

- the file passes the schema, its `name` is the XR's name, its `owner` is the XR's `spec.owner`, and a workload identity
  is `autopilot-runs/<name>`;
- the name is not a bundled platform definition's (the image's `agents/` keep their names; a pin can never replace one);
- one name, one pin (two XRs naming the same agent load neither).

The live set is `definitions.Definitions`, the Mapping the gateway and this API hold: bundled first, cluster second.
Every change is evidence, once per change and never per poll: `definition.load` (a new or re-pinned definition, result
`loaded <repo>@<commit> <path>` or `re-pinned …`), `definition.unload` (a pin removed), `definition.reject` (decision
`deny`, rule `DF-PIN`, the reason as result). The principal is `pin:<namespace>/<name>`. The gateway persists the set
(`clearance_definitions`) and this API refreshes from it, so it never fetches anything.

A running session resolves its definition by name on every call, so a re-pin to a **tighter** definition applies to
runs in flight (lowering authority is immediate); raising it is the reviewed pin.

`GET /v1/agents` carries, per agent, `source`: `{kind: bundled}` or `{kind: cluster, repo, path, commit, namespace, xr,
loaded_at, pin}`; and a top-level `rejected`: the pins Clearance could not load, each with `name`, `source` and
`reason`, so the team sees why. `GET /v1/agents/{name}` carries `source` too. Whether a pin loaded is **this** record,
never the XR's status: Clearance writes no XR status (its one Kubernetes write stays AgentRun).

## The deployment gate (v0.19.0)

The second boundary ([gate.md](../gate.md)). Writes are gateway routes: `POST /v1/clearances` registers or re-evaluates a
change (a **verifier's** token, like `/v1/provenance`: the `clearance-gate-` check), `POST /v1/clearances/{id}/clear`
and `POST /v1/clearances/{id}/deny` `{reason}` are people's, through the delegate model. Refusals carry `DG-*` rules
(`DG-PROPOSER` 403, `DG-TWICE` 409, `DG-FILLED` 409, `DG-FORBIDDEN` 403, `DG-STATE` 409, `DG-REASON` 400,
`DG-APPROVER-AUTOMATION` 403 and `DG-APPROVER-SAME` 409 (the approver is automation, or the same subject as another approval: [gate.md](../gate/people.md#tier-3-approvers-are-people-c-14-built)), `DG-UNKNOWN` 404, `DG-OFF` 404; `DG-POLICY` and `DG-PROVENANCE` deny the change by policy).

A verifier that registers `proposerKind: unknown` may say why with `provenanceReason` (optional, sent only with
`unknown`): `unvouched-commits` (the change also carries commits no merged pull request contains, listed in
`unvouchedCommits`, 1 to 250 distinct 40-hex commits) holds it at tier 3 for one owner-group and one outside-group
person; `unrecorded-agent` (it looks like an agent's and Clearance has no record of an agent opening it), or no reason,
denies it with `DG-PROVENANCE`. Anything else about the two fields is a 400. [gate.md](../gate/people.md#unvouched-commits-built)
has the rules and the threat reasoning; `schemas/change-request.schema.json` has the shape.

Reads here: `GET /v1/clearances` (filters `app`, `env`, `state` holding|cleared|denied|expired|superseded, `repo`, `pr`,
`tier`, `since`; cursor `<updated_at>,<id>`: the list's order is updated_at then id, so changes that share a second are all paged through; a bare `updated_at` cursor from an older client still means strictly older), `GET /v1/clearances/counts?by=state|tier|app|env|cleared_by`,
`GET /v1/clearances/{id}` (objects, paths, every reason, requirement, approvals, checks), `GET /v1/clearance-policy`
(the baseline a repo's `clearance.yaml` may only tighten). A person sees changes on apps they own and changes whose
owner group or outside group is one of theirs: the people who may clear them. Every step is evidence in the
`deployment` boundary (`deploy.request`, `deploy.clear`, `deploy.deny`, `deploy.expire`, and `deploy.answer` when
the GitHub App's answer reached a waiting GitHub Actions deployment), listed by the evidence routes like any other
record. Since v0.23.0 a GitHub Actions workflow may register too, with its own OIDC ID token (principal `github:<sub>`,
listed in the verifiers), for its own repository only: any other repo is refused with `DG-REPO` (403); `clearance
register` builds the body ([provenance-app.md](../provenance-app.md) phase 2b). Since v0.22.0 a change carries `deployments`, the GitHub Actions deployments waiting on it (run, environment,
answer, delivered; [provenance-app.md](../provenance-app.md) phase 2a), and may have `pr: 0`, a pushed commit with no PR.

## Reviewing a definition, and its release (v0.20.0)

`review.py`, for the agent release flow (decided 2026-10-31): a definition is reviewed YAML in a repo, a pin makes
one commit live, and a CI check asks Clearance two questions on the gateway's `POST /v1/definitions/review`
`{doc, old?, name?, owner?, path?}` (a verifier's token, a person's, or a delegate naming one; stateless, nothing
recorded):

- **validate**: would Clearance load it, and could its agent use what it lists? `DF-SCHEMA`, `DF-NAME` (file and pin
  name), `DF-OWNER`, `DF-IDENTITY` (`autopilot-runs/<name>`), `DF-TOOL` (unregistered), `DF-TRIPWIRE`, `DF-CEILING`
  (a tool above the ceiling: R007 would deny every call), `DF-REPOS` (a repo tool with no allowlist: R014), `DF-MODEL`
  (not a route of this deployment), `DF-IMAGE` (not pinned by digest, or outside the deployment's `runtime_images`
  globs).
- **classify** `old` to `doc`: tier **0** no change in authority (instructions, framework label); **1** narrows only
  (fewer tools, lower ceiling, smaller limits, fewer repos, apps, models or triggers, smaller network or compute, the
  agent removed); **2** spends more or runs more (larger limits, a new trigger or higher cap, a new model, first model
  or runtime image, larger compute, a new read tool); **3** touches more (a higher ceiling, a new writing tool, a new repo, app
  or API, wider network, fewer denied paths, sidecars, a different identity or owner, a new agent with a writing
  tool). Each reason names the field and the change. Triggers are compared whole, as canonical JSON: for the types
  Clearance knows (`manual`, `interval`, `alert` and `event`), every field but `maxPerHour`, whose own rule is that a
  higher cap, or none, is tier **2** and a lower one tier **1**. Their reasons show the fields as short text, or the
  trigger's JSON where an added and a removed one would read the same. A trigger of a type Clearance does not know (any
  other) is unread, so no change to it can be called narrower: adding one or changing any of its fields, a lower
  `maxPerHour` included, is tier **2**, reported as the old trigger removed and the new one added; removing one is
  tier **1**. The order of the list does not matter; a repeated trigger counts as one more.

  The order of `models` matters for the first one only, since a launcher runs the agent on the first model its definition
  lists. When the first model changes, the review adds a tier **2** reason that names both: `profile.models`: "first model changed from
  `<old>` to `<new>`". This holds for a reorder, for a model added in front, and for the first model removed so that the
  next one takes its place. Reordering the rest is no change, and removing a model that is not the first stays tier
  **1**. Removing every model is tier 1 too: the agent can then call none.

  A profile section Clearance does not read (any key the agent-definition schema does not name) is compared whole too:
  adding, changing or removing one is tier **2**, with a reason such as `profile.<section>`: "changed; Clearance does
  not read this section". Removing one is tier 2 too, since the section may have been a restriction. Sections are
  compared as canonical JSON, so the order of keys is not a change. For a section a policy bundle names in
  [`profile_sections`](../core/decisions-and-auth.md#policy-bundles), the `apps` list is read: a new app is tier **3**, and one fewer is
  tier **1** while the list still names an app. Removing the section, emptying the list or dropping the `apps` key is
  tier **2**, and so is a change between a missing `apps` and an empty one, since the bundle may read any of them as no
  limit. A change to any other field of the section is tier **2**; an `apps` that is not a list of strings is such a
  field.

Answer: `{ok, problems: [{rule, path, message, hint}], tier, changes: [{field, change, tier}]}` (no tier when not ok).

**The runtime catalog** (`runtimes.py`): the deployment hands Clearance the agent images it offers, each `{name, image (by
digest), kind runtime|base, framework, summary, status available|planned}`. An available `runtime` image is allowed
for `runtime.image` (beside the deployment's extra globs, for images built for an agent's own repo); a `base` image is a
FROM image for code agents, never run as is. clearance-api lists it at `GET /v1/runtimes` for the New agent picker,
with `custom_images` (v0.25.0): the globs an image built for an agent's own repo must match (empty = catalog runtimes only).

The release is a deployment-gate change: `POST /v1/clearances` with `definition: {name, path, old, new}` (the pin PR's
check). One pull request releases one agent to an environment: a second agent from the same commit is refused (`DG-CHANGE-MISMATCH`). Its tier comes from `classify`; a new document with problems is denied (`DG-DEFINITION`); tiers 0 and 1 clear
by policy, 2 and 3 wait for the owner group (and an outside group), on the same Clearances page and records.

## Who sees what

Callers authenticate exactly as at the gateway: service-account tokens (TokenReview), people's OIDC ID tokens, and
foreign workloads by public issuer. Roles are principal globs in config:

| Role | Config | May |
|---|---|---|
| person | any authenticated `user:*` | their own sessions and evidence; sessions and evidence of agents whose `owner` group they are in (the deployment's Directory, as the inbox uses); evidence records that target an app they own (below); the inbox as today |
| `delegate` | `CLEARANCE_DELEGATES` (a portal's backend) | everything a person may, for the person named in the on-behalf-of header (`X-Clearance-On-Behalf-Of` by default) |
| `notifier` | `CLEARANCE_API_NOTIFIERS` (clearance-slack) | every change of the gate as a list, the change counts and the stream's clearance events, whole scope; no change by id, no token, no evidence record |
| `auditor` | `CLEARANCE_API_AUDITORS` | every read, including definitions' full instructions and the chain check |
| `observer` | `CLEARANCE_API_OBSERVATION_READERS` (a machine poller) | `GET /v1/coverage`, `/v1/observations`, `/v1/observations/health`, `/v1/exceptions`, whole scope, redacted like a person; nothing else |
| `session-reader` | `CLEARANCE_API_SESSION_READERS` (a gateway) | `GET /v1/evidence`, `/v1/evidence/{seq}` and `/v1/evidence/counts` for the tasks it opened; nothing else ([below](#the-session-reader-role-gw-6)) |
| `record-reader` (beta) | `CLEARANCE_API_RECORD_READERS` (an exporter's service account) | every evidence record, by `GET /v1/stream?types=records`; nothing else ([its page](../clearance-api/record-reader.md)) |
| `feed` | `CLEARANCE_API_FEED_READERS` (a grant-sync agent) | its clusters' grant feed and the changes on them, with their tokens; nothing else |

A machine principal may hold more than one machine role (a portal's backend can be a `notifier` and an `observer`). Each
route takes the first role it admits, in the order `auditor`, `feed`, `notifier`, `observer`, `session-reader`, `record-reader`; a route that admits none
of them refuses the principal by its first (0.41.3). When the refused route is an observation read and the caller is
not a person, the 403 also names the list that admits it: `a notifier may not call getCoverage; a machine poller also
needs to be listed in CLEARANCE_API_OBSERVATION_READERS (chart: api.observationReaders)`. A person is never an
`observer`; listing one there changes nothing.

### Mirrored streams

`GET /v1/sync/streams/{id}` and its `/records`, `/evidence` and `/coverage` take no role from this table: the caller must be an admin, or be
named in that stream's `principals` or read-only `readers` ([sync.md](../sync/receivers.md#reading-a-stream)). A `readers` entry reads that
one stream and nothing else here, and a delegate acting for a listed person is `403`.

`/evidence` (search) and `/coverage` are **beta** ([sync/search.md](../sync/search.md)). Every other route
reads the core's own chain only: `GET /v1/evidence` has no `stream` parameter and answers `400` to one.

### The session-reader role {#the-session-reader-role-gw-6}

A gateway that opens sessions scores its own runs from `GET /v1/evidence?session=<id>`. Without this role a machine could
read evidence only as an auditor (every record) or as a delegate naming a person. `CLEARANCE_API_SESSION_READERS`
(chart: `api.sessionReaders`) lists principal globs, as `CLEARANCE_API_AUDITORS` does, and a principal that matches one
may read:

- **only its own records of the tasks its own principal opened.** Ownership is per caller: a task, for this role, is the
  pair of a verified `caller.principal`
  ([evidence.md](../evidence/fields-by-revision.md#the-caller-of-a-decision-revision-11-gw-6)), not the claimed `principal`, and a `task_id`.
  A record is visible when its own `caller.principal` is the reader's and a `session.open` record with that caller and
  that `task_id` exists. Every session spawned under the task is included, since a gateway spawns under its own caller.
  A task another gateway opened is not, even when the person it ran for (`principal`) is the same, and two gateways that
  use the same `task_id` have two separate tasks, whichever opened it first. A record of the task that another caller
  wrote, or that carries no `caller`, is not visible to this role.
  A `session.open` written through `POST /v1/records` carries the caller the core authenticated, so a gateway owns the
  tasks it opens by either path;
- **so choose task ids at random**: at least 128 bits from a cryptographically secure random number generator (for
  example 32 hex characters). Two sessions of one gateway that share an id are one task. When a `session.open` asks for
  no `task_id`, the core uses `t-<session id>` (a leading `s-` removed), which is only as unguessable as the session id
  the caller sent, so choose session ids the same way;
- **not a record with no `task_id`.** A refused `session.open` from an evaluation and a call made with no live session carry
  no `task_id`, so no task owns them and this role does not see them (an auditor does). A `session.open` a gateway writes
  through `POST /v1/records` with a `task_id` opens the task whatever its `decision`, for the gateway that wrote it. A
  record written before the core recorded `caller` has no owner either;
- **through three routes:** `listEvidence`, `getEvidence` (a record outside its tasks is a 404) and `countEvidence`
  (`by=cost` and `scope` are refused with a 403: they are the cost and the observation reads). Every other route, the
  change, person, cost and observation reads included, is a 403 for this role, and it may not name a person in the
  on-behalf-of header.

A principal that is also an `auditor` keeps the auditor's read. A person is never a session reader. A glob of `*`, or one
with no literal character (`?`, `[ab]`, `[]a-z]`), would admit every caller or nearly so, and the api refuses to start with it
(`api.sessionReaders` is refused at render too).

A record's visibility is decided by its session's owner and agent, so a person never sees another team's agents'
sessions through a filter.

**App owners see what agents did to their app** (decided 2026-10-30). A person who owns an app in the catalog (the
Component's `spec.owner`, directly or through a group) sees every evidence record whose target is that app: its
repos (`<app>`, `gitops-<app>`), its Argo CD Applications, its CI app. Records only, not the rest of the
session that made them, so another team's agent's work elsewhere stays theirs. The gateway records `app` on every
record whose call names an application (the pack's `app_of`: in a deployment that wires such tools, `glidepath.*`, `airframe.*` and
`xr.request` by their `app` argument, `repo.*` by the repo, `<app>` or `gitops-<app>`; `argo.*` names an Argo CD
Application, not an app, so none yet). Records are hashed into the chain, so older ones cannot be backfilled: app
visibility starts with the release that records `app` (v0.13.0); the owner and team rules cover the rest. A portal's per-app tabs can use it for an
"Agent activity" view (`GET /v1/evidence?app=<app>`). Reads are not themselves recorded as evidence (they change nothing); they are logged
and counted.

## The contract

`contract/clearance-api.json` is an **OpenAPI 3.1** document since C-10 (its `info.version` is the API revision, see the
[table of revisions](../consumers.md#version-policy)), generated from the Go route table and answer types
(`go generate ./internal/api`, `tools/contract -api`; `TestTheCommittedContractIsCurrent`
fails when it drifts, and checks that every route is in it with its roles and query parameters and that every
`$ref` resolves). The route table stays the source. Each operation carries `x-clearance-roles` (the roles that may
call it; a portal's backend forwards by method, path and these), its path and query parameters, the statuses it
answers with their schemas (`components.schemas`, reflected from the Go types), and `security: []` when no token is
asked. `/v1/stream` answers `text/event-stream` and is marked `x-clearance-stream: true`. `GET /v1/contract` serves
the same document with `x-clearance-core` and `x-clearance-gateway` when the deployment names them. The pre-C-10
shape (`api`, `version`, `notes`, `operations`, `responses`, `schemas`; v0.27.0 to v0.30.x) is gone: a reader of it
moves to `paths` (a Backstage backend may read both). `/v1` changes are additive only; a breaking change is `/v2`.

## Deployment shape

- `api.yaml`: the `clearance-api` Deployment (same image, `api` command, read-only root fs, no projected tokens
  except the catalog one for the Directory), Service, PodDisruptionBudget.
- `postgres.yaml`: the `clearance_reader` managed role and its Secret.
- NetworkPolicy: ingress to `clearance-api` from the Gateway namespace; egress to Postgres and the catalog.
- HTTPRoute `clearance-api.<domain>`. `clearance.<domain>/v1/human/` stays on the gateway for the answer POST.

## Phases

1. **Read API v1:** agents, sessions, tasks, evidence (with verify), the inbox feed, the contract; deployed;
   a portal's agent-requests poller switches to the feed (one call per minute, not one per user).
2. **A portal's Clearance plugin:** sessions and run trees, an evidence explorer, agent definitions, gate verdicts on
   a PR, on the API.
3. **Event history** (v0.15.0, done): `/v1/events`, what the trigger bridge received and did, kept 30 days; Gateway.record_event writes it from the bridge (autopilot event_bridge.py). Not evidence: not in the chain.
4. **Stream:** `/v1/stream` (SSE); a portal subscribes instead of polling.

## Decided (2026-10-30)

- **App-scoped visibility:** yes, at the record level: an app owner sees records that target their app, not
  whole sessions of agents scoped to it (Who sees what, above).
- **Read replica:** not in v1. The API reads the primary through its own DSN (`CLEARANCE_API_DSN`, the
  `clearance_reader` role) with guardrails: `statement_timeout` 5 s, a pool of 5 connections per replica, page size
  at most 200, and indexes for the hot filters (`session`, `task_id`, `tool`, `ts`, `app`). Moving to a
  replica is configuration: CloudNativePG publishes `<cluster>-ro`; add one instance and point the DSN at it.
  Trigger: API p95 over 300 ms, or the gateway's write latency rising while a portal is busy (both on Prometheus).


### Reading a heap profile

Turning pprof on needs a restart: set `CLEARANCE_API_PPROF_LISTEN=127.0.0.1:6060` (chart `api.pprofListen`) and let the pod roll. It listens on the pod's own loopback, so nothing off the pod can reach it except through the API server's port-forward (or a process in the pod's network namespace: anyone who may add an ephemeral container to the pod, `pods/ephemeralcontainers`, shares its loopback and can reach it without port-forward), which needs **`create` on `pods/portforward` in the namespace** (`clearance-system` in the lab). The handlers are built from `runtime/pprof` on their own mux; the api does not import `net/http/pprof`, so nothing is registered on `http.DefaultServeMux`, and a test fails if that changes.

```
kubectl -n clearance-system port-forward deploy/clearance-api 6060:6060
go tool pprof -sample_index=inuse_space http://127.0.0.1:6060/debug/pprof/heap     # what is live now
go tool pprof -sample_index=alloc_space http://127.0.0.1:6060/debug/pprof/allocs   # what was allocated since start
curl -s 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=1' | head -50           # goroutines that outlive requests
```

What it exposes, so you can decide who gets the permission:

- `heap` and `allocs`: function names, stack traces and byte counts. Not the memory contents.
- `goroutine?debug=2`: every goroutine's full stack **with the argument words of each frame**, which can include pointers and small values (request paths, token-sized strings are possible), and names the code paths in flight.
- `cmdline`: the process's arguments.
- `profile` (CPU) and `trace` run for up to 60 s and slow the process while they do.

Keep the output with the operators, and **turn the setting off and restart again afterwards**. Memory over time needs no port-forward: scrape `CLEARANCE_API_METRICS_LISTEN` (the Prometheus `ServiceMonitor` or `PodMonitor` belongs to the deployment's gitops, not this repo).
