---
summary: "The contract between a gateway and Clearance's runtime decision route: what the gateway sends, what it gets back, and the record written."
brief: >-
  Clearance decides and records; the gateway in front of an agent asks and enforces. The route is POST
  /access/v1/evaluation, an AuthZEN 1.0 access evaluation decoded strictly. Any gateway registered as a provider
  that sends the native profile is answered the same way. The core holds no session, so each request carries
  everything the decision reads: the subject principal's identity, kind and tier ceiling, the action and its resource, and the
  session state the budget rules need. The decision service applies tiers, tripwires, path and field scope,
  narrow-only limits and CEL policy rules, and anything that fails to evaluate denies. A denial names a rule and
  a hint. Every decision is one evidence record, except a model call to a deployment with no model routes. A proposal section covers gateways that hold no session state.
audience: [evaluate, author]
depth: 3
component: agent-path
---

# The agent path: what a gateway sends and what it gets back

The five-minute version is [the agent path](start/the-agent-path.md); this page is the full contract.

<figure class="clr-diagram" markdown>
![The agent path: a gateway asks, Clearance decides and records, the gateway enforces](visuals/agent-path.svg)
<figcaption>The agent path. Clearance is not the gateway: it answers and records, and the gateway enforces.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
The gateway sends POST /access/v1/evaluation with its bearer token. The core checks the token and that the caller is a registered provider, decides, and records the decision before it answers (a model call to a deployment with no model routes is denied first, and not recorded); if it cannot record, it answers 503 and nothing is decided. An allow returns decision true with a decision_id and the spend to apply; a deny returns false with a stable rule id, a message and a hint. The gateway enforces the answer: only on decision true does it run the call, and then it reports the outcome.
</details>
</figure>

Clearance decides and records; the gateway in front of an agent asks and enforces. This page is the contract between
the two for the runtime: one HTTP route, the decision service behind it, and the record it writes. Any gateway that is
registered as a [provider](provider-protocol.md) and sends the request below is answered the same way. Autopilot,
the platform family's gateway, is one such caller and the one this profile was built for; nothing in the decision
requires it.

The route is `POST /access/v1/evaluation`; the contract is
[`contract/clearance-core.json`](https://github.com/jfillman/clearance/blob/main/contract/clearance-core.json)
(`DecideEvaluationRequest` and `EvaluationResult`). The core's other routes are in [core.md](core/binary-api.md#the-api).

## What works today: the native profile

The native profile is built for a gateway that keeps session state and sends it. The core holds no session: each
request carries everything its decision reads.

### What the gateway sends

An [AuthZEN 1.0](https://openid.net/specs/authorization-api-1_0.html) access evaluation, decoded strictly (an unknown
field, a wrong type or trailing data is a `400`):

| Field | Meaning |
|---|---|
| `subject` | `type: principal`, an `id`, and `properties.kind` (`user` or `workload`) `properties.tier_ceiling` (0 to 3) and, optional, `properties.acting_as`: who the caller acts as in the session (a run acts as its session's principal). The session-principal checks (for example `M002` on a model call) compare the session's principal with `acting_as`, or with the subject's `id` when `acting_as` is empty. |
| `action.name` | One of `tool.call`, `session.spawn`, `session.open`, `model.call`. |
| `resource` | `type` and `id`: a `tool` for `tool.call` and `session.spawn` (the spawn is the `run.spawn` tool), a `model` for `model.call`, an `agent` for `session.open`. |
| `action.properties` | `args` (the tool's arguments, a JSON object), `est_tokens` (required for `model.call`), `limits`, `task_id`, `trigger`, and for a person's run `run` and `via`. |
| `context` | `now` (required), the session's state (`session`, `live`), the agent's definition (`agent`), the path and field `scope`, the model routes, a `hold`, and `new_session_id` for a spawn. |

Choose `task_id` and the session ids at random, with at least 128 bits from a cryptographically secure random number
generator (for example 32 hex characters). A gateway that reads its evidence back with the
[session-reader role](clearance-api/design.md#the-session-reader-role-gw-6) owns a task per caller: its (`caller.principal`,
`task_id`) pair. With no `task_id` the core uses `t-<session id>`, only as unguessable as the session id sent.

A request is at most 8 MiB, and `context.now` must be within the core's clock skew limit (5 minutes by default) of the
core's own clock; the record's timestamp is that `now`.

Each identifier has a cap, counted in bytes of UTF-8. A longer one is refused, never shortened, and nothing is recorded:
the `400` names the field and its length.

| Identifier | At most |
|---|---|
| `resource.id`, and an agent's name in `context` | 512 bytes |
| `subject.id`, and a principal or service account in `context`, `context.hold.by` included | 2048 bytes |
| `context.hold.reason` | 4096 bytes |
| a session or task id: `task_id`, `session_id`, `new_session_id`, and the ids in `context.session` and `context.live` | 256 bytes |

A `session.open` with no `task_id` gets one made from the new session's id (`t-` in place of a leading `s-`), and that
one is held to 256 bytes too. The caps hold on every request, so later calls of a session that is already open with a
longer id are refused as well: open a new session with a shorter one.

A decision's message can quote the request. One over 8192 bytes of UTF-8 is cut on a character boundary and says so at
its end, in the answer and in the record. A change refusal's message is cut the same way.

The caller authenticates with a bearer token the core's authenticator accepts, and must match a registered provider's
`principals`. A token that is missing or refused is a `401`, a caller no provider matches is a `403`, and a
`Clearance-Provider` version the core does not accept is a `412`. Provider registration is in
[core.md](core/binary-api.md#registered-providers-clearance_providers).

### What it gets back

HTTP `200` with an `EvaluationResult`:

- `decision`: `true` (allow) or `false` (deny). The gateway enforces it; the core does not.
- `context`: `message`, the `tier` the call was given, the `policy` that decided (the core's version and each loaded
  [policy bundle](core/decisions-and-auth.md#policy-bundles)), the session's `spend`, and on a deny the stable `rule` id, a `hint` for the
  fix and any `problems` found in the arguments. An agent can correct itself against these.
- `decision_id` and `record` (`seq` and `hash`): the decision's place in the evidence chain. `decision_id` is `null`
  for a decision that is not recorded (a model call to a deployment with no model routes).

A request the core cannot decode, or that fails its checks, is a `400` and is not a decision. If the decision cannot be
written to the chain the answer is a `503` and nothing was decided: an unrecorded decision is no decision, so the
gateway must treat an unreachable or refusing core as a deny ([ADR 0006](adr/0006-the-gate-fails-closed.md)). The
client libraries report it as `ErrCoreUnavailable` for that purpose.

### What is recorded

Each recorded decision is one hash-chained record in the `clearance.evidence/v1` shape ([evidence.md](evidence.md)):
the principal, the agent and task, the session and its parent, the tool, the tier, `allow` or `deny`, the rule, and a
SHA-256 of the arguments. The arguments themselves are never stored. The `caller` (the registered provider and the
principal it authenticated as) and the `policy` are added by the core and are verified; the core seals the record, so
the gateway cannot write a decision for itself.

What happened afterwards is the gateway's to report: `POST /v1/decisions/{id}/outcome`, once, and only by the provider
that asked. The outcome is a separate record linked to the decision; what the provider reports in it is claimed, not
verified ([core.md](core/binary-api.md#decisions-outcomes-and-records)).

### What the gateway still owns

Because the core holds no session, the gateway owns everything that needs one: opening and closing sessions, counting
what each has used and reserved, the run tree, dispatching the tool, proxying the model, asking a person, and
enforcing the answer. The budget and limit rules read the state the gateway sends, so they are as accurate as that
state.

## Proposal: gateways that hold no session state

!!! warning "Proposal"
    Nothing in this section is built. It describes gateways that hold no session state and
    [ADR 0009](adr/0009-foreign-enforcement-points.md) (accepted, implementation pending), and stays marked Proposal
    until it ships.

A standard gateway or proxy does not keep session state for the core, and cannot wait for a person to approve a call.
The native profile's strict request and its `400` on a malformed body do not suit it. ADR 0009 proposes a second
profile on the same decision function:

- A provider registration selects it, and the same decision code, tiers, tripwires, path and field scope, policy rules
  and bundles apply.
- The subject is a plain AuthZEN subject naming the agent; the core resolves its kind and tier from the agent's
  loaded definition and takes the clock from itself. An agent it has no definition for is denied.
- Rules that read session state are recorded as skipped, with the reason `foreign-profile`.
- A call that would need a person is a recorded deny, `approval-required`.
- Every refusal is HTTP `200` with `decision: false` and the rule, so the gateway renders a deny and not a
  failure of the decision service.
- The record says the outcome was not observed, since the gateway sees only the request.

A gateway adapter for Envoy's `ext_authz` and discovery metadata are part of the same proposal. Until they ship, a
gateway uses the native profile above.
