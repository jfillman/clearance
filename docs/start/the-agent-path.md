---
summary: "A gateway asks Clearance before each agent call and enforces the answer; a deny carries a rule and hint, and an unreachable core means deny."
brief: >-
  Before a tool call, a model call, a session open or a spawn, the gateway sends POST /access/v1/evaluation, an
  AuthZEN request carrying everything the decision reads, because the core holds no session. The core checks
  the caller is a registered provider, decides, records the decision (a model call to a deployment with no model routes is the one exception), and answers. An allow carries the spend to
  apply; a deny carries a stable rule id, a message and a hint. If the decision cannot be recorded the answer is
  503 and nothing was decided, so the gateway must treat that as a deny. The gateway reports the outcome afterwards.
audience: [evaluate, author]
depth: 2
component: agent-path
---

# The agent path

<figure class="clr-diagram" markdown>
![The agent path: a gateway asks, Clearance decides and records, the gateway enforces](../visuals/agent-path.svg)
<figcaption>The agent path. Clearance is not the gateway: it answers and records, and the gateway enforces.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
The gateway sends the request with its bearer token. The core checks the token and that the caller is a registered provider, decides, and records before answering (except a model call to a deployment with no model routes, which is not recorded). An allow returns decision true with a decision_id and spend; a deny returns false with a rule and a hint. The gateway enforces: only on decision true does it run the call, and then it reports the outcome.
</details>
</figure>

## Ask for one decision

**What you do.** Save this request as `req.json`. Set `context.now` to the current UTC time and `session.expires_at` to 30 minutes later. Then
send it, with the token of a registered gateway in `TOKEN`.

```json
{"subject": {"type": "principal", "id": "user:alice", "properties": {"kind": "user", "tier_ceiling": 1}},
 "action": {"name": "tool.call", "properties": {"args": {"repo": "acme/app", "branch": "agent/s1", "title": "bump replicas",
   "files": [{"path": "charts/values.yaml", "content": "replicas: 2\n"}]}}},
 "resource": {"type": "tool", "id": "repo.pr.open"},
 "context": {"now": "2026-12-19T10:00:00Z",
  "scope": {"agent_kind": "task", "api_allow": [], "deny_paths": [".tekton/**"], "field_allow": [], "field_deny": [], "repos_allow": ["acme/*"]},
  "session": {"id": "s1", "principal": "user:alice", "agent": "demo", "task_id": "t1", "parent_id": null, "depth": 0,
   "closed": false, "tripped": false, "denials": 0, "expires_at": "2026-12-19T10:30:00Z",
   "limits": {"tier_ceiling": "T1", "ttl_minutes": 30, "tool_calls": 200, "github_calls": 300, "open_prs": 3,
    "model_tokens": 500000, "children": 2, "tools": ["repo.pr.open"], "models": [], "network": "clearance", "compute": "small"},
   "used": {"children": 0, "github_calls": 0, "model_tokens": 0, "open_prs": 0, "tool_calls": 0},
   "reserved": {"children": 0, "github_calls": 0, "model_tokens": 0, "open_prs": 0, "tool_calls": 0}}}}
```

```shell
curl -sS -X POST "$CLEARANCE_URL/access/v1/evaluation" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d @req.json
```

**What you should see.** The call is allowed. The answer also has a `decision_id` and a `record`.

```text
{"decision": true, "context": {"message": "allowed", "tier": 1, "spend": {...}}, ...}
```

**If you do not.** With `"decision": false`, read `rule` and `hint`: they say what to change. A `400` means that the request
has an error, or that `context.now` is more than 5 minutes off. A `403` means that no provider matches the token.

**Read more:** [the request and the answer, field by field](../agent-path.md)

## What it is

One HTTP route, `POST /access/v1/evaluation`, answers any gateway registered as a provider. The decision is a pure
function of the request and the loaded policy: tiers, tripwires, path and field scope, narrow-only limits and CEL
rules. Anything that fails to evaluate denies. Every decision is one evidence record, except a model call to a deployment with no model routes, which has a null
`decision_id` and is not recorded; arguments are stored only as a
SHA-256. The request carries the session, because the core holds none. With the tool missing from `session.limits.tools`,
the request above is denied with the rule `R006`.

## When you need it

When you build or run a gateway for AI agents and want its calls gated and recorded.

## Three things that go wrong

!!! warning "Caution: three things that go wrong"
    1. **Treating an unreachable core as a yes.** A `503`, a timeout or no answer means nothing was decided. The
       gateway must deny. The client libraries report `ErrCoreUnavailable` for this.
    2. **Retrying around a deny.** A deny is deliberate, and carries the rule: for example
       [R006](../e/R006.md) (tool not permitted) or [R009](../e/R009.md) (tool-call budget spent). An agent corrects
       itself from the hint. [R000](../e/R000.md) means the policy could not be evaluated and failed closed.
    3. **A request the core cannot read.** Decoding is strict: an unknown field, a wrong type, a body over 8 MiB or
       an [identifier over its cap](../agent-path.md) is a `400`, and `context.now` must be within 5 minutes of the core's clock. A caller no provider matches is a
       `403`; a `Clearance-Provider` version the core refuses is `412`.

## Go deeper

- [The contract in full, field by field](../agent-path.md), including the proposal for gateways with no session state
- [Registered providers and the provider protocol](../provider-protocol.md)
- [The Go core, its API](../core/binary-api.md#the-api) and [error codes R000 to R024](../e/index.md)
- [Quickstart: an agent tool call decided and recorded](../quickstart-agent.md), on kind with agentgateway
