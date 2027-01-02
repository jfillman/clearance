---
summary: "The foreign profile: how a gateway with no session asks the core for a decision with a plain AuthZEN request."
brief: >-
  Beta. A gateway that keeps no session state, and cannot hold a call open for a person, asks POST
  /access/v1/evaluation with a plain AuthZEN request. The page says how the request is read, how the agent is
  resolved, which rules are skipped, that the answer always decides, what is recorded, discovery and authentication.
audience: [author, operate]
depth: 3
component: core
---

# The Go core: the foreign profile

Part of the core's [API](binary-api.md#the-api).

## The foreign profile {#the-foreign-profile-gw-2}

Beta; [ADR 0009](../adr/0009-foreign-enforcement-points.md) is the design. A gateway that keeps no session state, and
cannot hold a call open for a person (an Envoy ext\_authz adapter, an AuthZEN 1.0 policy enforcement point), asks
`POST /access/v1/evaluation` with a plain AuthZEN request. The provider is registered with `"profile": "foreign"` and
`subjects`; the decision function is the one the native profile uses.

```json
{"subject": {"type": "identity", "id": "spiffe://example.org/ns/agents/sa/bot"},
 "action": {"name": "tools/call", "properties": {"args": {"query": "up"}, "args_truncated": false}},
 "resource": {"type": "tool", "id": "catalog.read"},
 "context": {"agent": "anything the gateway maps"}}
```

- **[The request](https://github.com/jfillman/clearance/blob/main/contract/clearance-core.json)** is [read leniently](../consumers.md#the-evaluation-requests-two-shapes-gw-8): `subject.type` is any string and is not used, a field the core does not know is
  ignored, there is no `context.now`. `subject.id` (at most 2048 bytes), `resource.id` (at most 512 bytes) and `action.name` are required. `action.name` is
  `tools/call` (the MCP form) or `tool.call`; the tool is `resource.id`. The call's arguments, a JSON object, are
  `action.properties.args` or, for a gateway whose mapping puts them there, `context.args`; `args_truncated: true`
  (same two places) says only part was sent.
- **MCP protocol methods.** A gateway also asks about the calls that are not a tool's: the core decides a fixed,
  closed list of MCP protocol methods as tier 0 and allows them: `initialize`, `ping`, `tools/list` and any
  `notifications/*` method (the suffix is one or more `/`-separated segments of letters, digits, `_` and `-`). For these `resource` is optional (the record's `tool` is the method) and the agent's `tools`
  list need not name them. Each is resolved to its agent, decided by the same rules and recorded like any other
  foreign decision (`profile: foreign`, the skipped rules, `outcome_state: not-observed`), so a gateway that asks about
  every call it forwards leaves a record of the whole conversation, not only its tool calls. Why: a stateless gateway
  cannot answer the handshake itself without bypassing the core, and refusing it would stop an MCP client from ever
  reaching `tools/call`. Tripwires, bundle rules and the unknown-agent refusal still apply, so an operator can deny one (name the method as a
  tripwire). The list is a constant in the core that follows the handshake-era MCP specification revisions 2025-06-18 and 2025-11-25; it is not
  configurable and the core does not add to it per deployment. Any other method (`resources/read`, `prompts/get`, an unknown one) is refused
  `unsupported-action`. The ext\_authz adapter passes nothing through on its own: every method goes to the core.
- **The agent.** `subject.id` is the agent's identity as the gateway verified it, and the record says the gateway
  asserted it (`principal` is claimed; the verified `caller` names the gateway). It must match one of the provider's
  `subjects` globs, and a SPIFFE ID's trust domain must be the one that glob names (`subject-not-permitted` otherwise, so
  `spiffe://other.example/ns/a/sa/b` never resolves to the local `a/b`). The core resolves it to a loaded agent definition: a SPIFFE ID `spiffe://<trust-domain>/ns/<ns>/sa/<sa>`
  to the definition whose `identity.serviceAccount` is `<ns>/<sa>`, and any other identity to the definition whose
  `identity.subjects` (a new optional list of exact strings in the agent-definition schema) lists it.
  No definition, or two, is a deny (`unknown-agent`, `ambiguous-agent`). The agent's kind, tier ceiling, tools, repository
  and path scope and profile sections come from the definition; the clock is the core's.
- **What is not evaluated.** The rules that read a gateway's session are skipped, in that they cannot fire: they run
  against a synthetic session the core builds for the call, with unreachable budgets. They are `R001` (whose session it is: the
  decision's session is made for the call, so the check would always pass), `R004` (session expiry), `R005`
  (breaker), `R009` (tool-call budget), `R010` (GitHub budget) and `R011` (pull-request budget). The record lists each
  in `skipped_rules` with the reason `foreign-profile`. Tiers, tripwires, tool grants, path, repository, service and
  field scope, policy bundles and their documents apply as for any call. A bundle's own rule that reads session state
  reads that synthetic session (the definition's tier ceiling, tools, models, network and compute; budgets unreachable).
- **A call that needs a person is refused**, as `approval-required`: a gateway that cannot wait cannot hold the call.
  `approval-required` is returned only for tools that wait on a person; today that is `human.request`, and the core
  escalates no other tool call to a person, so a gateway should not expect it anywhere else.
- **A truncated body.** When `args_truncated` is true and the tool depends on its arguments (it has required arguments,
  reads a repository, writes files or targets an environment), or when any loaded policy bundle has `arg_checks`, `vars` or an `app` expression (they read `args`, and
  which tools they apply to cannot be told from the tool alone, so it fails closed), the decision is a deny, `args-truncated`. The record's
  `args_complete` says `false` either way. `clearance-extauthz` never sends a truncated `tools/call`: it maps a
  cut MCP body to action `unknown`, which is refused, because the part after the cut could name another tool.
- **The answer always decides.** Once the caller is authenticated, every refusal is HTTP 200 with
  `{"decision": false, "context": {"reason": "...", "rule": "...", "message": "...", "hint": "..."}}`, including a request
  the core cannot parse (`unparsable-request`; or an identifier over its cap: `message` gives the field and length). The `reason` is one of `unparsable-request`, `unsupported-action`,
  `subject-not-permitted`, `unknown-agent`, `ambiguous-agent`, `args-truncated`, `approval-required`, `not-recorded` (the
  decision could not be recorded, so it is a deny), or the name of the rule that refused (`tool-not-permitted`,
  `above-ceiling`, ...), which also gives `rule` (`R006`). An authentication failure stays 401 or 403: it is not a
  decision, and the gateway's own fail-closed setting applies. So does a declared `Content-Length` over the 8 MiB cap:
  it is a 413 before authentication and records nothing. One over it with no declared length is a recorded
  `unparsable-request` deny. [The route's row](binary-api.md#the-api) lists every status that is not a decision. The answer carries `decision_id` and `record` as the
  native one does; `context.spend` is empty.
- **The record** is the native decision record plus `profile: foreign`, `skipped_rules`, `reason` (refusals only),
  `args_complete` (claimed: the gateway's statement), `gateway_claimed` (claimed: `context.gateway`, the calling gateway's identity as it says it, when the request has one; no rule reads it), `outcome_state: not-observed` (the gateway sees only the request)
  and no session or task. Every refusal is recorded, an unknown agent and an unparsable request included
  (`tool: foreign.unparsable`). The new fields are evidence-schema revision 12
  ([evidence.md](../evidence/fields-by-revision.md#the-foreign-profile-fields-revision-12-gw-2-oc-1)).
- **Discovery.** `GET /.well-known/authzen-configuration` needs no authentication and answers
  `{"policy_decision_point": "<url>", "access_evaluation_endpoint": "<url>/access/v1/evaluation"}` with `<url>` the
  `CLEARANCE_AUTHZEN_PUBLIC_URL` (chart `core.authzen.publicURL`): an `https` base URL with no path, query or credentials; a
  value that is not one stops the core starting. Unset, the route is 404. Nothing is taken from the request (no `Host`, no
  `X-Forwarded-Proto`).
- **Operator note: the records rate.** An unparsable foreign request is recorded (a native one is a 400 with no record), so
  a gateway adds records at the rate it sends requests. The body is capped (8 MiB) and the caller is
  registered, but this route has no per-provider limit yet.
- **Authentication.** A foreign gateway authenticates as any provider does, with a workload token the core accepts, or,
  when `CLEARANCE_CLIENT_CA_FILE` is set, with a client certificate on the https listener whose URI SAN matches the
  provider's `principals` ([tls.md](../tls.md#client-certificates); beta). The Envoy adapter authenticates with its
  workload token for you ([the ext\_authz adapter](extauthz.md)).
