---
summary: "Decision: a second, foreign request profile lets standard gateways, such as Envoy ext_authz and AuthZEN clients, ask the decision service without holding session state."
brief: >-
  The runtime decision route was built for a gateway that keeps and sends session state. A standard gateway
  cannot do that, cannot hold a call open for a person, and treats a non-200 from AuthZEN as a failure rather
  than a deny. The decision adds a foreign profile chosen at provider registration, with the same decision
  function. Authentication uses workload tokens or client certificates, never a static bearer token, and an
  ext_authz adapter is a separate image so the core takes no Envoy dependency. The agent is resolved to a loaded
  definition, session-state rules are skipped and recorded as such, a call needing a person is denied as
  approval-required, and every policy refusal is HTTP 200 with decision false; an authentication failure stays 401 or 403. Accepted; implementation pending.
audience: [author]
depth: 3
component: agent-path
---

# 0009. Foreign enforcement points

## Status

Accepted (implementation pending)

## Date

2026-12-18

## Context

The runtime decision service (`POST /access/v1/evaluation`, [core.md](../core.md)) has one request profile. It was
built for a gateway that keeps session state and sends it: `subject.type: principal` with `properties.kind` and
`properties.tier_ceiling`, `context.now`, and the session and run-tree state that budget rules read. The caller
authenticates as a registered provider with an audience-bound workload token, and a malformed request is a 400.

A standard gateway cannot meet that. An Envoy ext_authz client sends a `CheckRequest` (headers, path, an optional and
possibly truncated body) and expects `OK` or `PERMISSION_DENIED`. An AuthZEN 1.0 PEP sends a plain subject, action
and resource, finds the PDP through `/.well-known/authzen-configuration`, authenticates with a client certificate or
static headers, and treats any non-200 as a PDP failure, not a deny. Neither holds session state for Clearance, and
neither can hold a call open while a person approves it. [federate-traefik-hub.md](../federate-traefik-hub.md)
("Where it fails today") records the four failures against one such gateway.

The agent definition's `identity` is Kubernetes-only today (`type`, `serviceAccount`;
`schemas/agent-definition.schema.json`), so an agent known by a SPIFFE ID outside that form, or by a JWT `sub`, has no
definition to resolve to.

## Decision

1. **Two profiles, one decision.** `native` is today's profile, unchanged. `foreign` is for gateways that hold no
   session state. A provider registration selects it with `"profile": "foreign"`; the decision function is the same.
2. **How the gateway authenticates.** No long-lived static bearer token is accepted, ever.
   - The ext_authz adapter, `clearance-extauthz`, is a separate image built from its own Go module in this repository,
     so the core does not take the Envoy API dependency. It runs in the cluster and authenticates to the core like any
     provider, with a projected workload token. It verifies its own callers by mTLS when configured and records the
     calling gateway's certificate identity as claimed.
   - A gateway that calls the AuthZEN route directly may authenticate with a client certificate. When
     `CLEARANCE_CLIENT_CA_FILE` is set, the core's listener requests and verifies client certificates against it; the
     certificate's URI SAN is the principal and is matched against provider `principals` like any other. Callers with
     bearer tokens are unaffected. `internal/tlsutil` gains the client-CA option.
3. **The agent.** `subject.id` is the agent's identity as the gateway verified it, and is recorded as asserted by that
   gateway. A foreign provider's registration lists `subjects`, globs of the identities it may assert; any other is
   denied. The core resolves the identity to a loaded agent definition:
   - `spiffe://<trust-domain>/ns/<ns>/sa/<sa>` resolves to the definition whose `identity.serviceAccount` is
     `<ns>/<sa>`. No schema change.
   - Any other identity resolves through a new optional `identity.subjects` list in the agent definition (exact
     strings). This is an additive change to the agent-definition schema.
   - No matching definition: deny, recorded.
   Kind and tier ceiling come from the definition (`kind`, `profile.tierCeiling`); the clock is the core's.
4. **What is not evaluated.** Rules that read gateway session state (session and run-tree budgets, `ttl_minutes`,
   `tool_calls`, spawn and open limits) are not evaluated. The record lists each as skipped with the reason
   `foreign-profile`. Tiers, tripwires, path and field scope, CEL policy rules and bundles apply as for any call.
5. **A call that needs a person is refused.** A foreign gateway cannot wait for an approval, so a decision that would
   escalate to a person is a deny with the reason `approval-required`, recorded as such.
6. **Arguments.** When the body is present, the core digests the tool arguments. When the gateway sent a partial body,
   the record says so, and any rule that needs the arguments denies.
7. **The outcome is not observed.** ext_authz sees only the request. The record says `outcome: not-observed`.
8. **The answer always decides.** For a foreign caller every refusal, including a request the core cannot parse, is
   HTTP 200 with `{"decision": false, "context": {"reason": ..., "rule": ...}}`, so the gateway renders a deny. An
   authentication failure stays 401 or 403, and the gateway's own fail-closed setting applies. The adapter maps every
   error, timeout or unreachable core to `PERMISSION_DENIED` ([0006](0006-the-gate-fails-closed.md)).
9. **Discovery.** `GET /.well-known/authzen-configuration` serves AuthZEN 1.0 metadata (`policy_decision_point`,
   `access_evaluation_endpoint`) without authentication.
10. **One record revision.** The new record fields (`profile`, the skipped rules, the asserting gateway, argument
    completeness, the outcome marker) ship in one additive evidence-schema revision, together with trace correlation
    (claimed `trace_id`, `span_id`, `business_ref`).
11. **Latency.** The core's decision for a foreign call targets p99 under 50 ms, measured by the conformance test.
    The nightly `gateway-latency` run enforces it; the pull request run fails only above 250 ms.

To be carried out by: `internal/server` (route and discovery), `internal/decide` (the profile), `internal/tlsutil`
(client CA), `schemas/agent-definition.schema.json` (`identity.subjects`), the evidence schema and `contract/`, and the
`clearance-extauthz` module and image.

## Consequences

- Any gateway that speaks Envoy ext_authz or AuthZEN 1.0 can use the core, and the native gateway is one consumer
  among several. Native behaviour does not change.
- A foreign gateway gets weaker controls than a native one: no budgets, no run tree, no approval wait, no outcome. The
  record says which, per decision, so an auditor sees it.
- The agent's identity is only as good as the gateway's check of it. The `subjects` globs bound what one gateway can
  claim, and the record names the gateway, so a bad claim is traceable to its source.
- New public surface, beta while 0.x ([0007](0007-semantic-versioning-while-0x.md)): the registration fields `profile`
  and `subjects`, `identity.subjects`, `CLEARANCE_CLIENT_CA_FILE`, the discovery route, the record fields and the
  adapter's chart values.
- A later change that lets a foreign gateway wait for approval, or report an outcome, needs a new ADR and keeps
  decisions 1 to 8 true for gateways that cannot.

## Amendments

- **2026-12-19, the outcome marker (GW-2).** Decision 7 and the record fields name the marker `outcome: not-observed`. In
  the evidence schema `outcome` is already the deployment-result object, and giving it a string would break readers of
  evidence, so the marker is the new field `outcome_state` with the value `not-observed`. Evidence schema revision 12.
- **2026-12-19, discovery and subjects (GW-2).** The metadata of decision 9 names the configured
  `CLEARANCE_AUTHZEN_PUBLIC_URL` (chart `core.authzen.publicURL`), never the request's host, and the route is 404 until it is
  set. A `subjects` glob (decision 3) is either a SPIFFE pattern, which begins with a literal `spiffe://<trust-domain>/`, or a
  non-SPIFFE pattern (`agent:*`, `alice`) whose literal start cannot begin a SPIFFE ID. A SPIFFE ID is accepted only from
  a trust domain the matching glob names. The client certificate of decision 2 is the work package GW-5.
- **2026-12-22, the asserting gateway (GW-2, #516).** Decisions 2 and 10 name the calling gateway's identity as a new
  record field. It is `gateway_claimed`, an optional string in the same revision 12, next to `profile`: the core stores
  the foreign request's `context.gateway` in it (a plain string of at most 512 characters; anything else is left out
  and the decision is unchanged). It is claimed, never verified (the verified `caller` is the provider the core
  authenticated), and it feeds no rule and no control assertion.
- **2026-12-22, the answer and the body cap, and the skipped rules (GW-2, review).** Decision 8 says every refusal is a
  200 deny; that holds once the caller is authenticated and the body is read. A request that declares a `Content-Length`
  over the route's cap (8 MiB) is refused with 413 before authentication and records nothing, like an authentication
  failure: an unauthenticated caller must not be able to write records, and the gateway's own fail-closed setting
  applies. A body over the cap with no declared length is read up to the cap and is a recorded `unparsable-request`
  deny. In decision 4, "not evaluated" means the rules cannot fire on a foreign call: they run against a synthetic
  session the core builds for it, with unreachable budgets, and the record lists them as skipped.
- **2026-12-23, truncated calls and outcomes (GW-2, review).** Decision 6: a truncated body is also refused
  (`args-truncated`) when any loaded policy bundle has `arg_checks`, `vars` or an `app` expression, whatever the tool, because
  `args` is in scope for all three and the core cannot scope a CEL expression to a tool without running it. An outcome recorded
  on a foreign decision (`POST /v1/decisions/{id}/outcome`) keeps the `principal` claimed: it is copied from the
  decision, and it is still what the gateway asserted.
- **2026-12-26, approvals.** [0016](0016-a-person-approves-one-tool-call.md) (accepted, not built) lets a person approve a
  refused call, which the agent then sends again. Decisions 1 to 8 stay true: a foreign call that needs a person is still
  refused at once, and nothing is held open. Until 0016 is built, decision 5 describes all there is.
