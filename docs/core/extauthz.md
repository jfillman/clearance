---
summary: "clearance-extauthz, the Envoy ext_authz adapter: it maps each check to the foreign AuthZEN profile and every failure is a deny."
brief: >-
  clearance-extauthz serves Envoy's ext_authz Check call from a Go module of its own. The page says how it maps an
  MCP tools/call and a model call, how it picks the agent, that every failure is a deny, how it treats a truncated
  body and the calling gateway, and the chart values and the Envoy filter that use it.
audience: [operate, author]
depth: 3
component: agent-path
---

# The Go core: the ext\_authz adapter

## The ext\_authz adapter {#the-ext_authz-adapter-gw-3}

Beta; [ADR 0009](../adr/0009-foreign-enforcement-points.md) decision 2. `clearance-extauthz` is an image of its own, built
from its own Go module (`extauthz/`, with its own `go.mod`), so the core's binary and `go.mod` take no Envoy or gRPC
dependency. It serves `envoy.service.auth.v3.Authorization/Check`, maps each `CheckRequest` to the foreign profile above,
asks the core, and maps the answer back. It keeps no state and holds no key; it authenticates to the core as a provider
with a projected workload token, like the Slack and GRC services. The chart turns it on with `extauthz.enabled` (default
`false`) and registers it at the core as a `foreign` provider whose `subjects` are `extauthz.subjects`.

- **The answer.** An allow is `OK` with the response header `clearance-record: <decision_id>`. A deny is
  `PERMISSION_DENIED` with HTTP status 403 and a JSON body `{"decision": false, "reason", "rule", "message", "hint",
  "decision_id"}`; the `clearance-record` header is on a denial that was recorded, too.
- **Every failure is a deny.** An error, a timeout (`extauthz.timeout`, 2s), an unreachable core, a refused workload
  token, a non-200 answer, an answer that is not a decision and an allow with no `decision_id` are all `PERMISSION_DENIED`
  with the reason `core-unavailable`. When the failure comes before the request reaches the core, nothing is recorded; when
  the connection fails after the core has decided (the core records a decision before it writes the answer), the core
  may have recorded it, but the adapter has no confirmed `decision_id` and denies. Set the gateway filter's
  `failure_mode_allow` to `false` as well; the adapter never relies on it. Set the gateway's ext\_authz timeout above
  `extauthz.timeout` (the example below uses 3s against 2s). A gateway that gives up first, as one whose default is also
  2s can, denies on its own and the caller never sees the adapter's reason.
- **The agent.** `subject.id` is, in order: the ext\_authz context extension `clearance.agent`
  (`extauthz.agentExtension`, set in the gateway's own route configuration, so a client cannot choose it), else the
  downstream certificate's principal (`attributes.source.principal`), else, only when `extauthz.agentHeader` is set, that
  request header. With none of them it is `unidentified`, which the core refuses and records (`subject-not-permitted`).
- **An MCP `tools/call`.** A body that is a JSON-RPC object (a member name is read after JSON decoding, so `"\u006asonrpc"` is `"jsonrpc"`) maps to `action.name` = the JSON-RPC `method`, `resource` =
  `{type: tool, id: params.name}` and `action.properties.args` = `params.arguments` (when it is a non-null value). Any
  method other than `tools/call` keeps its name as the action. The core allows and records the MCP protocol methods
  (`initialize`, `ping`, `tools/list`, `notifications/*`) and refuses the rest as `unsupported-action`, recorded too;
  the adapter lets nothing through on its own. A body that does not parse maps to action `unknown`, which the core refuses the same way.
  Keys are read exactly as written: a body whose top-level or `params` keys repeat, or differ only in case (`"name"` and
  `"Name"`), or that have a key with a non-ASCII character (Go folds `"argumentſ"` to `"arguments"`), maps to action
  `unknown` too, since the core and the MCP server behind the gateway could read different values from it. So does a key
  repeated in an object anywhere inside `arguments`, compared without regard to case (Unicode case folding, as Go
  matches a struct's keys).
- **A body that is not UTF-8.** A tool call (a JSON-RPC body) or a model call whose body is not valid UTF-8 is not
  read, and is denied with the reason `body-not-utf8`, whatever the core answers. The core is still asked, with action
  `unknown` for a tool call or model `unknown` for a model call, so the call is recorded, with the core's own reason.
  Other bodies, and truncated ones, are mapped as before. Only a gateway that sends `raw_body` (`pack_as_bytes`) can
  deliver such bytes.
- **A model call.** A request whose path is one of `extauthz.modelPaths` (default `/v1/chat/completions`,
  `/v1/completions`, `/v1/embeddings`, `/v1/messages`, `/v1/responses`), whatever its body's shape, maps to
  `action.name` = `model.call`, `resource` = `{type: model, id: <the body's "model">}` and `args` = `{"path": <the request
  path>}`. The route decides first, so a JSON-RPC body sent to a model path is a model call, never a tool call; a
  `"model"` key that repeats or differs only in case leaves the model `unknown`. The prompt is never sent. The core's foreign profile does not decide `model.call`, so today it
  refuses a model call as `unsupported-action`; the mapping is in place for the profile to decide it.
- **A truncated body.** When the gateway sent a partial body (Envoy adds `x-envoy-auth-partial-body: true` to the
  `CheckRequest` when the body is cut at the filter's `max_request_bytes`, and a `content-length` longer than the body
  is taken as the same), the adapter sends `args_truncated: true` and no arguments. A cut JSON-RPC body is never mapped to
  its method or tool: what follows the cut can repeat `"method"` or `"name"` with another value, which the MCP server
  would read, so it maps to action `unknown`, which the core refuses and records. Every truncated MCP call is therefore
  denied, whatever the tool; raise the filter's `max_request_bytes` for a route whose calls are larger, up to 1 MiB: the adapter reads no more, so a call with a larger body is always denied. A cut model call
  keeps `model.call` but its model is `unknown`, for the same reason (a second `"model"` could follow the cut). Configure the filter with `with_request_body`
  and `allow_partial_message: true`: without `allow_partial_message` Envoy itself fails the request when the body is
  over the limit. A size longer than the body is taken as a cut. A gateway that sends the size `-1` (unknown, as
  agentgateway does over gRPC) or leaves it unset (`0`), and no partial-body header, gives a chunked request no sign of a
  cut: the adapter then takes a body of 1 MiB or more, or a JSON object or
  array that ends early, as cut. A lower gateway limit that cuts right after a complete value cannot be seen.
- **Limits.** The adapter reads at most 1 MiB of a body; a longer one is treated as truncated. It accepts a gRPC message
  of at most 2 MiB: a larger one is a gRPC error, which the gateway takes as a deny, and nothing is recorded, so keep
  `max_request_bytes` at 1048576 or below. A call's gRPC metadata is at most 16 KiB; the checked request's own headers
  travel in the message and are not counted in it. It serves at most 16 calls at once on one connection; the gateway queues the
  rest or opens another connection. These bound one connection; the next point bounds the pod.
- **Calls in flight, over all connections.** One pod holds at most `extauthz.maxCallsInFlight` calls at once (16;
  `CLEARANCE_EXTAUTHZ_MAX_CALLS`, 1 to 10000). A call over it is refused when its headers arrive, before its message is
  read, with the gRPC status `RESOURCE_EXHAUSTED`: the gateway takes it as a deny, it is not queued, and nothing is
  recorded. The adapter logs `denied: the limit of calls in flight is reached`, with `refused_total`, the count since
  it started, at most once a second. Health checks are not counted. An admitted call holds its slot until it has been
  answered, and no longer than `extauthz.timeout` plus 5 seconds when its message does not arrive.
  - **The default.** A worst-case call from a gateway is counted as 4 MiB: the 2 MiB message and two copies of the
    1 MiB body (the arguments, and the evaluation sent to the core, which is encoded without HTML escaping so that
    `<`, `>` and `&` stay one byte). Half of the chart's `128Mi` limit, 64 MiB, is left
    for calls in flight, and 64 / 4 = 16. A test in CI holds calls with the largest body and fails if one keeps more
    than the 4 MiB; a call with a 1 MiB body keeps about 2 MiB of heap while the core has not answered.
  - **Raising it.** Raise `resources.limits.memory` with it, by about `8Mi` for each call more (4 MiB, and as much
    again for the rest of the process). Do so when the log shows refusals under ordinary load: typical calls are far
    smaller than the worst case, but the bound counts calls, not bytes.
  - **Connections.** One pod takes at most 128. One over that is closed as soon as it is accepted, so the gateway's
    call fails, which it takes as a deny; the adapter logs `closed a new connection: the limit of connections is
    reached`. A TCP probe still connects. A connection that has not finished its handshake after 10 seconds is closed,
    and one with no call in flight for 5 minutes is told to go away (a GOAWAY, which cuts no call) and closed; the
    gateway connects again when it next calls. A peer that reaches the port and keeps its connections busy, or opens
    new ones, can still take all 128, so admit only the gateway to the port (below).
  - **Refused calls on a connection.** grpc-go keeps a little memory for a refused call until its `grpc-timeout`
    passes, or, with none, until the connection ends. A connection that has had 256 calls refused with no
    `grpc-timeout`, or one longer than `extauthz.timeout` plus 5 seconds, is closed, which frees it; calls in flight
    on it are denied, and the caller connects again. Keep the gateway filter's `timeout` set, as in the example
    below, and no longer than that: then its connections are never closed for this.
  - **What it does not bound.** A message built by something other than a gateway to decode into far more than its
    size, such as very many tiny headers or a path of control characters, can cost more than the 4 MiB.
- **The listener.** By default it is plain h2c: whatever reaches port 9191 can ask for, and have recorded, decisions
  under any agent identity that `extauthz.subjects` allows. The only peer must be the gateway. With the chart's
  `networkPolicy.enabled` (the default) no pod may reach the port until `networkPolicy.extauthz.from` names the gateway;
  that holds only where the cluster's network plugin enforces NetworkPolicy. Where it does not, or the path between
  them is not trusted, use TLS with `extauthz.tls.existingSecret`, and mTLS with `extauthz.tls.clientCAConfigMap` so that
  only the gateway is served. A renewed certificate and key are read at the next handshake, with no restart; a renewed
  client CA, or core CA, needs a restart.
- **Stopping.** On SIGTERM the adapter drains for up to 10 seconds, then closes any stream a client still holds open
  (a health `Watch`), so a stop is never held by a client.
- **The calling gateway.** When `extauthz.tls.existingSecret` and `extauthz.tls.clientCAConfigMap` are set, the adapter
  requires and verifies a client certificate (mTLS) and sends its URI SAN, else its common name, as `context.gateway`.
  That is the gateway's own claim and feeds no rule: the core's record stores it as `gateway_claimed`, listed among the
  claimed fields, while the verified caller it names is the adapter.
- **Chart values.** `extauthz.enabled`, `.subjects` (required), `.port` (9191), `.replicas`, `.timeout`,
  `.maxCallsInFlight` (16), `.agentExtension`, `.agentHeader`, `.modelPaths`, `.tls.{secretName,clientCAConfigMap,caConfigMap}`, `.image`, and
  `networkPolicy.extauthz.from` (the gateway's pods or namespace; empty admits none). The gateway filter dials the Service
  `<release>-clearance-extauthz:9191`.

```yaml
# Envoy ext_authz filter
- name: envoy.filters.http.ext_authz
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    transport_api_version: V3
    failure_mode_allow: false
    grpc_service:
      envoy_grpc: {cluster_name: clearance-extauthz}
      timeout: 3s
    with_request_body: {max_request_bytes: 65536, allow_partial_message: true}
```

## Conformance with agentgateway {#conformance-with-agentgateway-gw-4}

`tools/gateway-conformance/` puts [agentgateway](https://agentgateway.dev), pinned by version and digest, in front of a
small sample MCP server, with every request on the route checked by `clearance-extauthz`. agentgateway asks ext_authz
about each HTTP request, so `initialize`, `notifications/initialized`, `tools/list` and `ping` each get a decision and a
record, as `tools/call` does. The test checks that:

- an allowed tool call runs and is recorded;
- a refused one is a `403` that names the rule (`R006`), is recorded, and never reaches the MCP server;
- with the core scaled to zero the call is denied (`core-unavailable`) and no record is written;
- with the adapter scaled to zero agentgateway denies it itself (`failureMode: deny`);
- with the adapter's two pods restarted one after the other, three times, under steady calls, no call is denied;
- the whole chain verifies.

It prints p50 and p99 of 1000 decisions sent straight to the core, and of a `tools/call` through the gateway. The
target of [ADR 0009](../adr/0009-foreign-enforcement-points.md), p99 under 50 ms, is for the core's decision. The
end-to-end time includes agentgateway and the MCP server and has no target.

CI runs the test on every pull request (`.github/workflows/gateway-conformance.yaml`). There the functional checks
above must all pass, but latency is judged loosely, because a busy shared runner can miss 50 ms with nothing wrong:
the run warns when the core's p99 is above 50 ms and fails only above 250 ms.

The 50 ms is enforced by the scheduled `gateway-latency` workflow (`.github/workflows/gateway-latency.yaml`), which runs
the same test nightly, and on demand, with `LATENCY_STRICT=1`: it fails when the core's p99 is 50 ms or more. A failed
run opens an issue labelled `latency-gate`, or comments on the open one.

To run it locally you need Docker, kind, kubectl and Helm. It creates namespaces and installs a chart, so use a new
cluster:

```
docker build --build-arg VERSION=ci -t clearance:ci .
docker build -f extauthz/Dockerfile --build-arg VERSION=ci -t clearance-extauthz:ci .
kind create cluster --name gateway-conformance
kind load docker-image clearance:ci clearance-extauthz:ci --name gateway-conformance
tools/gateway-conformance/run.sh   # LATENCY_STRICT=1 to enforce the 50 ms
kind delete cluster --name gateway-conformance
```

In your own agentgateway configuration, give the ext_authz backend a request timeout a little above `extauthz.timeout`
(`extAuthz.policies.http.requestTimeout: 3s` against the default `2s`). agentgateway's own default is also `2s`, and
when it gives up first the caller gets its plain `authorization failed` instead of the adapter's reason. The call is
denied either way. [agentgateway.yaml](https://github.com/jfillman/clearance/blob/main/tools/gateway-conformance/agentgateway.yaml)
is the configuration the test uses.

**Once the last adapter pod is gone,** the gateway denies every call, but at first each caller waits for the whole
`requestTimeout`. In a test with agentgateway v1.8.1 that lasted 11 seconds after the pods ended, the time the gateway takes
to give up its connection attempt to a pod that is gone. After that a denial took about a second at most. A call made just
after the adapter is back can be denied too, when that attempt has not ended yet. Rolling restarts with two pods are not
affected.

With Traefik Hub there is no test yet.

[The agent quickstart](../quickstart-agent.md) runs the same gateway and sample server, and takes you from two calls to
two verified records.
