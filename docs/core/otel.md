---
summary: "clearance-otel sends an OpenTelemetry span for each runtime decision, built from an allowlist of the record's fields."
brief: >-
  clearance-otel is an optional image that reads clearance-api's record stream and sends a span for each runtime
  decision over OTLP/HTTP. Its service account is an auditor, so it can read all evidence. The page gives the chart
  values, the span's ids and attributes, what is never sent, delivery and its limits.
audience: [operate, audit]
depth: 3
component: api-cli-web
---

# The OpenTelemetry exporter (clearance-otel)

Beta. `clearance-otel` sends an OpenTelemetry span for each runtime decision Clearance records, over OTLP/HTTP. It is an
image of its own, built from its own Go module (`otelexport/`), so the core's binary and `go.mod` take no OpenTelemetry
SDK or OTLP exporter. It reads clearance-api's record stream (`GET /v1/stream?types=records`). It never writes to
Clearance, no decision waits for it, and a collector that is down changes nothing about what is decided or recorded.
The span is made from the record, so it cannot disagree with it.

## It can read all evidence

**The exporter's service account can read all evidence.** `otelExport.enabled` adds it to `CLEARANCE_API_AUDITORS`,
because no narrower role reads every record. Whoever can use that account's projected token, create a pod that runs as
it, or change the image it runs, can read everything clearance-api serves an auditor. Guard the namespace, the account
and the image as you would any other auditor.

An auditor reads more than evidence: every change of the deployment gate, **including the live clearance token of a
cleared change** (`GET /v1/clearances/{id}`, and the feed of a cluster). The exporter calls neither. What the exporter *sends* is much narrower (below), but that is a
property of its code, not a limit on the account.

## Turning it on

```yaml
otelExport:
  enabled: true
  endpoint: http://otel-collector.observability.svc:4318
```

| Value | Default | Meaning |
|---|---|---|
| `otelExport.enabled` | `false` | Deploys one replica, its service account and volume, and makes the account an auditor. With it off the chart renders as it did without these values. Needs `api.enabled`. |
| `otelExport.endpoint` | | Required. The OTLP/HTTP receiver's base URL; spans go to `<endpoint>/v1/traces`. No user, query or fragment. |
| `otelExport.headersSecret` | `""` | A Secret whose key `headers` holds `OTEL_EXPORTER_OTLP_HEADERS`: `name=value` pairs separated by commas. |
| `otelExport.caConfigMap` | `""` | A ConfigMap whose key `ca.crt` signed the receiver's certificate. Empty: the system's roots. |
| `otelExport.image.{repository,tag,digest}` | | The `clearance-otel` image of the chart's release. |
| `otelExport.persistence.{size,storageClass,accessMode}` | `1Gi`, `""`, `ReadWriteOnce` | The volume that keeps the position. |
| `otelExport.resources` | 25m, 32Mi, limit 128Mi | |

`tls.plainHttp: false` is not supported with it: the exporter calls the api over plain http.

With `networkPolicy.enabled` (the default) the exporter's pod takes no ingress and may connect to DNS, this release's
clearance-api and the port of `otelExport.endpoint`, at any address. A NetworkPolicy matches the port of the receiving
pod, so the endpoint's port must be that one (not a Service port that maps to another).

## Which records become spans

Runtime decisions: a record with `boundary: runtime`, a `policy` and no `outcome_of`. Outcomes, deployment records,
observations and everything else give no span.

## The span

- **Ids.** A record with a claimed `trace_id` and `span_id` ([trace correlation](../evidence.md)) gives a child of that
  span, in that trace. These are the caller's word, never verified, so a caller can place a decision's span in any trace
  whose id it knows. A record without them gives a root span whose trace id is the first 16 bytes of SHA-256 over
  `trace:` and the record hash. The span id is always the first 8 bytes of SHA-256 over `span:` and the record hash, so
  a record sent twice gives the same span.
- **Time.** Start and end are both the record's `ts`, to the second. **The span marks when the decision was recorded,
  not how long it took**: a record holds no duration.
- **Name and kind.** `execute_tool <tool>` for a tool call, else `clearance.decision`. Kind `INTERNAL`.
- **Status.** Unset. A denial is an attribute, not an error: the decision point did its job.
- **Resource.** `service.name` is `clearance-otel`.
- **Sampling.** Every decision is sent, whatever the parent's sampled flag says.

| Attribute | Value |
|---|---|
| `clearance.decision_id` | The record's `seq`, as a string: the `decision_id` of the decision's answer. |
| `clearance.record.hash` | The record's hash. |
| `clearance.decision` | `allow` or `deny`. |
| `clearance.rule` | The rule that decided or was noted, when there is one. |
| `clearance.tier` | The tier, an integer, when there is one. |

### GenAI attributes

These names come from the OpenTelemetry GenAI semantic conventions, which are still in development and **can change**.
They were read in `open-telemetry/semantic-conventions-genai` at commit `984cd33869dc48a0121705af82e74f4a49915ac6`;
`otelexport/genai.go` holds them in one place.

| Attribute | Value |
|---|---|
| `gen_ai.operation.name` | `execute_tool`, on a tool call's span. |
| `gen_ai.tool.name` | The record's `tool`, on a tool call's span. |
| `gen_ai.agent.name` | The record's `agent`, when it has one. |

A record whose `tool` is `model.call`, `session.open` or `foreign.unparsable` gets no operation and no tool name: the
record does not say which model operation a model call was, opening a session invokes nothing, and an unreadable
request named no tool.

## What is never sent

`reason`, `intent`, `business_ref`, `principal`, and a call's arguments or their digest. The exporter decodes only the
fields named on this page, from an allowlist, so a field added to the record later is not exported until the exporter is
changed to send it. Tool and agent names are sent as recorded, and a foreign gateway chooses the tool name it asks
about, so treat the receiver as a place that learns which agents called which tools and what was decided.

## Delivery

- **At least once.** The position, the last seq the receiver accepted (or passed over because it was no decision), is a
  file on the volume. It moves only after the receiver accepts. A restart resumes from it; a record sent twice has the
  same ids.
- **First start.** It begins at the head of the chain: earlier decisions are not sent.
- **Receiver down.** It retries with backoff, up to 30 seconds apart, and does not move.
- **Partly rejected.** When the receiver accepts a request and rejects some of its spans (an OTLP partial success), the
  exporter logs it and moves on: OTLP says not to resend it.
- **A record it cannot map** is logged by its seq and skipped.

## Limits

- One replica. While it is down no spans are sent; it catches up when it returns.
- A request the receiver keeps refusing (a wrong header, a wrong path) holds the position until it is fixed. Watch the
  log.
- Turning `otelExport.enabled` off deletes the volume claim, so turning it on again starts at the head.
- After the database is restored to an earlier point, the saved position can be ahead of the chain, and decisions
  recorded below it are not sent. Delete the position file (or the claim) to start at the head again.
