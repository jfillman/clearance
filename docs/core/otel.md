---
summary: "clearance-otel sends an OpenTelemetry span for each runtime decision, built from an allowlist of the record's fields."
brief: >-
  clearance-otel is an optional image that reads clearance-api's record stream and sends a span for each runtime
  decision over OTLP/HTTP. Its service account is a record reader, so it can read every evidence record. The page gives the chart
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

**The exporter's service account can read every evidence record, which names people and what they did.**
`otelExport.enabled` adds it to `CLEARANCE_API_RECORD_READERS` (the [record-reader role](../clearance-api.md#the-record-reader-role-beta),
beta), beside your own `api.recordReaders` entries. Whoever can use that account's projected token, create a pod that
runs as it, or change the image it runs, can read every record. Guard the namespace, the account and the image
accordingly.

The role reads nothing else: no clearance token, no change, no grant feed. The only request it may make with its
account is `GET /v1/stream?types=records` (the routes that ask no token answer it as they answer anyone), and that is
the only one the exporter makes. This holds while the account is in no other list: a glob of yours in `api.auditors`
that matches it gives it an auditor's reads, and one in `api.notifiers` or `api.feedReaders` gets it refused the
records. What the exporter *sends* is much narrower than what it can read (below), but that is a property of its code,
not a limit on the account.

## Turning it on

```yaml
otelExport:
  enabled: true
  endpoint: http://otel-collector.observability.svc:4318
```

| Value | Default | Meaning |
|---|---|---|
| `otelExport.enabled` | `false` | Deploys one replica, its service account and volume, and makes the account a record reader. With it off the chart renders as it did without these values. Needs `api.enabled`. |
| `otelExport.endpoint` | | Required. The OTLP/HTTP receiver's base URL; spans go to `<endpoint>/v1/traces`. No user, query or fragment. |
| `otelExport.headersSecret` | `""` | A Secret whose key `headers` holds `OTEL_EXPORTER_OTLP_HEADERS`: `name=value` pairs separated by commas. |
| `otelExport.caConfigMap` | `""` | The OTLP receiver's CA (not Clearance's own, which is what a `caConfigMap` under `tls` names): a ConfigMap whose key `ca.crt` signed the receiver's certificate. Empty: the system's roots. |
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
- **Name and kind.** `execute_tool <tool>` when the record names a tool (below), else `clearance.decision`. Kind `INTERNAL`.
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

Some records name no tool. Their span is `clearance.decision`, with no operation and no tool name:

- `model.call`, `session.open` and `foreign.unparsable`: the record does not say which model operation a model call was,
  opening a session invokes nothing, and an unreadable request named no tool.
- Under the foreign profile, an MCP protocol method: `initialize`, `ping`, `tools/list` and `notifications/*`.
- A foreign record with no tier: a refusal made before the policy ran. Its `tool` is whatever resource id the caller
  sent, so the value is left out. That also leaves out the name of a real tool refused this way (an unknown agent, for
  example).

## What is never sent

`reason`, `intent`, `business_ref`, `principal`, and a call's arguments or their digest. The exporter decodes only the
fields named on this page, from an allowlist, so a field added to the record later is not exported until the exporter is
changed to send it. Tool and agent names are sent as recorded, and a foreign gateway chooses the tool name it asks
about, so treat the receiver as a place that learns which agents called which tools and what was decided.

## Environment variables

The chart sets what it needs from the values above. The image reads `CLEARANCE_API_URL`,
`CLEARANCE_OTEL_SA_TOKEN_FILE`, `CLEARANCE_OTEL_POSITION_FILE` and these OpenTelemetry variables:

| Variable | Effect |
|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Required. The receiver's base URL. |
| `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_TRACES_HEADERS` | Request headers; the second replaces the first. |
| `OTEL_EXPORTER_OTLP_CERTIFICATE` | The receiver's CA file. |
| `OTEL_EXPORTER_OTLP_COMPRESSION`, `..._TRACES_COMPRESSION` | `gzip` or `none`. |
| `OTEL_EXPORTER_OTLP_PROTOCOL`, `..._TRACES_PROTOCOL` | `http/protobuf` (the default) or `http/json`. |
| `OTEL_RESOURCE_ATTRIBUTES` | Added to the spans' resource; `service.name` and `service.version` stay. |
| `OTEL_ATTRIBUTE_COUNT_LIMIT`, `OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT`, `OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT`, `OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT` | The SDK's attribute limits. Setting one can drop or cut the attributes above. |

Any other `OTEL_*` variable that is set has no effect, and a warning at start names it (never its value). Among them:
`OTEL_EXPORTER_OTLP_TIMEOUT` (a request takes at most 10 seconds), the client certificate and key variables,
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` (only `OTEL_EXPORTER_OTLP_ENDPOINT` says where spans go) and
`OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE`. A certificate variable with an `http` endpoint still stops the start.

## Delivery

- **At least once.** The position is a file on the volume: the last seq that was accepted by the receiver, skipped, or
  passed over because it was no decision. A restart resumes from it, so spans can be sent twice: after a restart in the
  middle of a batch, or after a full batch was held (below). A record sent twice has the same ids.
- **First start.** It begins at the head of the chain, which the stream names before its first record: earlier decisions
  are not sent, and one recorded from then on is.
- **Receiver down.** It retries with backoff, up to 30 seconds apart, and does not move.
- **Partly rejected.** When the receiver accepts a request and rejects some of its spans (an OTLP partial success), the
  exporter logs it and moves on: OTLP says not to resend it.
- **A record it cannot map** is logged by its seq and skipped.
- **A record the receiver refuses.** After an answer of 400 or 413 the batch is split in halves and sent again until the
  refused record is alone. If the receiver accepts another record of the same batch, the receiver works and the record
  is the problem: it is logged by its seq, skipped and counted (`refused_total`, from the last start). Any other refusal
  (401, 403, 404, 429, any 5xx) is retried and the position holds.
- **Every record refused.** When it accepts none of them, nothing is skipped: the position holds, one error is logged
  for each round, and the batch is retried with backoff, taking in the records that have arrived since. So a single
  refused record on a quiet stream waits until a later record is accepted. A batch that is already full (200 records
  or 4 MiB) takes no more; each round then also sends the records after it, one at a time, and the first one accepted
  lets the refused ones be skipped. The records read this way are read again from there, so some can be sent twice.
- **Gaps and unknown schemas.** A jump in `seq` on the stream is logged (the expected and the received seq). So is a
  `schema` the exporter does not know; the record is still read.

## Limits

- One replica. While it is down no spans are sent; it catches up when it returns.
- A 403 from clearance-api is logged with the setting to fix and retried; the position holds.
- A request the receiver keeps refusing (a wrong header, a wrong path) holds the position until it is fixed. Watch the
  log.
- A receiver that answers 400 or 413 to everything holds the position. Watch the log for `the position is held`. A
  skipped record (`it is skipped`) is sent again only if the position is put back.
- A full batch of refused records followed by many more refused ones is passed at up to 200 records a round, so it can
  take several rounds, up to 30 seconds apart, to reach one the receiver accepts.
- A rule, tool or agent name over 256 bytes is cut between characters and ends with `...(cut)`.
- The records waiting to be exported are bounded at 8 MiB and one request's records at 4 MiB, as well as by 200
  records.
- Of a refusal, the log holds the status and the first 256 bytes of the receiver's answer.
- The endpoint takes no user, query or fragment: a credential goes in `otelExport.headersSecret`.
- Turning `otelExport.enabled` off deletes the volume claim, so turning it on again starts at the head.
- After the database is restored to an earlier point, the saved position can be ahead of the chain, and decisions
  recorded below it are not sent. Delete the position file (or the claim) to start at the head again.
