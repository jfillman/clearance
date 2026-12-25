---
summary: "The record-reader role of clearance-api (beta): a service account that reads every evidence record from the stream, and nothing else."
brief: >-
  A program that copies the evidence chain elsewhere follows GET /v1/stream with types=records. This page says what
  CLEARANCE_API_RECORD_READERS (chart api.recordReaders) lets a service account read, what it refuses, how a reader
  starts at the first record or at the head, and why each reader gets a service account of its own.
audience: [operate, author]
depth: 3
component: api-cli-web
---

# The record-reader role (beta)

A program that copies the evidence chain elsewhere follows the record stream; [clearance-otel](../core/otel.md) is one, and
the chart's `otelExport.enabled` adds its service account. An `auditor` credential would do it, but
an auditor also reads every change with its clearance token. `CLEARANCE_API_RECORD_READERS` (chart:
`api.recordReaders`, empty by default) lists principal globs of service accounts that may:

- **read `GET /v1/stream?types=records`**: every record, as stored, with no viewer scoping. Records only: no clearance
  event, change, token or grant feed. Records name people and what they did, so give the role only where that may go;
- **nothing else.** Any other `types`, or none, is a 403, as is every other route, `whoami` included. The routes that
  ask no token (the contract and the public keys) answer it as they answer anyone. It may not name a person in the
  on-behalf-of header. It reads a mirrored stream only if that stream's registration names it, as any caller would
  ([sync.md](../sync/receivers.md#reading-a-stream)).

Start with `after=-1` to copy the whole chain, or with no cursor to follow from the head, which the stream names first.

**Give the reader its own service account.** Name that account in the setting: a glob that covers a whole namespace or
cluster gives every service account there the whole evidence chain, and the start-up check refuses only globs with no
literal character. A route takes the first role it admits, so a principal that is also a `notifier` or a `feed` reader
is that on the stream and is refused records. One that is also an `auditor` keeps the auditor's read. A person is never
a record reader. A glob of `*`, or one with no literal character, is refused at start-up (and at render).

The stream itself, its events and its limits: [clearance-api.md](reference.md#the-gates-reads-c-10-built).
