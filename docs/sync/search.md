---
summary: "Search and coverage over a mirrored stream (beta): two clearance-api reads of the records another core sent."
brief: >-
  A core can hold a verified copy of another core's evidence chain. This page specifies the two reads of such a copy
  that answer questions about it: search by filters, and a coverage statement for a scope and a window. It says who may
  call them, how paging and time work, what a filter cannot find, what a diverged stream answers, and why both routes
  answer 503 until the stream's index is complete.
audience: [author, audit]
depth: 3
component: evidence
---

# Searching a mirrored stream, and its coverage

**Beta.** Besides [`/records`](receivers.md#reading-a-stream), clearance-api has two more reads of a stream, with the same check as `/records`: the stream's principals, its readers
and admins, who see the whole stream, unredacted. They read that stream only. `/v1/evidence`, `/v1/coverage` and the other
routes read the core's own chain only.

**`GET /v1/sync/streams/{id}/evidence`** searches the records.

- **Filters**: `task`, `session`, `agent`, `tool`, `principal`, `decision`, `rule`, `app`, `coverage`, `trace`, `since` and
  `until`, as on `GET /v1/evidence`; `scope`, and `source` (which needs `scope`); `change` (a change's id); `exceptions=only`,
  with `kind`, for what `GET /v1/exceptions` lists.
- **Order**: newest first by the record's own `ts`, then `seq`. `ts` is the sender's text: `since` and `until` compare it, and
  when a batch arrived does not matter. A record with no usable `ts` comes last and matches no `since` or `until`.
- **Answer**: `{stream, items, next}`. `stream` names the chain: `{id, origin, anchor_count, head, attested_count, diverged}`.
  Each item is the record as `/records` serves it, with its `assurance`. Pass `next` back as `after` (`limit` as on
  `GET /v1/evidence`).
- **Read on until `next` is null.** A page reads at most 20,000 rows of one index and applies the other filters to them, so it
  can be short, or empty, with `next` set.
- **What a filter cannot find**: a member that is missing, is not a string or is longer than 512 bytes is not indexed. The
  record is stored as it was sent and the other filters find it. A filter value over 512 bytes is `400`.

**`GET /v1/sync/streams/{id}/coverage`** takes `scope`, `names`, `from` and `to`, with the window rules of `GET /v1/coverage`.

- With `scope` it answers `{stream, statement, attested}`: the statement is built by the code that builds
  `GET /v1/coverage`'s, from the stream's records. `attested` is true only when the statement read a record and a verified
  checkpoint of the sender's covers every record it read.
- With `names=only` and no scope it answers `{stream, names}`, at most 1000 scope names. One of the two is required: there is
  no statement for every scope at once.
- A statement reads at most 10,000 records of a kind, the health look-back before the window included; past that it says
  `truncated` and is not `clean`.
- It takes the slots of `GET /v1/coverage`, and its cache when one is set.

**A diverged stream** is still answered, with `diverged: true`, and no statement of it is `clean`: the chain links hold, but
nobody can say which held record differs from the sender's. Neither route verifies: that is
[`clearance verify --stream`](receivers.md#verifying-a-mirrored-stream).

**Indexing.** A batch writes its index rows in the transaction that stores its records. Records that have none yet (held before
the upgrade, or taken by an older core after a rollback) are indexed by the core in the background after it starts, at most
1000 in a transaction, and a restart goes on where it stopped. **Until a stream's index is complete, both routes answer `503`
with `Retry-After`** and say how many of its records are done; they never answer from part of a stream. `/records` needs no
index. To rebuild an index, stop the core, empty both tables and start it.
