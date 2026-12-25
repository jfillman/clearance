---
summary: "The sync protocol, by which a core holds records someone else wrote, in pages: routes, receivers, sender and verifier, search."
brief: >-
  The wire protocol and verifier library for a core to hold records someone else wrote, in pages: the routes with
  limits and errors; the two receivers; the sender and the pkg/syncverify verifier; and search and coverage over a
  mirrored stream. Links into the long page keep working: this page moves them to the new page that holds the section.
audience: [author, audit]
depth: 3
component: evidence
ids: [C-23]
---

# The sync protocol

A Clearance core can hold records that someone else wrote. The protocol is off by default, and its reference is split into the
pages below.

## The pages

- [The sync protocol: the routes, limits and errors](sync/routes.md): The sync protocol's routes and messages, registering a mirrored stream, limits, back-pressure and the error codes.
- [The sync protocol: the receivers](sync/receivers.md): How a core receives: the entries receiver and the mirrored-stream receiver, what they store, check and record.
- [The sync protocol: the sender and the verifier](sync/sender-and-verifier.md): The sender that mirrors a core's evidence chain to a receiver, and the exported verifier, pkg/syncverify.
- [Searching a mirrored stream, and its coverage](sync/search.md): Search and coverage over a mirrored stream (beta): two clearance-api reads of the records another core sent.

## Links to the old page

This page used to hold the whole reference. A link into one of its old sections, such as `/sync/#the-sender` or
`/sync/#the-entries-receiver`, moves you to the page that holds the section now. That move needs JavaScript; with it off,
pick the page from the list above.
