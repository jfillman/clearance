---
summary: "Decision: a core with the ledger on asks its witnesses before its first write, and enters chain-suspect when records are missing."
brief: >-
  A database restored from an old copy looks healthy from the inside, so a core would write new records over the
  missing ones and sign them. The decision is that a core with the evidence ledger on asks every witness about the
  last witnessed checkpoint before its first write. Only the schema migrations come before. One finding from one
  witness puts the core in chain-suspect. A silent witness does not stop a start by default; the core keeps asking,
  and a setting makes it refuse writes until all have answered. The record says why the core does not simply refuse
  to start, and what a later change to the start must keep true.
audience: [author, audit]
depth: 3
component: core
---

# 0015. A starting core asks its witnesses before it writes

## Status

Accepted

## Date

2026-12-25

## Context

A restore from an old backup gives a chain whose every hash link is right. The core cannot see from its own database
that records are missing. If it writes, it makes a second history beside the one its witnesses cosigned. `clearance
restore verify` finds this, but only when somebody runs it, and an automated restore or a failover to an old replica
runs nothing.

Considered:

- **Refuse to start on a finding.** A pod that crashes has no `/readyz` and serves no reads, so the evidence for the
  investigation is out of reach and the reason is only in the log.
- **Ask when the log opens.** That is too late. By then the core has recorded cleared markers, its signing key and its
  directory, and may have made a new log key.
- **Always wait for every witness.** Then one witness that is down stops every start.

## Decision

A core with the ledger on asks every witness of its policy, all at once, about the last witnessed checkpoint in its
database.

- The question comes before the first write of a start. `pg.Options.BeforeWrites` (`internal/store/pg/pg.go`) runs it
  after the migrations and the start's verification; the store's own start writes are in `Store.Begin`, after it.
- One finding from one witness is enough: the core writes the chain-suspect marker and serves reads. It does not open
  the log, make a log key or start the sync sender (`internal/core/core.go`).
- A witness that does not answer is asked again. It gets no checkpoint of this process before it has been asked, and
  its answer is compared with the chain's length at the start, not with the length now
  (`internal/ledger/startcheck.go`).
- With `CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START` the store refuses every write until all witnesses have answered.
  Then the core takes up its work without a restart (`internal/core/startcheck.go`).

## Consequences

- A healthy start costs one more round trip to the witnesses, in parallel. A witness that hangs costs its timeout (20
  s).
- A new write at a start belongs after the comparison: in `Store.Begin`, or in the part of the core's start that a
  held core skips. `TestARestoredCoreWritesAndSignsNothing` compares the whole database before and after.
- The migrations stay before the comparison, because the checkpoint and the marker are in tables they create. So an
  old restored database is migrated even when the core then finds that records are missing.
- The size in a witness's answer is not signed. Whoever can answer in its place can make a starting core refuse
  writes, and can make it accept nothing.
- A log whose records are lost for good gets a new marker at every start with the ledger on. The way out is to turn the
  ledger off and clear the marker: the core then works without the ledger's protection (docs/backup.md). A way to
  continue the log under a new origin is not built.
- A database without a witnessed checkpoint gives no question to ask. A restore of a backup from before the first one
  starts and writes, whatever the witnesses hold.
- The comparison is by size, so a chain that lost records and has since grown past what the witness holds starts. The
  witness then refuses its next checkpoint, as before this decision.
- A finding in a core that already serves stops the log's signer, its requests and the sync sender before their next
  use.
