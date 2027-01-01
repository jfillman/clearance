---
summary: "Each decision is a hash-chained record; a packet carries a period's records and proofs so an auditor can verify offline. Exit 2 is no pass."
brief: >-
  Every decision and outcome is one record, and each record carries the hash of the one before, so a changed record
  breaks the chain, unless someone recomputes every later hash. With the ledger on, each hash also goes into a transparency log that a witness Clearance does not
  run countersigns. The clearance packet job writes a date range's records, inclusion proofs and attestations into a
  directory. clearance verify checks it on a machine with no access to Clearance and exits 0 when everything passed,
  1 when something failed, and 2 when nothing failed but something could not be established.
audience: [audit, operate]
depth: 2
component: evidence
---

# The evidence chain and packets

*Following along? Go back to [step 9](follow-along.md#step-9).*

<figure class="clr-diagram" markdown>
![The evidence chain and an offline verify](../visuals/evidence-chain.svg)
<figcaption>The evidence chain, and how a packet verifies on a machine that cannot reach Clearance.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Each record carries the hash of the one before. With the ledger on, each hash goes into a transparency log whose checkpoints a witness countersigns. The packet job writes records, inclusion proofs, the log keys, the witness policy and attestations, and the checkpoint when the ledger is on. clearance-verify checks the packet offline and exits 0, 1 or 2 (2 also for a usage error, and for a packet with no checkpoint).
</details>
</figure>

## Make a packet and check it

**What you do.** In a clone of the Clearance repository, make a packet from its sample chain. For a live install, put
`--dsn "$CLEARANCE_DSN"` in place of `--file`.

```shell
clearance packet --file internal/evidence/testdata/python-chain.jsonl --out ./packet --from 2026-01-01 --to 2026-12-01
```

**What you should see.** The files and the records pass. The sample has no witness, so the packet is not fully verified, and the exit
code is **2**, which is not a pass.

```shell
clearance verify ./packet; echo "exit $?"
```

```text
...
  [PASS] manifest: <n> files, every SHA-256 matches
  [PASS] records: hashes and chain links: 4 records, every hash recomputes from the original, adjacent seqs are linked, ...
  [NOT CHECKPOINTED] ledger checkpoint and witnesses: ...
...
exit 2
```

**If you do not.** The folder after `--out` must be new or empty. `[FAIL]` and exit 1 mean that something was changed: do not
rely on the packet.

**Read more:** [verifying a packet offline](../verify.md)

## What it is

The **evidence chain** is one hash-chained record per decision and outcome, in Postgres, written only by the core. An
**evidence packet** is the answer to an auditor's question about a period: what changed, who or what cleared it, what
landed uncleared, and how you know you would have seen it. It is built from the chain and nothing else, as canonical
`packet.json` with CSV and PDF views.

## When you need it

For an audit or a customer review, or to prove after an incident that a record was not changed. Verification needs no
access to Clearance. A hash chain alone cannot prove that: someone could rewrite a record and recompute the later hashes. The
proof is a checkpoint, checked against log keys and a witness policy you trust. Give them to the check as
`--log-keys log-vkeys.txt --witness-policy witness-policy.txt`. Exit 0 is verified, 1 is failed, 2 is not established.

## Three things that go wrong

!!! warning "Caution: three things that go wrong"
    1. **Reading exit 2 as a pass.** It means nothing failed but something could not be established: a trust input
       missing, no checkpoint, keys taken from the packet. Read the report's last lines.
    2. **Letting the packet vouch for itself.** Without `--log-keys` and `--witness-policy`, the verifier uses the
       packet's own copies and labels them SELF-VOUCHED. Without `--trust-root`, keyless attestations are NOT CHECKED.
       Supply all three from a source you trust.
    3. **A packet that will not open for a recipient.** A delivery has a window and a scope:
       [PK-NOT-YET](../e/PK-NOT-YET.md), [PK-EXPIRED](../e/PK-EXPIRED.md) and
       [PK-SCOPE](../e/PK-SCOPE.md) say which. A window over 366 days is refused when you build the packet, and a chain
       that does not verify makes no packet.

## Go deeper

- [The evidence record](../evidence.md) and [the sync protocol](../sync.md)
- [The evidence packet](../packet.md)
- [Assurance providers and receipts](../assurance.md), [the sampling call](../sampling.md) and
  [the verification statement](../statement.md)
