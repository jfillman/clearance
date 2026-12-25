---
summary: "Restoring Clearance from a backup, what a chain that disagrees with a checkpoint does, and recovering from chain-suspect."
brief: >-
  This page covers what a restore does with the verified checkpoints, the start refusal when the chain and a
  signed checkpoint disagree, and recovering a core that is in chain-suspect: it stays so across restarts until an
  operator clears it.
audience: [operate]
depth: 3
component: install
---

# Upgrading: restoring a backup and recovering from chain-suspect

## Restoring from a backup

From release 0.65.0, a restore of the whole database also restores `clearance_verified_checkpoints` as it was when the backup was
taken, so the checkpoints match the chain and the next start does not refuse. The start refuses only when the chain and its
checkpoints no longer match: `clearance_evidence` was restored or truncated without the checkpoint table (a table-level restore, or
a copy of the evidence table into a database that keeps its own checkpoints), or the checkpoint table comes from a newer copy than
the evidence. The refusal reads:

```
pg: the chain is shorter than a signed verified checkpoint: it was truncated or restored from an older copy
```

The refusal is expected in those cases. `clearance_verified_checkpoints` holds checkpoints the core signed for records the
chain no longer has, and the core cannot tell a restore from a truncation. This recovery is for that refusal only (a chain
shorter than a checkpoint). If you restored a shorter chain on purpose, delete the checkpoints past the restored chain's length,
then start the core again:

```sql
DELETE FROM clearance_verified_checkpoints
WHERE count > (SELECT coalesce(max(seq) + 1, 0) FROM clearance_evidence);
```

The next start uses the newest remaining checkpoint, or verifies from genesis if none is left, and then writes a new one. As after any
restore, run `clearance chain verify` (with `--anchor <count>:<head>` from a checkpoint you trust). Its head is the last record's
hash, not a ledger root: with the evidence ledger on, the core compares the restored chain with the last witnessed
checkpoint's root itself (at a start from genesis, otherwise in the first background pass), as described below.

### A chain that disagrees with a checkpoint

At start the core takes the newest verified checkpoint whose signature verifies with a key it holds and reads the stored `hash`
column of the record that checkpoint ends at (seq `count - 1`). When that hash is not the checkpoint's head, the start refuses:

```
pg: the chain disagrees with a signed verified checkpoint: a record it covers was changed (checkpoint count=N: record N-1)
```

This is a mismatch at the checkpoint's boundary row only. It follows a copy of the evidence table from another chain (or from
another point of a diverged one) whose length still reaches the checkpoint, or an edit of that row's hash. An edit of a record's
payload that leaves its `hash` column alone, or of any record below the boundary, does not cause this refusal: the start does not
re-read those records, and the background verification finds them instead (chain-suspect, [core.md](../core/store.md#the-store-internalstore)).
Deleting the checkpoints past the chain's length does not clear this refusal, and deleting the checkpoint is not a fix: it removes
the evidence that the chain changed. Treat it as a finding:

1. Stop writers and keep the database as it is for investigation (take a copy before changing anything).
2. Read the anchor the refusal names. The core verified that checkpoint's signature before it refused, so its count and head are
   what the core itself once verified:

   ```sql
   SELECT count, head FROM clearance_verified_checkpoints WHERE count = N;
   ```

3. Check this database and each backup you hold against it, read-only:

   ```
   clearance chain verify --dsn <read-only DSN> --anchor N:<head>
   ```

   It re-hashes the chain from genesis. `ok <count> head <hash>` means the chain verifies and its first `N` records are the ones
   the checkpoint signed; it says nothing about the records after them, so a copy with a different, validly re-hashed suffix also
   prints `ok`. `bad seq S: ...` names the first record that does not verify (an edited row). `history rewritten: anchored head
   does not match` means the chain is valid but its first `N` records are not the signed ones; it does not say where they differ.
   The head `chain verify` prints is the last record's hash, comparable only with another chain head; it never equals the root in
   a witnessed ledger checkpoint, which is a Merkle root over the record hashes.
4. Restore the whole database (evidence and checkpoint tables together) from a backup you trust for reasons of its own (where it
   was kept, when it was taken) and that printed `ok`; the anchor checks only its prefix. Then start the core. With the evidence
   ledger on, the core checks the chain against the witness: it reports `ErrRootMismatch` if the root of the chain's first
   *size* records, *size* being the last witnessed checkpoint's, differs, and `ErrChainBehind` if the chain is shorter
   ([core.md](../core/ledger.md#the-volume-and-rebuilding-it)). A chain shorter than the checkpoint is refused at the start. The root
   is checked at the start, which then refuses to serve, only when the store started from genesis; when it started from a
   verified checkpoint the start serves at once and the root is checked by the first background verification, which runs
   at once: do not accept the restored service until that pass has passed (`clearance_chain_verified_count` above 0, or the
   log line `store: background chain verification passed`) and `/readyz` does not answer `chain-suspect`. Records after the witnessed size, and after the newest
   checkpoint that fits, are checked by nothing but their own hashes. No offline command computes the ledger root yet.
5. With no backup that holds the anchored chain, keep this database as the finding: the anchor shows that the chain differs, not
   where, and no tool today finds the first differing record without a copy of the original. To run on this chain anyway (a
   decision to record), run `chain verify --anchor <count>:<head>` for each stored checkpoint and delete the ones that do not
   print `ok`; the core then verifies from the newest remaining one, or from genesis. With the ledger on, if the chain differs
   within the witnessed size, this does not restore service, and no recovery from a witnessed-root mismatch is documented yet.
   What happens depends on the start. From genesis (no checkpoint remains), the start refuses with `ErrRootMismatch`. From a
   checkpoint (an older matching one remains) the start serves only if the retained volume passes its startup audit: a rewrite
   inside the audited range (from that checkpoint's count) is refused at start as `AlteredRow`. An empty or lost volume is rebuilt
   from the rewritten chain, and a rewrite below the audited range is not read at start; in those cases the start serves, and
   the first background pass then reports `ErrRootMismatch` and the core enters chain-suspect (`/readyz` answers
   `chain-suspect`). Do not count a started core as proof that the chain matches the witness.

## Recovering from chain-suspect

A core in chain-suspect (`/readyz` 503 `{"state":"chain-suspect","seq":N,"reason":"..."}`, `clearance_chain_suspect` 1, every
write 503) stays so across restarts: the finding is a row in `clearance_chain_suspect`, and only an operator clears it. (If the
core's log says the marker was not written, the barrier lasts only until that core stops and a restart can start writable: investigate
before any restart.) A PreSync `clearance-wait` that can read the core's `/readyz` stops at once with exit 2 and prints
`clearance-wait: the core is in chain-suspect (first bad record seq N: <reason>); ...` to stderr. Through the chart's core Service
a chain-suspect core is out of the endpoints (its `/readyz` answers 503), so the wait times out (exit 2) without that reason, unless
it reads `/readyz` through the core's `<core name>-status` Service (the `clearance` chart renders it, with
`publishNotReadyAddresses: true`): set `http://<core name>-status.<namespace>.svc:<port>` when the wait runs in the core's cluster;
across clusters the wait needs a route to that Service, which the operator provides. Set it in this order: first the agent chart's
`waitJob.statusURL` (it updates the admission policy's pin), and let that roll out; then the plugin's `CLEARANCE_STATUS_URL`, the same
value. A wait Job with the third variable is refused by the policy until the pin exists (in Deny mode, `gate.enforce: true`; in Warn
mode it is admitted with a warning); Jobs without it stay exempt while the pin is active. With `tls.plainHttp` false the status
Service has no HTTP port: use `https://<core name>-status.<namespace>.svc:<https port>`. The chart's certificate (cert-manager) names
that Service; a certificate you supply (`tls.existingSecrets.core`, with `tls.certManager.enabled` false) must include `<core name>-status.<namespace>.svc` (and the other forms you use),
or the wait's hostname check fails and it reads no reason. Verify the HTTPS status URL before turning HTTP off, from a pod with the CA:
`curl --cacert <ca.crt> https://<core name>-status.<namespace>.svc:<https port>/readyz` answers 200 or 503, not a TLS error. A wait that reaches the core pod directly (for example via port-forward) also stops at once. In every case no decision can be recorded
until the steps below are done, and a new sync waits again afterwards ([The PreSync wait](../gate/plugin.md#the-presync-wait)). The recovery:

1. **Investigate.** Keep the database as it is (take a copy first). Read the evidence on the pod itself (the 503 takes it out of
   its Service; use `kubectl port-forward`), and check the chain read-only: `clearance chain verify --dsn <read-only DSN>`, with
   `--anchor <count>:<head>` from a checkpoint you trust ([A chain that disagrees with a checkpoint](#a-chain-that-disagrees-with-a-checkpoint)
   shows how to read one). With the ledger on, its witnessed checkpoints are the reference a database-level rewrite cannot match.
2. **Restore if needed.** If the chain was changed, restore the whole database from a backup you trust
   ([Restoring from a backup](#restoring-from-a-backup)). A backup taken before the finding has no marker; a backup taken after it
   still has the uncleared row.
3. **Clear with a reason.** Say what was investigated and what was done:

   ```
   clearance chain clear-suspect --dsn <DSN> --reason "seq 41 rewritten by a migration script; restored from the 02:00 backup, chain verify ok (evidence chain and --anchor head)" [--by <name>]
   ```

   It needs a writable DSN (the core's), refuses an empty reason and changes nothing then, and prints each marker it cleared.
   On a restored backup that has no uncleared marker (one taken before the finding), the command clears nothing and records
   nothing: it prints "no chain-suspect marker to clear" and exits 0, so keep the reason in your own records. On a backup taken
   before migration 6 the `clearance_chain_suspect` table does not exist: the command fails (exit 1) and records nothing. Keep
   your investigation notes outside the restored database.
   It does not stop the core, and a running core stays in chain-suspect until it restarts. `chain verify` checks the evidence chain
   and, with `--anchor`, its head against the checkpoint you give it; it does not compare the chain with the witnessed ledger, so
   name only the checks you ran.
4. **Restart the core.** A start that succeeds with no uncleared marker left records each clear in the chain (one `audit.event`, action `chain.suspect.cleared`, holding the
   finding and the clear). If that append fails, the start logs the error and goes on without it: the clear is not in the chain
   yet, and the next start tries again, so check the start's log for "was not recorded in the chain" and for "the cleared chain-suspect markers could not be read" (the markers could not be read at all; the next start tries again). The start then runs the usual checks: the start's own verification and, at once after a start from a
   checkpoint, the first background pass. A clear is not a verdict on the chain, and what a record that is still bad does
   depends on where it lies:
   - a bad record in the range the start verifies (after the newest checkpoint that verifies, or anywhere on a start from
     genesis) **refuses the start** with that record's error; no marker is written, so look at the failed start's log, not at `/readyz`;
   - a bad record only the background pass finds puts the core in chain-suspect again, with a new marker;
   - a tail rewritten consistently (every hash link valid) above the newest signed checkpoint and outside the witnessed
     ledger's coverage passes both checks and is not found again: after the clear the core accepts writes and can sign a
     checkpoint over it. Clear only when you have established that the tail is genuine (restored from a trusted backup, or
     checked against evidence outside the database).
