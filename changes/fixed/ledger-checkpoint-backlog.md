- The evidence ledger records a witnessed checkpoint however large the backlog of records waiting for one. Storing a
  checkpoint marked every record under it `checkpointed` in the same statement, so a large enough backlog made that
  statement exceed the store's statement timeout; it was cancelled and retried on every round, never succeeded, and
  the ledger stayed `stalled` (holding tier 3 changes with `CLEARANCE_LEDGER_TIER3_WAIT` on). The checkpoint is now
  stored on its own and the records under it are marked afterwards in batches of 5,000, so a backlog drains over a
  few rounds; tier 3 changes settle as soon as the checkpoint is stored. A `stalled` ledger's wait is now counted from
  the last stored checkpoint across a restart, and its detail names the last checkpoint failure.
