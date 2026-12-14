- Metrics for the evidence ledger and the gate on the core's metrics listener (`CLEARANCE_METRICS_LISTEN`), Beta:
  `clearance_ledger_state{state}` (1 for the current state of `current`, `checkpointing`, `witness-unavailable`,
  `witness-rejected`, `stalled`), `clearance_ledger_pending_records`, `clearance_ledger_last_witnessed_timestamp_seconds`
  (read from the store at start, so it survives a restart), `clearance_ledger_tier3_wait` and
  `clearance_ledger_checkpoint_failures_total{reason}` (`witness-unavailable`, `witness-rejected`, `store`, `mark`),
  written only while the ledger is on, and `clearance_gate_holding{reason}` (`evidence-wait`, `approvals`), counted
  every 30 s by the expiry loop so a scrape never reads the store. With chart `core.alerts.enabled`, the core's
  `PrometheusRule` gains a `clearance-ledger` group: `ClearanceLedgerStalled` (the ledger `stalled`,
  `witness-unavailable` or `witness-rejected` for 15 minutes; critical with `CLEARANCE_LEDGER_TIER3_WAIT` on, warning
  with it off) and `ClearanceLedgerCheckpointFailing` (storing or marking checkpoints failing for 10 minutes; warning).
  No new chart value; `/readyz` is unchanged. [core.md](docs/core.md#metrics) lists every core metric and has the
  runbook for both alerts.
