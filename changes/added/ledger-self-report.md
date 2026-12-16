- The evidence ledger reports its own trouble without Prometheus. The core appends an `audit.event` record with `action`
  `ledger.state` when the ledger becomes `stalled`, `witness-unavailable` or `witness-rejected`, moves between those, or
  recovers (at most one a minute; nothing for `current` and `checkpointing`)
  ([core.md](docs/core.md#the-state-in-the-evidence-chain)). clearance-slack reads the core's `/readyz` and tells the `ops`
  channel once when the ledger becomes unhealthy, at once when it moves to `witness-rejected`, every `slack.ledgerReminderEvery` (new chart value, default `6h`,
  `CLEARANCE_SLACK_LEDGER_REMINDER`) while it stays so, and once when it recovers. Its message for a tier 3 change with
  `evidence_wait` now says that approvals are complete and the change waits for the ledger, and asks nobody to clear it;
  [consumers.md](docs/consumers.md#a-hold-that-waits-on-the-evidence-ledger) says other consumers must read that field.
