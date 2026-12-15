- `docs/install.md` now lists the `ledger.*` values and has an "Install a witness" section (keys, the `clearance-witness`
  chart, the witness policy, the egress rule). The ledger runbook in `docs/core.md` no longer says a witness outage shows
  in `ledger:` log lines: it shows in the transparency-log library's lines, and `/readyz`, `clearance_ledger_state` and
  `ClearanceLedgerStalled` are the signals to watch.
