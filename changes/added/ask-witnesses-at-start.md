- A core with the evidence ledger on now asks its witnesses before its first write whether they cosigned records its
  database lacks. A database restored from an old copy then starts in chain-suspect: it writes no record, signs nothing,
  and the marker names the witness. A witness that does not answer holds nothing up: the core keeps asking, and a later
  finding acts the same way. With no witnessed checkpoint in the database nobody can be asked: a restored
  backup that has none starts and writes, also with the setting below, and the core logs a warning. `/readyz` reports the result in `ledger.comparison`, and in chain-suspect the record and the reason instead
  ([docs/core/ledger.md](docs/core/ledger.md#the-witnesses-are-asked-at-every-start)). If
  `/readyz` says `witness-rejected` or `stalled` before you upgrade, read
  [the upgrade note](docs/upgrade/notes-by-release.md#witnesses-at-start) first.
- A sync sender stops when a witness finds that records are missing: it sends no more of that chain (`stopped_code`
  `chain-suspect`).
- Chart value `ledger.requireWitnessAtStart` (`CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START`, default `false`): after a
  start the core refuses every write until each witness has answered.
