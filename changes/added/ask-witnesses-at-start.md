- A core with the evidence ledger on now asks its witnesses before its first write whether they cosigned records its
  database lacks. A database restored from an old copy then starts in chain-suspect: it writes no record, signs nothing,
  and the marker names the witness. A witness that does not answer holds nothing up: the core keeps asking, and a later
  finding acts the same way. `/readyz` reports the result in `ledger.comparison`
  ([docs/core/ledger.md](docs/core/ledger.md#the-witnesses-are-asked-at-every-start)).
- Chart value `ledger.requireWitnessAtStart` (`CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START`, default `false`): after a
  start the core refuses every write until each witness has answered.
