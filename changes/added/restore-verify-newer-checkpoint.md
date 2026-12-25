- `clearance restore verify --checkpoint <file>` (beta) checks a restored database against a newer checkpoint of its
  log than the one it holds, for example `ledger/checkpoint.txt` of an evidence packet. A backup taken after the last
  records and before their checkpoint was stored can now pass. `--log-keys <file>` gives the log's public keys when
  the database holds none (key source `file`). A file that cannot be used is refused (`REFUSED`, exit 2) and nothing
  is recorded; a chain that does not hold what a good file covers is a finding, recorded as a chain-suspect marker.
  Without the options only two failure messages change: they now name `--checkpoint`
  ([binary-api.md](docs/core/binary-api.md#check-a-restore-against-a-newer-checkpoint)).
