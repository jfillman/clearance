- A mirrored stream's registration takes an optional `readers` list (beta): callers that may read that stream and never write
  it. An update without the field clears the list. The `sync.stream.register` record names it, and migration 7 adds one
  nullable column. Upgrade a receiver before sending it the field ([docs/sync.md](docs/sync.md#registering-a-stream)).
  After a rollback and a return, send each registration again if a reader was meant to be removed
  ([docs/upgrade.md](docs/upgrade.md)).
