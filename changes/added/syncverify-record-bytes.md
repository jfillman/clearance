- `pkg/syncverify` has `RecordBytes`: a record's canonical JSON with its `hash`, the line a packet's
  `evidence/records.jsonl` has for it. A record whose hash does not match is an error
  ([docs/consumers.md](docs/consumers.md)).
