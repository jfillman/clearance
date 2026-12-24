- Search and coverage over a mirrored stream (beta): `GET /v1/sync/streams/{id}/evidence` and
  `GET /v1/sync/streams/{id}/coverage` on clearance-api, for the stream's principals, readers and admins
  ([docs/sync.md](docs/sync.md#searching-a-stream-and-its-coverage)). Migration 9 adds two derived tables. With streams held,
  the core indexes them in the background after the first start, and both routes answer `503` until a stream is done. An
  install that manages its own database grants must add `clearance_sync_index` and `clearance_sync_index_state`
  ([docs/upgrade.md](docs/upgrade.md)).
