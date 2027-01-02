- The core asks for the caller's right before it reads the body on `POST /v1/clearances`, `POST /v1/clearances/{id}/outcome`,
  `POST /v1/provenance`, `POST /v1/sync/records` and `POST /v1/sync/checkpoints`. A caller without the right gets the refusal also when its
  body is not valid. On the sync routes a principal of no registered stream gets a 403 that says so, where a stream that is not registered
  was a 404 `unknown-stream`. For a caller with the right the answers are the same, except the words for too many records in one batch,
  which no longer give their number. `POST /v1/clearance-policy/explain` explains one description over 64 KiB at a time. Another one waits
  for it, and is a 503 with `Retry-After` after 5 seconds ([change descriptions](docs/change-description.md#explain-lint-and-test-beta)).
