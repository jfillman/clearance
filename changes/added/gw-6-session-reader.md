- Beta: a `session-reader` role for the evidence API, set by `CLEARANCE_API_SESSION_READERS` (chart: `api.sessionReaders`;
  principal globs, default none). A gateway that opens sessions reads `GET /v1/evidence`, `/v1/evidence/{seq}` and
  `/v1/evidence/counts` for the tasks it opened only: a task belongs to the caller of its first `session.open` record
  (the verified `caller.principal`, spawned sessions included). A record with no `task_id` is not visible to it. A glob of
  `*`, or with no literal character, is refused at start-up. The evidence schema describes `caller` (verified), additive,
  `x-clearance-revision` 10.
