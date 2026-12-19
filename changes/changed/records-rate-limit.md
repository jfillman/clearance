- **Behaviour change:** `POST /v1/records` now limits each authenticated sender (the principal a registered provider is
  matched by): by default 50 records a second with a burst of 500. Over it the core answers `429` with `Retry-After`
  (whole seconds) and an error naming the limit, and writes nothing. A sender must keep the record and send it again
  after the wait; one that ignores `Retry-After` loses the records it does not resend. Settings `CLEARANCE_RECORDS_RATE`
  and `CLEARANCE_RECORDS_BURST` (chart `core.recordsRateLimit.perSecond` and `.burst`; a rate of `0` turns the limit
  off), and the counter `clearance_records_rejected_total{source,reason}` (reason `sender-rate`) on the core's metrics
  listener. Every sender in this repository honours it: the Go client waits a `Retry-After` of up to 10 s itself and
  then returns `client.ErrRateLimited` with `APIError.RetryAfter`; the Python client does the same
  (`CoreRequestError.retry_after`); the Argo CD agent, the Kubernetes and AWS collectors, the Traefik Hub adapter and the
  GRC push wait and send the record again until it is written ([provider-protocol.md](docs/provider-protocol.md#the-records-rate)).
