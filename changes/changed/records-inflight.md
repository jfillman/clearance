- **Behaviour change:** `POST /v1/records` now bounds the writes it has in flight: at most 64 requests are in the duplicate
  lookup and the append at once, and a request waits at most 2 s for a slot (less when its own context ends). Without one
  the core answers `503` with `Retry-After: 1` and an error saying it is busy, and writes nothing, instead of letting
  every request wait out the 25 s handler deadline once the writer is past its capacity. The wait for the lock around the
  duplicate lookup now ends with the request's context too, so a request that gave up does no lookup. Settings
  `CLEARANCE_RECORDS_INFLIGHT` and `CLEARANCE_RECORDS_INFLIGHT_WAIT` (chart `core.recordsInflight.max` and `.wait`; `0`
  slots turns the bound off), the reason `busy` on `clearance_records_rejected_total`, and the gauge
  `clearance_records_inflight` on the core's metrics listener. A sender must treat a 503 with `Retry-After` as it treats a
  429: keep the record and send it again after the wait; one that does not loses the records it does not resend. Every
  sender in this repository does: the Go client waits it out without moving its breaker and then returns
  `*client.UnavailableError` with `RetryAfter`; the Python client does the same (`CoreUnavailable.retry_after`); the Argo CD
  agent, the Kubernetes and AWS collectors, the Traefik Hub adapter and the GRC push send the record again until it is
  written ([provider-protocol.md](docs/provider-protocol.md#a-busy-core)). **Client behaviour change, every call:** the Go
  and Python clients now treat any 503 that carries a `Retry-After` above 0 (on any route, from the core or a proxy in
  front of it) as an answer, not an outage: it is waited out within the retries and does not move the breaker, and past
  them it is still `ErrCoreUnavailable` / `CoreUnavailable`, now with the wait. A 503 without `Retry-After` is unchanged.
  A write whose own request ended while it waited (the client went away) is answered without being counted as busy. `tools/recordload` waits for the old witness to
  exit and its address to be free before it starts the next, and reports the p99 of refused writes.
