- Gate SDK (`sdk/gate`): `Run` now sends the report of an outage before it returns, when the core is back by then. Before,
  the client's circuit breaker was usually still open at that point, so `Run` returned at once and the `deploy.degraded`
  report waited in `OutboxDir`; a CI job that does not keep that directory lost it. A gate that ends in an outage can now
  return up to 7 seconds later. `OutboxDir` must still outlive the job, because a longer outage leaves the report there
  (#674).
