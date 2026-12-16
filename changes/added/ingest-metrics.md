- Metrics for what is written to the evidence chain, and for what the Kubernetes audit collector takes in and drops (Beta).
  The core's metrics listener gains `clearance_records_written_total{kind,source}`: records appended, by record kind and by the
  registered provider that wrote them (`core` for the core's own); a de-duplicated repeat is not counted. `observe-k8s` gains
  an opt-in, unauthenticated `/metrics` listener (`--metrics-listen`, `CLEARANCE_OBSERVE_METRICS_LISTEN`; chart
  `metricsListen` and `networkPolicy.metricsFrom`; off by default) with events received, events filtered by rule, exceptions by
  exception, object kind and actor (the first `metrics.labelLimit` kinds and actors, default 20, get their own series and the
  rest count as `other`), and the queue's size and oldest event. An optional warning in the core chart,
  `ClearanceExceptionSurge` (`core.alerts.exceptionSurge.enabled`, default `false`, with `.factor` and `.minPerHour`), fires
  when the `deploy.exception` records of the last hour are far above the average of the last 7 days; it needs 7 days of
  Prometheus retention. With the new values unset, both charts render as before. See
  [core.md](docs/core.md#exception-surge), [observe-k8s.md](docs/observe-k8s.md#metrics) and the runbook entry on
  [finding a noisy actor](docs/observe-k8s-runbook.md#8-which-actor-is-noisy-and-the-rule-to-write).
