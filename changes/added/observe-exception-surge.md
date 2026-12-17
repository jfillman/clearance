- An optional alert for what the Kubernetes collector finds (Beta). The `clearance-observe-k8s` chart renders a `PrometheusRule` with
  `ClearanceObserveExceptionSurge` (warning) when chart values `alerts.enabled` and `alerts.exceptionSurge.enabled` are both set
  (both `false` by default; `alerts.labels` go on the rule): one actor's `clearance_observe_exceptions_total` of the last hour,
  summed by exception and actor, above `alerts.exceptionSurge.factor` (default 10) times its hourly average of the last 7 days
  and above `alerts.exceptionSurge.minPerHour` (default 50), for 30 minutes. It needs the Prometheus Operator's CRDs, and
  `alerts.enabled` without `metricsListen` fails the render. An actor with no history is held back only by `minPerHour`. With the
  values unset the chart renders as before. See [observe-k8s.md](docs/observe-k8s.md#exception-surge).
