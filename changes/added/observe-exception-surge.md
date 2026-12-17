- Optional monitoring for the Kubernetes collector (Beta). With chart value `alerts.enabled` (default `false`; `alerts.labels` go on
  both objects) the `clearance-observe-k8s` chart renders a `PodMonitor` for the collector's `metrics` port, and with
  `alerts.exceptionSurge.enabled` (default `false`) a `PrometheusRule` with `ClearanceObserveExceptionSurge` (warning): one
  actor's `clearance_observe_exceptions_total` of the last hour, summed by exception and actor, above `alerts.exceptionSurge.factor`
  (default 10) times its hourly average of the last 7 days and above `alerts.exceptionSurge.minPerHour` (default 50), for 30
  minutes. Both need the Prometheus Operator's CRDs, and `alerts.enabled` without `metricsListen` fails the render. An actor with
  no history is at first held back only by `minPerHour`. Remove your own monitor for the collector when you turn this on, or each sample is
  counted twice. With the values unset the chart renders as before. See [observe-k8s.md](docs/observe-k8s.md#exception-surge).
