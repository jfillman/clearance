- Agent chart: with `alerts.enabled`, `metricsListen` and `optIn.enabled` all set, the chart now also renders a PodMonitor for the agent itself
  and the alert `ClearanceApplicationNotAdopted`. If you made a PodMonitor or ServiceMonitor of your own for the agent's `metrics` port, remove
  it: the samples are otherwise stored twice. The alert is right either way. Without one of the three settings nothing changes
  ([docs/gate/trust-model.md](docs/gate/trust-model.md#the-agents-metrics)).
