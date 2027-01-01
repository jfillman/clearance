- Argo CD plugin: without the agent an approved change syncs about three minutes after the approval, not four. The second
  wait Job waited two minutes for a grant after the first one had already done so. It now waits 40 seconds at most when the change was
  cleared before it started ([how long the Jobs wait](docs/gate/second-wait-job.md)). With the agent only a sync
  without hooks changes: it has the same 40 seconds then, not two minutes.
