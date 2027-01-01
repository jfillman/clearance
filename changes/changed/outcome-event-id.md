- `source.event_id` of the Argo CD agent's `deploy.outcome` also has when the sync ended and a hash of its revisions
  (`<app UID>@<startedAt>@<finishedAt>@<hash>`). `source.operation` stays as it is. The upgrade reports no sync twice. But
  `--repost-on-start` records an Application's last outcome a second time as long as that outcome was reported before the upgrade. However
  often the agent has restarted, do not use it until each Application has synced again.
