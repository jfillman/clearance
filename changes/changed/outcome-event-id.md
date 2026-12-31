- `source.event_id` of the Argo CD agent's `deploy.outcome` also has when the sync ended and a hash of its revisions
  (`<app UID>@<startedAt>@<finishedAt>@<hash>`). `source.operation` stays as it is. The upgrade reports no sync twice, but do not use
  `--repost-on-start` in the first start after it: the core would record each Application's last outcome a second time.
