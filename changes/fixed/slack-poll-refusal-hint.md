- clearance-api: a 403 on an observation read (`getCoverage`, `listExceptions`, the observation reads) refused to a
  machine principal by another role now also says what to configure: `a notifier may not call getCoverage; a machine
  poller also needs to be listed in CLEARANCE_API_OBSERVATION_READERS (chart: api.observationReaders)`. The status
  and the role model are unchanged. `clearance-slack` logs a refused alert poll at error level with that message once an
  hour per poll instead of a warning on every poll; `docs/slack.md` says all three lists are needed and has a
  troubleshooting entry for this refusal.
