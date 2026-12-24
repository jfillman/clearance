- **A held model change names only a model that ran (CF-45).** The reason of an Argo CD plugin's held model change
  (CF-43) said `model changed from` the newest registered model of the object, even one whose change was held and then
  denied, expired or superseded, so it never ran. It now reads the newest registration whose change was ever cleared (a
  change cleared and later superseded counts) or that was recorded in record-only mode. The store keeps whether a change
  was ever cleared (`clearance_changes.ever_cleared`, migration 7, `change-ever-cleared`, an expand migration); the
  changes already there are backfilled in the background after the core starts. No evidence or API change.
