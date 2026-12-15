- Gate: a change whose app has no owner group (no owner in the request or the directory, no
  `CLEARANCE_GATE_OWNER_FALLBACK`, no outside group) is still registered, with a warning in the core's log, and its
  change summary on `deploy.*` records and `clearance` stream events carries `ownerMissing: true`. A clear that needs
  its owner seat is refused `DG-NO-OWNER` (403), naming the app and the fix: set the app's owner in the directory and
  register the change again ([directory.md](docs/directory.md#an-app-with-no-owner)). Tier 0 changes clear as before.
