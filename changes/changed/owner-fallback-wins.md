- The owner fallback (`vocabulary.gateOwnerFallback`, `CLEARANCE_GATE_OWNER_FALLBACK`) is now used whenever it is set. Before,
  the first outside group replaced it on every install that had one. The first outside group still owns a change nobody names
  an owner for when no fallback is set. An install that sets both gets another owner group on such changes:
  [what to check](docs/upgrade/notes-by-release.md#owner-fallback-wins).
