- **An install that sets both an owner fallback and an outside group must check that the fallback group has people in it.** The
  fallback (`vocabulary.gateOwnerFallback`, `CLEARANCE_GATE_OWNER_FALLBACK`) now owns every change nobody names an owner for.
  Before, the first outside group replaced it whenever there was one. If nobody is in the fallback group, such a change cannot
  get its owner clear and stays held. With no fallback set, the first outside group owns the change, as before.
  [What to check](docs/upgrade/notes-by-release.md#owner-fallback-wins)
