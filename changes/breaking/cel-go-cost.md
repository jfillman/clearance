- **An install with rules of its own must check them before it upgrades: a rule near its cost limit can now be refused.**
  The CEL library is `cel.dev/cel-go` v0.33.5 (before, `github.com/google/cel-go` v0.31.0), and it estimates the worst-case
  cost of some expressions higher. The limits are unchanged. With a policy bundle that is refused, the core does not start,
  and the chart stops the old core before it starts the new one. An observer whose rule set is refused does not start
  either. A kind pack has no estimate at load, and its rules are cut off at the same limit as before: a rule that is
  cut off raises the change to tier 3, held for a person, and never lets it through. No rule that ships
  with Clearance is near its limit, and none decides differently.
  [How to check your rules](docs/upgrade/notes-by-release.md#check-your-own-rules-cel)
