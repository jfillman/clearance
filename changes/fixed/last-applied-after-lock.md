- **A core that lost its database connection for a while now also catches up on which version each target runs.** It matters
  only when a core before 0.78.0 recorded an outcome in that time. Until now the newer core learned of it at its next start,
  and until then it could let the token of a running version lapse.
