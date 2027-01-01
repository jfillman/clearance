- `clearance verify` no longer fails a packet made before 0.64.0 because it does not list the coverage state `recorded-not-gated`, which
  that release added. When no record has a state that the packet does not list, the check passes and the report names the state. When a
  record has it, the packet fails as before.
