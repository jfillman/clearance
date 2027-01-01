- `clearance verify` no longer fails a packet made before 0.64.0 because it does not list the coverage state `recorded-not-gated`, which
  that release added. A state that the packet does not list, and that no record has, is no failure by itself: the report names it. When a
  record has it, the packet fails as before.
