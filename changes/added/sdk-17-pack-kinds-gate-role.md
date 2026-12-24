- Beta: the conformance suite's gate role takes a kind loaded from a signed pack (SDK-17). With the run's packs in
  `conformance.Options.KindPacks`, `Kind` may name a kind in them: the harness loads the packs as the core does, the
  gate declares the `described` flow, it is asked for changes of tiers 1 to 3 (and 0 when the kind has an item rule of
  tier 0), `gate.kind-fixtures` runs the loaded pack's own fixture tests, and `gate.describe-deterministic` checks
  that each `merkle/1` root recomputes. Both CLI gate examples (`examples/gates/flyway`, `examples/gates/helm`) reach
  L1 for their pack kinds through the real `clearance gate hold`, `release` and `report`. `clearance conformance` has
  no flag for kind packs yet, so a pack kind's run is from Go.
