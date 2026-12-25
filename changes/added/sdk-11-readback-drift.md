- Readback and drift for CLI kinds (SDK-11, experimental;
  [cli-gate.md](docs/cli-gate.md#readback-and-drift-sdk-11-experimental)). A pack declares per item type the fields whose
  after-values matter (`itemTypes[].values`, a sensitive one compared by presence only); a description's item carries
  `valueDigests`, bound by its `merkle/1` digest only when non-empty (every existing vector unchanged; a new one). The
  CLI gate maps them with `describe.map.values`, and a `gate.yaml` `readback` block (`command` or `input`, `items`,
  `map`, `inventory: hold | dryRun`) makes `report` read the target back after an applied outcome, fold the pre-apply
  inventory and every change recorded applied on the target in chain order, and record `digest-mismatch` (this
  change's own items) or `untraced-apply` (a difference no cleared change explains), exiting 1. `clearance gate drift`
  records every difference from a local baseline and the changes applied since as one `drift` exception, naming the
  change that set the expectation. The core's `GET /v1/clearances?target=<scope>/<environment>&applied=true
  &since=&until=[&kind=]` (D-12) lists a target's applied changes in outcome order, for a principal its provider's
  `protection` entries name for the scope; the Go client gains `AppliedChanges`, and `sdk/gate` gains
  `Runner.AppliedChanges` and `Report.Addresses` (sent by `DigestMismatch` and `UntracedApply`). The Flyway example
  declares its value fields and reads back. `gate.yaml` `sensitive` lists secret fields' pointers: the gate sends `present`
  or nothing for them, and refuses a value before any request.
