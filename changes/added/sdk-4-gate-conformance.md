- Beta: `clearance conformance --role gate --kind manifest-tree|terraform-plan [--level L1|L2]`, a third role of the
  conformance suite for a deployment gate of one subject kind (SDK-4). It runs the deployment role's assertions on
  changes of that kind, then refusal (supersession, a replayed clearance and token, an artifact changed after it was
  cleared, a wait that ends with no decision), describe determinism, outcome mismatch (`digest-mismatch`), redaction
  of a value seeded into the artifact, the kind's fixture tests and, at L2, the outage rule at every tier and the
  `deploy.degraded` report after recovery. The report names the level reached (`kind`, `level`, `want`; levels are
  never written into evidence records) and the run passes when the gate reaches `--level`. The new assertion ids and
  their levels are in `testdata/conformance/assertions.json`; the runtime and deployment roles are unchanged. The
  Terraform gate reaches L2 for `terraform-plan`.
- Beta: `sdk/gate/gatetest`, the gate SDK's test kit: `gatetest.Run` runs the gate role against a gate built on
  `sdk/gate` from `go test`, with the suite's in-memory core, an outage and a slow core, and fails the test below the
  level asked for. The SDK's example gate reaches L2 under it.
