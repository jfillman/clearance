- The generic CLI gate (SDK-8, beta; [cli-gate.md](docs/cli-gate.md)): `clearance gate hold`, `release`, `report` and
  `run`, configured by a `gate.yaml` (`clearance.gate/v1`, `schemas/gate.schema.json`). A dry run's output (or a
  file) is mapped to a change description in CEL with the kind library; the bound files and the redacted output are
  digested into the fact `bind`; `release` describes and binds again and refuses unless the change is cleared, its
  root is the cleared root and its token verifies; `report` posts `deploy.outcome` with the applied digest (`mode`
  `steps` or `run`) and records `digest-mismatch` when the bound files changed or a bound file is gone after the hold
  (the outcome is still posted, then exit 1). Exit codes are the Terraform gate's (0 cleared, 3 holding, 1 refused or
  unreachable, 2 usage). The `gate` action (`gate/action.yml`) is experimental.
  Two examples under `examples/gates/`, Flyway and Helm without Argo CD, each with a `com.example.` pack.
- Evidence schema revision 13 (additive): `outcome.mode` (`steps` or `run`) and `outcome.exit_code` (integer), the CLI
  gate's members of a `deploy.outcome`'s `outcome`, both claimed ([evidence.md](docs/evidence.md)).
- The Go gate SDK registers a change of a kind loaded from a pack as its description, verifies its token against the
  description's root, and gains `Runner.Outcome` (a `deploy.outcome` through the outbox) and `Runner.Clearance`.
  `ErrKindNotRegistrable` is deprecated: nothing returns it. The Go client's `ChangeRequest` gains `Description`
  (the request then carries no `treeDigest` key).
- The conformance harness gains the deployment flow `described` and `Options.KindPacks`, for a gate whose kind is
  loaded from a signed pack.
