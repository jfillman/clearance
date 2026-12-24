- The apply path a gate declares (SDK-10, experimental, off by default; [cli-gate.md](docs/cli-gate.md#the-apply-path)).
  `clearance gate hold` sends `gate.yaml`'s `applyPath` (`github-environment`, `role-trust`, `admission`, `none`) as
  the registration's new optional `applyPath` (Go client `ChangeRequest.ApplyPath`, `sdk/gate`
  `Provenance.ApplyPath`). Before it writes, the core checks `github-environment` from the caller's verified GitHub
  Actions token and its own GitHub App's read of that environment's deployment protection rules. Every record of the
  change carries `apply_path` `{declared, status, environment, detail}`, claimed (evidence revision 16; the status is
  `claimed`, `failed` or `none`: a path the core saw hold is recorded `claimed` for now, a later version records
  `verified`), and so do the change's view (`apply_path`) and the packet's change rows (the PDF prints "no apply path" for `none`).
  The GitHub reads share one 5-second deadline; past it the path is recorded `claimed`.
  `CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH` (chart: `gate.requireVerifiedApplyPath`) is reserved: nothing is recorded
  verified yet, so the chart does not render and the core does not start with a value. The contracts move to
  clearance-core.json 1.4.0 and clearance-api.json 1.5.0 (additive).
  `clearance doctor gate --config gate.yaml` checks the path from the operator's side, including an AWS apply role's trust policy through `iam:GetRole`: `verified` only when nobody but that
  environment can assume the role, and `claimed`, naming each, when the trust also names other principals. That read adds the module `github.com/aws/aws-sdk-go-v2/service/iam` (D-11).
