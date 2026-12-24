- The apply path a gate declares (SDK-10, experimental, off by default; [cli-gate.md](docs/cli-gate.md#the-apply-path)).
  `clearance gate hold` sends `gate.yaml`'s `applyPath` (`github-environment`, `role-trust`, `admission`, `none`) as
  the registration's new optional `applyPath` (Go client `ChangeRequest.ApplyPath`, `sdk/gate`
  `Provenance.ApplyPath`). Before it writes, the core checks `github-environment` from the caller's verified GitHub
  Actions token and its own GitHub App's read of that environment's deployment protection rules. Every record of the
  change carries `apply_path` `{declared, status, environment, detail}`, verified (evidence revision 13), and so do
  the change's view (`apply_path`) and the packet's change rows (the PDF prints "no apply path" for `none`).
  `CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH` (`[<kind>:]<cluster>/<env>` entries; unset: none) refuses a registration at
  tier 2 and above whose apply path is not verified (`DG-APPLY-PATH`, 403). `clearance doctor gate --config gate.yaml`
  checks the path from the operator's side, including an AWS apply role's trust policy through `iam:GetRole`. That
  read adds the module `github.com/aws/aws-sdk-go-v2/service/iam` (D-11).
