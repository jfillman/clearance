- The Terraform tier table runs on the kind engine (SDK-6): it is the rules and fixtures of the embedded kind
  `terraform-plan` (`builtin: true` dropped), and a `GatePolicy` that sets its own tier-3 types, tag-only fields or
  tier-2 types replaces the matching rules. No behaviour change: every recorded Terraform plan gives the same tiers and
  reasons, and `clearance hold`, `release`, `report` and `terraform/action.yml` are unchanged. `clearance kinds lint`
  and the conformance check `gate.kind-fixtures` now run the kind's 14 fixtures. One new refusal: a
  `workspaces.tiers` glob in `clearance.yaml` over 256 characters is `DG-POLICY`, and the file's schema refuses
  it too. Argo CD's `manifest-tree` stays in Go
  ([The terraform-plan subject](docs/gate/subjects.md#the-terraform-plan-subject-g-tf-1)).
