- The Go gate SDK, package `sdk/gate` (beta): a gate implements `Gate` (`Describe`, `Provenance`) and optionally
  `Applier`; the package registers the change, waits on the resumable long-poll (a timeout is never a decision),
  verifies the clearance token and the signed grant feed against `GET /v1/keys` (refetched once on an unknown key id),
  signs in with a service-account token or GitHub Actions or GitLab CI OIDC, follows the outage rule (hold for an
  unknown tier), and sends `deploy.exception` and `deploy.degraded` reports through a durable outbox replayed in
  order. Until the core loads kind packs it registers `manifest-tree` and `terraform-plan` descriptions only.
  `sdk/gate/example` is a whole gate built from it. `docs/gate-sdk.md`.
