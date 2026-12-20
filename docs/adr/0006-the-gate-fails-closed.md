---
summary: "Decision: when Clearance cannot make a decision, the change is not allowed; the record lists the code paths and admission settings that enforce it."
brief: >-
  Clearance is in the path of every change and agent call, so an error, timeout, unreachable store or unloadable
  policy must not become a quiet allow. The decision is that when a decision cannot be made, the change is not
  allowed. The policy engine turns an invalid request or any evaluation error into a deny with rule R000, and a
  call owned by a bundle that failed to load is refused. An empty protected-environment list protects every
  environment, an error reading an agent's reported pairs counts as protected, and a person token with no usable
  sign-in time fails a freshness limit. Kubernetes admission policies set failurePolicy Fail, and the grant-
  expiry webhook renders Fail when enforcement is on.
audience: [author, audit]
depth: 3
component: gate
---

# 0006. The gate fails closed

## Status

Accepted

## Date

2026-12-15

## Context

Clearance sits in the path of every change and every agent call. A decision it cannot make (an error, a timeout, an
unreachable store, a policy it cannot load) must not turn into a quiet allow, or the control is only as strong as the
healthiest day of its dependencies.

## Decision

When a decision cannot be made, the change is not allowed. Where the code says so:

- The policy engine never returns an error to its caller. `Decide` in `internal/decide/engine.go` turns an invalid
  request or any evaluation error into a deny with rule `R000` (`policy-error`), "so a caller that acts on the response
  fails closed". A call owned by a bundle that failed to load is refused the same way (`degradedError`).
- An empty protected-environment list protects every environment (`internal/gate/protected.go`, `Protects`).
- An error reading the pairs an agent last reported is treated as "protected" (`reportedPairs` in
  `internal/gate/protection.go`).
- A person token with no usable sign-in time fails a freshness limit when one is set (`checkFresh`,
  `internal/gate/fresh.go`); a grant feed too large to re-sign goes stale and grant-sync stops (`internal/gate/feed.go`).
- Kubernetes admission: the `ValidatingAdmissionPolicy` objects in `providers/argocd/crd/admission.yaml` set
  `failurePolicy: Fail`. The grant-expiry webhook renders `Fail` when `grantExpiry.enforce` is true
  (`charts/clearance-argocd-agent/values.yaml`, `internal/providers/argocd/grantexpiry/webhook.go`).

## Consequences

Exceptions, stated honestly:

- Outage policy (`internal/gate/outage.go`): when a provider cannot reach the core, the baseline lets tiers 0 and 1
  through and records them as `deploy.degraded`; tiers 2 and 3 hold, and an unknown tier holds. A repo may only
  tighten it. This is an allow on purpose, with a record, so an outage of Clearance does not stop low-risk changes.
- A change to an environment the protected list does not name is cleared at tier 0 as `unprotected`, and recorded.
- The grant-expiry webhook defaults to audit mode (`enforce: false`, `failurePolicy: Ignore`).
- `Fail` makes the webhook a dependency of every write it matches; the manifests guard their CEL expressions with
  `has()` because an error there refuses requests cluster-wide.
