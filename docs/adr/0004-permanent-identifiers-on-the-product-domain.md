---
summary: "Decision: Clearance's permanent identifiers live under the clearancehq.dev domain, with legacy names readable through a migration window. Implementation pending."
brief: >-
  The ClearanceGrant API group, the gate's label and annotation prefix, the attestation predicate type host and
  the schema ids are written into clusters, signed statements and published schemas, so renaming them costs more
  with every install. The decision is that all permanent identifiers live under clearancehq.dev. One setting
  derives every name, product.Names is the only place a product name is spelled, and legacy names stay readable
  in three reversible steps so no running install flips at once. Verifiers accept the legacy predicate type
  forever, because signed packets carry it. When this record was written the mechanism was built but the default
  domain was unset; the pending work is setting it, regenerating schema ids and the contract, and moving the
  manifests.
audience: [author, operate]
depth: 3
component: core
---

# 0004. Permanent identifiers move to the `clearancehq.dev` domain

## Status

Accepted (implementation pending). The decision is made; the cutover that sets the domain has not merged.

## Date

2026-12-15

## Context

Clearance still carries the names of the platform it was first built in: the API group of the `ClearanceGrant` CRD,
the label and annotation prefix of the gate, and the host of the change-attestation predicate type and of the SDK's
schema `$id`s. Those are permanent identifiers: they are written into clusters, signed statements and published
schemas, so renaming them later costs more with every install. A product that other teams install should own the
names it puts into their clusters.

## Decision

Clearance's permanent identifiers (API group, label and annotation keys, predicate type host, schema `$id` base, the
reserved first-party kind prefix) live under the `clearancehq.dev` domain. The legacy names are kept readable through
a migration window so a running install is never forced to flip at once.

Where this stands today, as documented in `docs/product-domain.md`: the mechanism is built. One setting
(`product.DefaultDomain` in `internal/product/product.go`, `CLEARANCE_PRODUCT_DOMAIN`, the charts' `productDomain`)
derives every name, and `product.Names` is the only place a product name is spelled. `DefaultDomain` is still `""`,
so every install runs the legacy names; the legacy ones are spelled once, in `internal/product/product.go`
(`LegacyDomain`, `LegacyPredicateType`, `LegacySchemaBase`), and appear in the shipped manifests
`providers/argocd/crd/clearancegrant-crd.yaml` and `providers/argocd/crd/admission.yaml`. The migration runs in three
steps (both CRDs side by side, then primary, then the new group only), each its own release and each reversible by
setting the step back. Verifiers accept the legacy predicate type forever, because signed packets already carry it.

Setting `DefaultDomain` to `clearancehq.dev`, regenerating the schema `$id`s and the contract, and moving the
manifests is the pending work; `docs/product-domain.md` still says the domain is not chosen and is updated by that PR.

## Consequences

- New API groups, labels and annotations derive from `internal/product`; no new literal domain goes into code.
- The legacy names stay supported through the window and, for the predicate type, permanently.
- Until the cutover, code and docs that read as "the domain is not chosen" describe the state before this decision.
