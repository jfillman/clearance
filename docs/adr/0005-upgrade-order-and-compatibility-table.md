---
summary: "Decision: upgrade the core first, then providers and plugins, with compatibility kept as data in a table embedded in the binary."
brief: >-
  The core, its providers and the Argo CD plugin are released and upgraded independently, so a cluster runs a
  mix. A newer provider can send something an older core refuses; an older provider against a newer core is the
  case the core keeps working. The rule is to upgrade the core first and providers and plugins after, except
  that a provider a new core would refuse is upgraded first to a version both accept. Compatibility is data, not
  prose: internal/compat/compat.json records per release its schema version, minimum core and no-rollback flag,
  and per provider program the accepted range. It is embedded in the binary and published as a release asset.
audience: [author, operate]
depth: 3
component: install
---

# 0005. Upgrade order and the compatibility table

## Status

Accepted

## Date

2026-12-15

## Context

The core, its providers and the Argo CD plugin are released and upgraded independently, so at any moment a cluster
runs a mix. A newer provider can send something an older core refuses (a new action field, a new proposer kind); the
reverse, an older provider against a newer core, is the case the core is built to keep working.

## Decision

Upgrade the core first, then providers and plugins. A provider that a new core would refuse is upgraded before the
core, to a version both accept. Compatibility is data, not prose: `internal/compat/compat.json` holds, per release, its
`schema_version`, `min_core`, `no_rollback` flag and, per provider program, the accepted range (`min` inclusive,
`max` exclusive). It is embedded in the binary (`internal/compat/compat.go`), published as a release asset and served
at `GET /v1/version`.

It is used in three places, as documented in `docs/upgrade.md`:

- The core refuses a provider outside its range with HTTP `412` and code `provider_version_unsupported`
  (`CodeProviderVersion`, `ProviderHeader` `Clearance-Provider: <program>/<version>`).
- `clearance upgrade check` (`cmd/clearance/upgrade.go`, `internal/upgrade`) reads the table.
- The upgrade gate: `.github/workflows/upgrade.yaml` (`tools/upgrade-test/run.sh`) upgrades the previous release to
  the candidate and then tests the rollback the table promises or the refusal and restore, and `release.yaml` runs
  it before anything is built. It also runs on pull requests that touch `internal/store/**` or `internal/compat/**`.

## Consequences

- A release that changes what it accepts or ships a contract migration updates `compat.json` in the same PR.
- The table cannot see every ordering constraint: where a provider has no upper bound, the order is the operator's
  to keep. `docs/upgrade.md` names the cases (core before observe-k8s for 0.66.0, core before the Argo CD plugin for
  0.70.0).
- Rollback past a `no_rollback` release is a restore of the pre-upgrade backup, never a downgrade.
