---
summary: "Decision: while the core is 0.x, anything added or changed to a stable item makes a minor release; only fixes make a patch."
brief: >-
  Before 1.0, semantic versioning promises nothing, yet consumers need to know what a bump can contain, and
  patch releases are what operators apply without reading. While the core is 0.x, a release is a minor when
  anything was added or a stable item changed, meaning any added or changed changelog entry. It is a patch only
  for fixes and security entries with no new surface. A breaking change to a stable item is a minor, with a
  breaking entry and a note in the upgrade page. A patch release does not break a stable item, except that a
  security fix may narrow what one accepts. Beta items may change
  in any minor, and internal items carry no promise. From 1.0 a breaking change to a stable item is a major.
audience: [author, operate]
depth: 3
component: install
---

# 0007. Semantic versioning while the version is 0.x

## Status

Accepted

## Date

2026-12-15

## Context

Before 1.0, semantic versioning does not promise stability, but consumers of the images, charts, APIs and clients still
need to know what a version bump can contain. Patch releases are what an operator applies without reading.

## Decision

While the core is 0.x:

- A release is a **minor** when anything was added or a stable item changed: any entry under `changes/added/` or
  `changes/changed/` makes the next release a minor.
- A release is a **patch** only for fixes with no new surface (`changes/fixed/`, `changes/security/`).
- A breaking change to a stable item is a minor, with an entry under `changes/breaking/` and a note in
  `docs/upgrade.md`. Patch releases do not break a stable item, with one exception: a security fix may narrow what a
  stable item accepts. Its entry is under `changes/security/` and says what is refused now, and it has a note in
  `docs/upgrade.md` (`docs/consumers.md`, "While the core is 0.x").
- Beta items may change in any minor release with a changelog entry; internal items carry no promise.

From 1.0 the version follows semantic versioning and a breaking change to a stable item is a major
(`docs/consumers.md`). What is stable, Beta or internal is listed in `docs/consumers.md`.

## Consequences

- The next version is read off `changes/`: `go run ./tools/changelog` prints the section the next release gets
  (`tools/changelog/main.go`, `changes/README.md`).
- The patch rule is enforced (`CheckBump` in `internal/release/fragments.go`): `go run ./tools/changelog -release X.Y.Z`
  refuses a patch version when an entry is anything but `fixed` or `security`, and `go test ./internal/release/` checks
  the changelog section of the version in `VERSION`, so a release PR edited by hand fails CI. Releases before this
  record do not all follow the rule (0.69.1, for example, has `Added` and `Changed` sections) and are not rechecked.
- Patch release lines (ADR 0002) carry fixes only, cherry-picked from `main`.
