# 0007. Semantic versioning while the version is 0.x

## Status

Accepted

## Date

2026-12-14

## Context

Before 1.0, semantic versioning does not promise stability, but consumers of the images, charts, APIs and clients still
need to know what a version bump can contain. Patch releases are what an operator applies without reading.

## Decision

While the core is 0.x:

- A release is a **minor** when anything was added or a stable item changed: any entry under `changes/added/` or
  `changes/changed/` makes the next release a minor.
- A release is a **patch** only for fixes with no new surface (`changes/fixed/`, `changes/security/`).
- A breaking change to a stable item is a minor, with an entry under `changes/breaking/` and a note in
  `docs/upgrade.md`. Patch releases never break a stable item (`docs/consumers.md`, "While the core is 0.x").
- Beta items may change in any minor release with a changelog entry; internal items carry no promise.

From 1.0 the version follows semantic versioning and a breaking change to a stable item is a major
(`docs/consumers.md`). What is stable, Beta or internal is listed in `docs/consumers.md`.

## Consequences

- The next version is read off `changes/`: `go run ./tools/changelog` prints the section the next release gets
  (`tools/changelog/main.go`, `changes/README.md`).
- Tooling does not enforce the added/changed rule: no check for it exists in `tools/changelog`, `internal/release`
  or the workflows (as of this record), so review holds it. Releases before this record do not all follow it (0.69.1, for example,
  has `Added` and `Changed` sections).
- Patch release lines (ADR 0002) carry fixes only, cherry-picked from `main`.
