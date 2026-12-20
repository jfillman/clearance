---
summary: "Decision: the core depends on no downstream platform or product and is consumed only through what a release publishes; a namecheck test enforces it."
brief: >-
  A product other teams install must build, install and run without any repository, cluster, chart or service of
  the platform it grew up in. The core depends on nothing downstream; downstream software consumes it only
  through released images, charts, published APIs and contracts, and generated clients. Two mechanisms hold the
  line: the namecheck test fails on any new platform name in a tracked file beyond a per-file count, with
  separate allow lists for code and for docs that may only shrink, and new API groups, labels and annotations
  derive from internal/product rather than a literal domain. The family's colours, type and styling stay; they
  are branding, not a dependency.
audience: [author]
depth: 3
component: overview
---

# 0008. The product boundary

## Status

Accepted

## Date

2026-12-15

## Context

Clearance began inside a larger platform and still carries some of its names. A product other teams install must build,
install and run without any repository, cluster, chart or service of the platform it grew up in, and the core must not
depend on anything built on top of it.

## Decision

The core depends on no downstream platform and on no downstream product. Anything downstream consumes the core only
through what a release publishes: images, charts, the published APIs and contracts, and the generated clients
(`docs/consumers.md` lists them and their stability). Nothing in this repository may need a repository, cluster,
chart or service of another platform to build, install or run.

Two mechanisms hold the line:

- `internal/tools/namecheck` (`TestNoNewHangarNames`, run by `.github/workflows/go.yaml`) fails on any new platform
  name in a tracked file beyond a per-file line count. `allow.txt` covers code and charts; `allow-docs.txt` covers
  `docs/` and `README.md`. Both may only shrink: reword rather than add, and lower a file's count in the same PR that
  removes a name.
- New API groups, labels and annotations derive from `internal/product` (ADR 0004), never from a literal domain.

Clearance is part of the platform family it was built in and keeps that family's colours, type and styling (see
`brand/`). That is branding, not a dependency, and it stays.

## Consequences

- Existing platform names are being removed in a planned separation. Do not add new ones, and do not remove old ones
  unless a task says to.
- The legacy API group and predicate type remain, spelled in `internal/product/product.go`, until ADR 0004 is carried
  out.
- This repository is public: code, docs, commits and pull requests carry no business or hosted-service internals.
