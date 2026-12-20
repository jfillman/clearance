---
summary: "Decision: an item is removed only after public deprecation of at least 90 days and two minor releases, with warnings, a metric and headers meanwhile."
brief: >-
  Operators script against flags, routes, fields and chart values, so removing one without notice breaks them at
  upgrade time. A flag, route, parameter, field or setting is removed only after it has been deprecated in
  public for at least 90 days and at least two minor releases, whichever is longer. The deprecating release
  carries a changes/deprecated entry and a row with an id D-short-name in the deprecations page. A deprecated
  item keeps working: it logs one warning per process, increments clearance_deprecated_use_total, and an HTTP
  route answers with the Deprecation, Sunset and Link headers. A test holds the registry in internal/deprecation
  and the table to the same ids.
audience: [author, operate]
depth: 3
component: install
---

# 0003. Deprecation policy

## Status

Accepted

## Date

2026-12-15

## Context

Operators script against flags, routes, fields and chart values. Removing one without notice breaks them at upgrade
time, and they have no way to find the replacement from the failure.

## Decision

A flag, route, parameter, field or setting is removed only after it has been deprecated in public, and only after at
least 90 days and at least two minor releases since the release that deprecated it, whichever is longer. The full
policy is `docs/deprecations.md`.

- The deprecating release carries a `changes/deprecated/` entry naming the item, its replacement and the earliest
  removal date, and a row in the table in `docs/deprecations.md` with an id `D-<short-name>`.
- A deprecated item keeps working. Using one logs one warning per process naming the replacement and removal date and
  increments `clearance_deprecated_use_total{item="<id>"}`.
- A deprecated HTTP route or parameter answers with the `Deprecation`, `Sunset` and `Link rel="deprecation"` headers;
  a deprecated command-line flag prints one warning to stderr per invocation.

The registry is `internal/deprecation`; a test holds it and the table in `docs/deprecations.md` to the same ids.

## Consequences

- Removing something stable is slow by design; a contributor who wants it gone starts the clock with a deprecation.
- The deprecation and the removal are each a changelog entry (`changes/deprecated/`, `changes/removed/`).
- `docs/consumers.md` sets the stability classes (Stable, Beta, Internal) that decide what this policy protects;
  Beta items may change in a minor release with a changelog entry.
