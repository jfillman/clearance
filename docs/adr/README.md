---
summary: "The index of architecture decision records, with when to write one and how: a short record of a technical decision, in the same PR."
brief: >-
  An architecture decision record, ADR, records one technical decision: what was decided, why, and where the
  code or docs that carry it out live. It is written for a contributor, human or AI, who has only the repository
  to read. A new technical decision gets an ADR in the same pull request that carries it out; that means a
  choice between real alternatives that later changes must respect, not a bug fix. To write one, copy the
  template to the next free number, keep it to a screen or two with Status, Date, Context, Decision and
  Consequences, cite the implementing files, and add a row to the index on this page. A reversal is a new ADR
  that supersedes the old one. Records state technical reasons only, naming no customer, price or hosted-service
  internal.
audience: [author]
depth: 3
component: overview
---

# Architecture decision records

An ADR records one technical decision: what was decided, why, and where the code or docs that carry it out live. It is
for a contributor, human or AI, who wants to know why this repository is the way it is and has only the repository to
read.

## When to write one

A new technical decision gets an ADR in the same PR that carries it out. That covers a choice between real
alternatives that later changes must respect: a policy, a format, a boundary, an order of operations, a failure mode.
It does not cover a bug fix or a change that follows an existing ADR.

Read the ADRs here before changing anything one covers. If a change reverses a decision, write a new ADR that says
`Supersedes NNNN`, and set the old one's status to `Superseded by NNNN`; do not rewrite history in the old record.

## How

1. Copy [0000-template.md](0000-template.md) to `NNNN-kebab-title.md` with the next free number.
2. Keep it short (a screen or two): Status, Date, Context, Decision, Consequences. Cite the files that implement it.
3. Add a row to the index below.
4. A record states the repository's own technical reasons. It names no customer, price or other business matter, and
   no hosted-service internals: this repository is public.

## Index

| Number | Title | Status | Date |
| --- | --- | --- | --- |
| [0001](0001-changelog-entries-are-files.md) | Changelog entries are one file per change | Accepted | 2026-12-15 |
| [0002](0002-release-tags-and-release-lines.md) | Release tags and release lines | Accepted | 2026-12-15 |
| [0003](0003-deprecation-policy.md) | Deprecation policy | Accepted | 2026-12-15 |
| [0004](0004-permanent-identifiers-on-the-product-domain.md) | Permanent identifiers move to the `clearancehq.dev` domain | Accepted (implementation pending) | 2026-12-15 |
| [0005](0005-upgrade-order-and-compatibility-table.md) | Upgrade order and the compatibility table | Accepted | 2026-12-15 |
| [0006](0006-the-gate-fails-closed.md) | The gate fails closed | Accepted | 2026-12-15 |
| [0007](0007-semantic-versioning-while-0x.md) | Semantic versioning while the version is 0.x | Accepted | 2026-12-15 |
| [0008](0008-the-product-boundary.md) | The product boundary | Accepted | 2026-12-15 |
| [0009](0009-foreign-enforcement-points.md) | Foreign enforcement points | Accepted (implementation pending) | 2026-12-18 |
| [0010](0010-diagrams-are-rendered-from-committed-sources.md) | Diagrams are rendered from committed sources | Amended by 0013 | 2026-12-19 |
| [0011](0011-clearance-gates-its-own-pull-requests-in-warn.md) | Clearance gates its own pull requests in Warn | Accepted | 2026-12-20 |
| [0012](0012-kind-packs-are-signed-in-toto-statements.md) | Kind packs are signed in-toto statements | Accepted | 2026-12-20 |
| [0013](0013-docs-diagrams-are-drawn-with-diagram-design.md) | Docs diagrams are drawn with diagram-design | Accepted | 2026-12-20 |
| [0014](0014-docs-mcp-embeds-a-generated-copy.md) | `clearance-docs mcp`: a separate module and binary, the official MCP Go SDK, and a docs copy made at build time | Accepted | 2026-12-20 |
| [0015](0015-a-starting-core-asks-its-witnesses.md) | A starting core asks its witnesses before it writes | Accepted | 2026-12-25 |
| [0016](0016-a-person-approves-one-tool-call.md) | A person approves one tool call | Accepted (implementation pending) | 2026-12-26 |
