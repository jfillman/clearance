---
summary: "Docs diagrams are drawn with the diagram-design skill as HTML sources; the render takes each source's SVG as it is, and CI renders it again."
brief: >-
  Amends ADR 0010. The docs' diagrams were Mermaid sources rendered by the Mermaid CLI; Mermaid's automatic layout
  could not give the editorial look and the connector discipline the owner wanted. On 2026-12-20 the owner decided
  that the diagrams are drawn with the diagram-design skill. Each is now a committed NAME.html source (the skill's
  minimal light page with one inline SVG). tools/docs/diagrams.py render takes that SVG element as it is, with the
  standard library, rewrites its colours to the site's --clr-* variables, embeds the fonts and stamps it; check
  renders it again and compares, so CI proves the SVG is exactly the drawing. What stays from 0010: committed
  sources, no diagram script on the site, one SVG for light and dark, the stamp, alt text, caption and description.
audience: [author]
depth: 3
component: overview
---

# 0011. Docs diagrams are drawn with diagram-design

## Status

Accepted. Amends [0010](0010-diagrams-are-rendered-from-committed-sources.md).

## Date

2026-12-20

## Context

ADR 0010 made the docs' diagrams Mermaid sources rendered to SVG by a pinned Mermaid CLI. Mermaid lays a diagram out
by itself: boxes and lines land where its layout puts them, edges cross and share attach points, and the style can
only be nudged through a theme. On 2026-12-20 the project owner decided that the docs' diagrams are drawn with the
diagram-design skill instead: an editorial design system with a taste gate, a complexity budget, mandatory
orthogonal connectors, and two checkers (`self_check.py`, `verify_geometry.py`) run at authoring time.

## Decision

- Each diagram is a committed `docs/visuals/NAME.html`: the skill's minimal light page holding one inline `<svg>`,
  drawn with the `clearance-docs` profile, whose committed copy is `docs/visuals/diagram-style.md`. The repository
  root's `.diagram-design` marker selects that profile. The skill itself is not in the repository.
- `tools/docs/diagrams.py render` takes the page's `<svg>` element as it is, with the Python standard library, and
  changes only what 0010's post-processing changes: each light palette colour becomes its `var(--clr-*)`, one style
  block sets the variables for light and dark and embeds the fonts (Geist 400 and 600, Geist Mono 400), the root
  gets its id and size, and the first line is the stamp. No browser and no Node are needed to render.
- `tools/docs/diagrams.py check` renders every HTML source again and fails when the SVG differs, besides the hash
  checks of 0010. CI does not run the skill: the skill's checkers and a look at each picture in light and dark are
  run by the author, and the pull request carries their output.
- The Mermaid path (the `.mmd` sources, `mermaid.json`, `theme.css`, `classes.mmd`, `render_mermaid.mjs`) and the
  hand-drawn SVGs are retired: every SVG in `docs/visuals/` has a `NAME.html` source, and `check` fails an SVG with
  none.

What stays from 0010: committed sources beside their SVGs; the site loads no diagram script and works offline; one SVG
serves light and dark through the site's variables; a colour outside the palette fails the render; every figure has
its alt text, caption and full text description; each source names the code it was checked against.

## Consequences

- A diagram is redrawn by editing its HTML, checking it with the skill, and running `make docs-diagrams`. The layout
  is the author's, so a change that adds a box means placing it by hand.
- The skill's complexity budget (nine boxes, twelve arrows) applies: a picture over it is split into an overview and a
  detail, or what is left out is listed under "Not drawn" in its text description.
- Each SVG embeds Geist Mono as well as Geist (about 60 KB in all).
- Rendering and checking need no Node and no browser; previewing a source as the skill does (`export_png.py`) needs Playwright, at authoring time
  only.
