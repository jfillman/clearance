---
summary: "Docs diagrams are committed sources rendered to SVG at authoring time; the site loads no diagram script and CI checks each SVG against its source."
brief: >-
  The docs needed pictures that work offline, match the family style in light and dark, and can be reviewed as a
  diff. Diagrams are Mermaid sources in docs/visuals/, rendered to SVG by a pinned Mermaid CLI in an authoring
  script (tools/docs/diagrams.py render, which needs Node); a few showcase pictures may be hand-drawn SVG. The site
  build needs neither Node nor a diagram script. Each SVG uses the site's colour variables, so one file serves both
  themes, and carries a stamp with the hash of its inputs and of itself; a standard-library check in CI fails when
  an SVG is not the rendering of its committed source.
audience: [author]
depth: 3
component: overview
---

# 0010. Diagrams are rendered from committed sources

## Status

Accepted. Amended by [0011](0011-docs-diagrams-are-drawn-with-diagram-design.md): the diagrams are drawn with the
diagram-design skill, and the Mermaid path is retired.

## Date

2026-12-19

## Context

The docs had almost no pictures. A diagram must work with no network and no script on the page (the site is served
statically and read offline), follow the reader's light or dark theme, match the site's palette and type, and be
reviewable: a reviewer, or an agent, must be able to diff what changed. Two ways were weighed: Mermaid sources
rendered by the Mermaid CLI at authoring time, or hand-drawn SVG only. Mermaid is faster to keep up and diffs as text;
hand-drawn SVG gives the most control over the look. Rendering Mermaid in the browser was ruled out (a script and a
large bundle on every page), as was rendering in the docs build (Node and a headless browser in the site build).

## Decision

Diagrams are Mermaid sources committed in `docs/visuals/`, each beside the SVG it renders to; a few showcase
pictures (the key, the overview map) may be hand-drawn SVG. `tools/docs/diagrams.py render` (`make docs-diagrams`)
renders changed sources with a pinned `@mermaid-js/mermaid-cli`, through npx and `tools/docs/render_mermaid.mjs`, at
authoring time; Node is not a dependency of the site build. The render replaces every colour with the site's
`var(--clr-*)` variables, writes one palette block (light, and dark under `prefers-color-scheme`) from
`docs/stylesheets/clearance.css`, embeds the fonts, and stamps the first line with the sha256 of the inputs (source,
shared config, palette, renderer and pipeline versions) and of the SVG. `tools/docs/diagrams.py check` (standard
library) recomputes both in CI (`.github/workflows/docs.yaml`). The style is `docs/visuals/STYLE.md`.

## Consequences

- Changing a source, the shared config or the palette means re-rendering on a machine with Node; CI cannot do it,
  only refuse the stale SVG. Bumping the pinned Mermaid CLI or the pipeline version re-renders every diagram.
- A hand edit to a rendered SVG fails CI; a hand-drawn SVG is edited directly and restamped with the same command.
- Each SVG embeds two weights of Geist (about 40 KB), because an SVG loaded with `<img>` cannot use the page's fonts.
- The check proves an SVG is the rendering of its source, not that the source is true: each source names the code it
  was checked against, and the pull request lists the lines.
