- Docs: a diagram style (`docs/visuals/STYLE.md`) with the first diagrams (the life of a change, tiers, the evidence
  chain), drawn with the diagram-design skill as committed HTML sources and rendered with the Python standard library
  (`make docs-diagrams`). The docs CI fails when a diagram's SVG is not the rendering of its committed source, and when a depth-2 page has no diagram before its first
  section ([ADR 0010](docs/adr/0010-diagrams-are-rendered-from-committed-sources.md)).
