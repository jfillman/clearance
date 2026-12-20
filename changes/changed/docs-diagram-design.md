- Docs: the diagrams are drawn with the diagram-design skill: each is a committed HTML source whose `<svg>` the
  render takes as it is, with the Python standard library, and the docs CI renders it again to check
  ([ADR 0013](docs/adr/0013-docs-diagrams-are-drawn-with-diagram-design.md)). The palette, type and marks are the
  `clearance-docs` profile, committed as `docs/visuals/diagram-style.md`. All seventeen diagrams are redrawn, the three AI-section ones included (install
  shapes is now two); the Mermaid sources and renderer are removed, and rendering no longer needs Node.
