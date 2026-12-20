---
summary: "The diagram-design profile the docs' diagrams are drawn with: the palette roles, type sizes, marks and lines, light and dark."
brief: >-
  The clearance-docs profile of the diagram-design skill, committed as the source of truth for anyone re-rendering a
  diagram. Each colour role is a --clr-* variable of the docs stylesheet, drawn with its light value and mapped to
  the variable by tools/docs/diagrams.py render, so one SVG follows the reader's theme. Amber is a hold, sky a
  record, green a clear, red a refusal. The type is one step up from the skill's standard ramp because the docs
  column shows a 960 px canvas at about three quarters of its size. To use it, copy this file from its profile header
  to the skill's profile library as clearance-docs.md; the repository's .diagram-design marker selects it.
audience: [author]
depth: 3
component: overview
---

<!-- The diagram-design skill reads ~/.diagram-design/profiles/clearance-docs.md. To install this profile, copy this
file from the `diagram-design-profile` header below to that path. The rules on meaning are in STYLE.md. -->

<!-- diagram-design-profile
name: Clearance docs
slug: clearance-docs
source-url: none
created: 2026-12-20
updated: 2026-12-20
notes: The Clearance docs site palette (docs/stylesheets/clearance.css); one SVG serves light and dark
-->
# Style Guide

**The single source of truth for colours, type and marks in the Clearance docs' diagrams.** A copy of this profile is
committed as `docs/visuals/diagram-style.md`; that copy is the source of truth for anyone re-rendering a diagram.

**Clearance docs skin**: warm bone paper and charcoal ink in light, near-black paper in dark. Amber means a hold
(attention), sky blue a record (information), green a clear and red a refusal; grey is at rest. Every value is a
`--clr-*` variable of the docs site, so `tools/docs/diagrams.py render` can turn each light value into its variable and
one SVG follows the reader's theme. A colour that is not in the tables below fails the render.

---

## Tokens

### Semantic roles

Draw with the **light** value; the render maps it to the variable, and the variable carries the dark value. Never
write a dark value, an `rgba()` or an opacity-mixed colour into a source.

| Role | Purpose | Light | Dark | Variable |
|---|---|---|---|---|
| `paper` | Page background, label masks | `#f2efe9` | `#131619` | `--clr-paper` |
| `paper-2` | Outside actors, zone fill | `#e8e3da` | `#1b1f24` | `--clr-paper-2` |
| `raised` | A step's fill | `#fbfaf7` | `#1a1e23` | `--clr-raised` |
| `ink` | Primary text | `#1b1f24` | `#e8e4dc` | `--clr-ink` |
| `muted` | Sublabels, default arrows, a step's edge | `#5b6570` | `#a1aab3` | `--clr-muted` |
| `soft` | Zone labels and edges, an actor's edge | `#838b93` | `#7f8891` | `--clr-soft` |
| `rule` | Hairlines (translucent: use `soft` with `stroke-opacity` instead) | `#1b1f241f` | `#e8e4dc24` | `--clr-rule` |
| `rule-solid` | Stronger borders, baselines (same as `soft`) | `#838b93` | `#7f8891` | `--clr-soft` |
| `accent` | **Hold**: waiting for people, a check, the ledger | `#b9791f` | `#e8a33d` | `--clr-amber` |
| `accent-tint` | Fill of a hold | `#f4e6c9` | `#3a2c15` | `--clr-amber-soft` |
| `link` | **Record**: written to the evidence chain; record arrows | `#2e7ba6` | `#6fb2d9` | `--clr-sky` |
| `link-tint` | Fill of a record | `#dcedf6` | `#152530` | `--clr-sky-soft` |
| `clear` | **Clear**: may proceed | `#2e8b57` | `#5fae84` | `--clr-green` |
| `clear-tint` | Fill of a clear | `#dcf0e4` | `#16281f` | `--clr-green-soft` |
| `refusal` | **Refusal**: will not proceed | `#b23b2e` | `#d9776a` | `--clr-red` |
| `refusal-tint` | Fill of a refusal | `#f6deda` | `#301a17` | `--clr-red-soft` |

> **Palette source:** the docs site's stylesheet. Amber means attention and sky means information, as in the product
> UI; green and red are the status colours added for the diagrams. The four status colours are the four marks below,
> so the skill's "one accent" rule reads here as "amber only on holds".

### Inversion rule (light → dark)

None by hand. Every colour is a variable, and the render writes one style block with the light values and, under
`prefers-color-scheme: dark`, the dark ones. Opacity attributes (`opacity`, `stroke-opacity`) stay the same in both.

### Series palette (multi-series chart types only)

Not used in the docs: a chart colour outside the roles above fails the render. A docs chart uses `muted`, `soft`
and one status colour.

### Terminal skin (opt-in alternate)

Not used in the docs.

---

## Typography

The docs show a diagram in a content column about 690 to 760 px wide, so a 960 px canvas is drawn at about 0.75.
The type is set one step up from the skill's standard ramp (its presentation sizes) so that it reads at that scale.

| Role | Family | Size | Weight | Usage |
|---|---|---|---|---|
| `title` | Instrument Serif | 1.75rem | 400 | The source page's H1 only; never inside the `<svg>` |
| `node-name` | Geist (sans) | 16px | 600 | A box's name: the product's term, one to three words |
| `sublabel` | Geist (sans) | 12px | 400 | One to three short lines under the name |
| `sublabel-tech` | Geist Mono | 12px | 400 | A record kind, route, field or exit code, written as in the code |
| `eyebrow` | Geist Mono | 11px | 400, tracked 0.12em, uppercase | Zone labels, legend label, type tags |
| `arrow-label` | Geist Mono | 12px | 400, tracked 0.04em | Arrow labels; a code token keeps its case |
| `callout` | Instrument Serif *italic* | 16px | 400 | Not used in the docs |

The render embeds Geist 400 and 600 and Geist Mono 400 in each SVG (an SVG loaded with `<img>` cannot use the
page's fonts), so use only those weights inside the `<svg>`.

### Font stack

```html
<link href="https://fonts.googleapis.com/css2?family=Instrument+Serif:ital@0;1&family=Geist:wght@400;500;600&family=Geist+Mono:wght@400;500;600&display=swap" rel="stylesheet">
```

### Font source

Font source: `web`

The link above is in the source page's `<head>` for authoring previews only. The SVG the site shows carries its fonts
embedded and makes no network request.

---

## Stroke, radius, spacing

| Token | Value | Use |
|---|---|---|
| `stroke-thin` | `1` | A step's edge, zone edges |
| `stroke-default` | `1.5` | Arrows, a record's edge |
| `stroke-strong` | `2` | Hold, clear and refusal edges |
| `stroke-runway` | `3` | The cleared path |
| `radius-sm` | `2` | Type tags, label masks |
| `radius-md` | `6` | Node boxes |
| `radius-lg` | `8` | Zones |
| `grid` | `4` | Every coordinate, size and gap is divisible by 4 |

Canvas: 960 px wide (the `doc-inline` width), height fitted to the content; 40 px outer margin. Boxes at least 64 px
tall, 32 to 40 px apart.

---

## Node type → treatment

The four marks carry the meaning; each also has a shape or line, so colour never carries it alone.

| Type | Fill | Stroke | Also |
|---|---|---|---|
| `hold` | `accent-tint` | `accent` 2px, dashed `8,3` | the hold-short marking (two solid, two dashed bars) where the path waits |
| `clear` | `clear-tint` | `clear` 2px | a check mark |
| `refusal` | `refusal-tint` | `refusal` 2px | a stop bar |
| `record` | `link-tint` | `link` 1.5px | a cylinder |
| `step` | `raised` | `muted` 1px | |
| `actor` (outside Clearance) | `paper-2` | `soft` 1px | |
| `decision` | `raised` | `muted` 1px | a diamond |
| `zone` | none | `soft` 1px, dashed `4,4` | an eyebrow label on a `paper` mask |

### Lines

| Line | Means | Stroke |
|---|---|---|
| Plain arrow | The next step | `muted` 1.5px |
| Heavy arrow | The path a cleared change takes (the runway) | `muted` 3px |
| Dotted arrow | The step writes a record | `link` 1.5px, dashed `2,4`, round caps |

---

## Customizing the skin

Change `docs/stylesheets/clearance.css` first, then this table. Then, in each `docs/visuals/*.html` source, replace
each literal of a light colour that changed with its new value (leave the other colour literals alone), and re-render
every diagram (`make docs-diagrams`). The render refuses a colour the stylesheet does not define, so a source that
still holds the old literal fails until you do.

### Constraints (don't break these)

- `ink` and `muted` meet WCAG AA on `paper` in both themes.
- Amber is used only for holds, green only for clears, red only for refusals, sky only for records.
- Three families: Instrument Serif (page title), Geist, Geist Mono.
- No shadows, no gradients, no `rgba()`.
