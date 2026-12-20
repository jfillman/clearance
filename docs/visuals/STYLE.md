---
summary: "How the docs' diagrams are drawn: the four marks, palette, type, lines, light and dark, the aviation theme's limits, and the render pipeline."
brief: >-
  Every diagram in these docs is one set. Four marks carry the meaning: a hold is amber with a dashed edge, a clear
  green, a refusal red, a record a blue cylinder. Colours are the site's own --clr-* variables, so one SVG follows
  the reader's light or dark theme. Labels are Geist, the step's name in semibold first. A plain arrow is the next
  step, a heavy one the cleared path, a dotted one a record being written. The aviation theme is used lightly and
  never replaces the product's term. Sources are Mermaid files beside their SVG, rendered at authoring time with
  make docs-diagrams; CI fails when an SVG is not the rendering of its source, and when a depth-2 page has no
  diagram before its first section.
audience: [author]
depth: 3
component: overview
---

# How the docs' diagrams are drawn

Every picture in these docs should read as one set: the same marks mean the same thing on every page, in the same
colours, type and line weights, in light and dark. This page is the rule book for anyone adding or changing one.
The pipeline that turns a source into the SVG the site shows is at the end.

<figure class="clr-diagram" markdown>
![The key: hold, clear, refusal and record marks, and the three kinds of line](legend.svg)
<figcaption>The key. Every diagram uses these four marks and three lines, and no others.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
A hold is an amber box with a dashed edge; drawn diagrams add the hold-short marking, two solid and two dashed lines
across the path. A clear is a green box; drawn diagrams add a check mark. A refusal is a red box; drawn diagrams add
a solid stop bar. A record is a blue cylinder. A plain arrow is the next step, a heavy arrow the path a cleared change
takes, and a dotted arrow a step writing a record. A grey box is a person or system outside Clearance.
</details>
</figure>

## The four marks

Clearance does four things to a change, and each has one mark. Use the mark only for that meaning.

| Mark | Means | Drawn as | Mermaid class |
| --- | --- | --- | --- |
| **Hold** | Waiting: for people, for a check, for the ledger | amber tint, amber 2 px edge dashed 8 and 3; hand-drawn: the hold-short marking across the path (two solid, two dashed lines, as on the mark) | `hold` |
| **Clear** | May proceed: by policy or by people | green tint, green 2 px edge; hand-drawn: a check | `clear` |
| **Refusal** | Will not proceed: denied, expired, superseded, an outage hold that failed closed | red tint, red 2 px edge; hand-drawn: a stop bar | `refusal` |
| **Record** | Written to the evidence chain | blue tint, blue 1.5 px edge, a cylinder (`[( )]` in Mermaid) | `record` |

Everything else is neutral: a step is a raised-paper box with a muted 1 px edge; a decision is a diamond; a person or
system outside Clearance is `actor` (the second paper colour, a soft edge); a group of parts is a subgraph whose
caption is in small capitals ("IN CLEARANCE", "OFFLINE"), like the area names on a chart.

A colour never carries meaning alone: a hold also has its dashed edge, a record its cylinder, and the label says what
the box is.

## Palette

The colours are the site's (`docs/stylesheets/clearance.css`), so the pictures match the page around them. A diagram
names a colour by its variable, never by its value.

| Role | Variable | Light | Dark |
| --- | --- | --- | --- |
| Page behind the diagram | `--clr-paper` | `#f2efe9` | `#131619` |
| A step's fill | `--clr-raised` | `#fbfaf7` | `#1a1e23` |
| A group's fill, an outside actor | `--clr-paper-2` | `#e8e3da` | `#1b1f24` |
| Label text | `--clr-ink` | `#1b1f24` | `#e8e4dc` |
| Lines, arrows, edge labels, a step's edge | `--clr-muted` | `#5b6570` | `#a1aab3` |
| A group's edge, an actor's edge | `--clr-soft` | `#838b93` | `#7f8891` |
| Hold | `--clr-amber`, `--clr-amber-soft` | `#b9791f`, `#f4e6c9` | `#e8a33d`, `#3a2c15` |
| Clear | `--clr-green`, `--clr-green-soft` | `#2e8b57`, `#dcf0e4` | `#5fae84`, `#16281f` |
| Refusal | `--clr-red`, `--clr-red-soft` | `#b23b2e`, `#f6deda` | `#d9776a`, `#301a17` |
| Record | `--clr-sky`, `--clr-sky-soft` | `#2e7ba6`, `#dcedf6` | `#6fb2d9`, `#152530` |

The soft tints and the red are the family's status colours, added to `clearance.css` for the diagrams.

## Type

- **Labels**: Geist, 14 px. A step's first line is its name in semibold (600): one to three words, the product's
  term ("Hold", "Checkpoint"). At most three short lines under it, regular (400).
- **Edge labels**: 12 px, muted. A record kind or a field is written exactly as in the code (`deploy.clear`).
- **Group captions**: 12 px, semibold, small capitals, letter-spaced, muted.
- Instrument Serif is for page headings only, never inside a diagram.

An SVG shown with `<img>` cannot use the page's fonts, so the render embeds Geist 400 and 600 in each SVG (about
40 KB). Mermaid measures the labels with the same font, so boxes fit their text.

## Lines and arrows

| Line | Means | Weight | Mermaid |
| --- | --- | --- | --- |
| Plain arrow | The next step | 1.5 px, muted | `-->` |
| Heavy arrow | The path a cleared change takes (the runway) | 3 px, muted | `==>` |
| Dotted arrow | The step writes a record | 1.5 px, muted, dotted 2 and 4 | `-.->` |

Arrowheads are small filled triangles. Lines run in straight segments with rounded turns, like taxiway lines, and
flow left to right (or top to bottom for a ladder such as the tiers). Label an edge only when the reader needs the
condition ("tier 2 or 3") or the record kind.

## Light and dark

One SVG serves both themes. The render replaces every colour with its `var(--clr-*)` and writes one style block at
the top of the SVG that sets those variables for light and, under `prefers-color-scheme: dark`, for dark, from
`clearance.css`. The site follows the system theme, and so does an SVG loaded with `<img>`, so the two always agree.
A colour that is not in the palette fails the render.

## Words

- Say what the box is in the product's words. A diagram introduces no term the page does not use.
- Every diagram has a title and a text description (`accTitle:` and `accDescr:` in a Mermaid source; `<title>` and
  `<desc>` in a hand-drawn one), and the page embeds it with a caption and the same description in words (below).
  The description says everything the picture says.
- No fact without a source: each source's header comment names the code and docs it was checked against, and the
  pull request that adds or changes it lists the lines.

## The aviation theme, lightly

The product's own words already come from flying (hold, clear, the hold-short lines in the mark), so the docs lean on
that, gently:

- The overview map is drawn like an aerodrome or approach chart: each part of Clearance a labelled area, the flow of a
  change as taxiway lines, area names in small capitals.
- The cleared path is drawn heavy, like a runway; a hold may carry the hold-short marking; a refusal a stop bar.
- Install steps are a **Preflight** checklist; the "three things that go wrong" box is a caution panel (a Material
  `!!! warning` admonition).
- Instrument conventions where they help: the dial of the mark for a state that moves (the ledger's assurance).

The limits:

1. At most one aviation label per page heading level.
2. The precise product term always appears: a "Preflight" section is still titled with what it checks
   ("Preflight: what the install needs"), and a diagram's box says "Hold", not "Holding pattern".
3. No aviation joke or pun in reference text.
4. Nothing that would confuse a reader who has never flown: if the metaphor needs explaining, drop it.

## Putting a diagram on a page

```html
<figure class="clr-diagram" markdown>
![Alt text: what the picture shows, in one sentence](visuals/life-of-a-change.svg)
<figcaption>The caption: one sentence on what to take from it.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
The full text description: everything the picture says, in sentences.
</details>
</figure>
```

The path is relative to the page (`visuals/...` from a page in `docs/`). `tools/docs/check_pages.py` checks every
`clr-diagram` figure for the one SVG from `docs/visuals/`, its alt text, the caption and a description of ten words
or more, and fails a `depth: 2` page with no such figure before its first `##` heading.

## The map on every page

The overview map (`overview.svg`) is also shown small at the top of every page, as "you are here": the page's
`component` glows amber, the other parts are dimmed, and a caption reads `You are here: <part> — <summary>`.
`tools/docs/hooks_map.py` inlines the overview into each page and wraps each part in a link to its page; it relies on
one contract only, so the picture can be redrawn freely:

- every part in `components.yaml` is one `<g id="part-<id>" class="clr-part" data-part="<id>">` holding a `<title>`;
- nothing else about the picture (coordinates, colours, other ids) is relied on.

`check_pages.py` and the build fail when the contract is broken. Each part's link takes keyboard focus; screen readers
and the Markdown copies get the sentence `This page is about <about>.` from `components.yaml`. On a phone the map
becomes a strip of the parts' `short` names. A page about the whole (`component: overview`) highlights nothing.

## Sources and the pipeline

Diagrams are drawn from committed sources and rendered to SVG when they are written, so the site loads no diagram
script and works with no network ([ADR 0010](../adr/0010-diagrams-are-rendered-from-committed-sources.md)).

| File in `docs/visuals/` | What it is |
| --- | --- |
| `NAME.mmd` | A Mermaid source; renders to `NAME.svg` beside it |
| `NAME.svg` with no `.mmd` | A hand-drawn SVG, for the few showcase pictures Mermaid cannot draw well (the key above, the overview map) |
| `classes.mmd` | The four marks and `actor` as Mermaid classes, added to every source at render |
| `mermaid.json`, `theme.css` | The shared Mermaid config (palette names, Geist, spacing) and the line weights |

```sh
make docs-diagrams        # re-render what changed (Node, through npx, at authoring time only)
make docs-check           # what CI runs: diagrams.py check, then check_pages.py
```

`tools/docs/diagrams.py render` renders each changed source with the pinned Mermaid CLI, rewrites its colours as
palette variables, embeds the fonts, and stamps the SVG's first line with two hashes: of everything it was rendered
from (the source, the shared files, the palette, the renderer and pipeline versions) and of the SVG itself. A
hand-drawn SVG is checked for stray colours and stamped the same way. `tools/docs/diagrams.py check` (Python standard
library, no Node) recomputes both hashes, so CI fails when a source changed and was not re-rendered, when an SVG was
edited by hand after rendering, and when a source has no SVG.

## The sample set

The first three diagrams, drawn to this style. The whole library, twelve diagrams, is in [the gallery](index.md).

<figure class="clr-diagram" markdown>
![The life of a change: describe, tier, hold or clear, apply, report, with a record at every step](life-of-a-change.svg)
<figcaption>The life of a change at the deployment gate: every step writes a record.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
A change is described when a CI check or the Argo CD plugin registers it, which writes deploy.request. Clearance gives
it a tier from 0 to 3. Tiers 0 and 1 whose checks hold are cleared by policy at once. Tiers 2 and 3, or a failed
check, hold the change until the people the tier asks for clear it: the owner, and for tier 3 someone from outside the
owner group. Either clear writes deploy.clear. A person may deny the change, its time to live (7 days by default) may pass, or a new head may
supersede it, and policy denies some changes outright; these write deploy.deny or deploy.expire. A cleared change is
applied by Argo CD, which syncs the stamped objects, its outcome is reported as deploy.outcome, and the core signs an
attestation, deploy.attestation.
</details>
</figure>

<figure class="clr-diagram" markdown>
![Tiers 0 to 3, what each covers and who must clear it](tiers.svg)
<figcaption>Tiers and who must clear them. The tier is the highest of anything the change touches.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Tier 0 covers docs, tests, and labels or annotations with no effect; policy clears it at once when the render is ok,
and holds it as tier 2 otherwise. Tier 1 is an image bump of 400 changed lines or fewer; policy clears it at once when
CI, provenance and the render pass, and holds it as tier 2 otherwise. Tier 2 is runtime shape, such as replicas,
resources, probes and environment variables, and waits for one person from the app's owner group. Tier 3 is Secrets,
RBAC, AppProject, Jobs, admission policies and clearance.yaml itself, and waits for two people, one from the owner
group and one from an outside group. Neither the proposer nor anyone behind the change may clear it, no one counts
twice, and a repository's clearance.yaml can only tighten these rules.
</details>
</figure>

<figure class="clr-diagram" markdown>
![Records chained by hash, logged in the ledger, checkpointed and witnessed, then packed and verified offline](evidence-chain.svg)
<figcaption>The evidence chain, and how a packet verifies on a machine that cannot reach Clearance.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Every decision and outcome is a record, and each record names the hash of the one before it. When the ledger is on,
each record's hash also goes into a log whose checkpoints are signed by the log key and countersigned by a witness
that Clearance does not operate; the witness signs only a checkpoint consistent with the last one it saw. The
clearance packet job writes an evidence packet with the records, an inclusion proof for each, the witnessed
checkpoint and the change attestations. Offline, clearance-verify checks the packet with the log keys, witness policy
and trust root you give it, and exits 0 when every check passed, 1 when something failed, and 2 when nothing failed
but something could not be established.
</details>
</figure>
