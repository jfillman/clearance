---
summary: "What an AI assistant can use to install and run Clearance: llms.txt, bundles by audience, Markdown copies and two copy-paste prompts."
brief: >-
  These docs are written to be read by an assistant as well as a person. /llms.txt lists every page with its
  summary; /llms/<audience>.txt bundles the pages for one audience in one file; every page has a Markdown copy at
  the same address with .md. Two prompts are ready to paste: the install prompt has an assistant install the
  Clearance chart, asking before each change to a cluster and refusing production, and the docs prompt has it answer
  only from a bundle, with a citation and the version, and say when the docs do not have the answer. A docs MCP
  server and a skill are coming. This section is about using an assistant to run Clearance, not about Clearance
  governing AI agents, which is the agent path.
audience: [evaluate, operate]
depth: 2
component: overview
ids: [DOC-9]
---

# Using Clearance with AI

You can hand an assistant (Claude, or any other that reads files and runs commands) these docs and have it install
Clearance or answer questions about it. This page lists what is there for it to use.

This is about *using an assistant to run Clearance*. *Clearance governing AI agents*, where every agent call is decided
and recorded, is the product itself: see [the agent path](../agent-path.md) and [the deployment gate](../gate.md).

<figure class="clr-diagram" role="group" aria-labelledby="ai-fig-caption" aria-describedby="ai-fig-desc">
<svg viewBox="0 0 720 260" width="100%" style="max-width:720px" role="img" aria-labelledby="ai-fig-caption" xmlns="http://www.w3.org/2000/svg" fill="none" stroke="currentColor" font-family="inherit" font-size="13">
<rect x="10" y="95" width="110" height="60" rx="6"/>
<text x="65" y="130" text-anchor="middle" fill="currentColor" stroke="none">You</text>
<rect x="190" y="95" width="140" height="60" rx="6"/>
<text x="260" y="122" text-anchor="middle" fill="currentColor" stroke="none">An assistant</text>
<text x="260" y="140" text-anchor="middle" fill="currentColor" stroke="none" font-size="11">with a prompt pasted in</text>
<path d="M120 125 H190"/><path d="M182 120 L190 125 L182 130"/>
<rect x="400" y="10" width="310" height="110" rx="6"/>
<text x="415" y="32" fill="currentColor" stroke="none" font-weight="600">Reads: the docs</text>
<text x="415" y="54" fill="currentColor" stroke="none">/llms.txt, the index of every page</text>
<text x="415" y="74" fill="currentColor" stroke="none">/llms/&lt;audience&gt;.txt, one file per audience</text>
<text x="415" y="94" fill="currentColor" stroke="none">&lt;page&gt;.md, a Markdown copy of every page</text>
<text x="415" y="112" fill="currentColor" stroke="none" opacity="0.7">Coming: a docs MCP server and a skill</text>
<rect x="400" y="150" width="310" height="100" rx="6" stroke-dasharray="5 4"/>
<text x="415" y="172" fill="currentColor" stroke="none" font-weight="600">Acts on: your test cluster</text>
<text x="415" y="194" fill="currentColor" stroke="none">install prompt: asks before every change,</text>
<text x="415" y="214" fill="currentColor" stroke="none">verifies signatures, never weakens a setting,</text>
<text x="415" y="234" fill="currentColor" stroke="none">stops at a production cluster</text>
<path d="M330 115 L400 70"/><path d="M391 71 L400 70 L396 78"/>
<path d="M330 135 L400 195"/><path d="M391 194 L400 195 L397 186"/>
</svg>
<figcaption id="ai-fig-caption">What an assistant uses, and what it may touch.</figcaption>
<p id="ai-fig-desc" class="clr-diagram-text">You paste a prompt into an assistant. The assistant reads the docs: /llms.txt (the index of every page), a bundle per audience at /llms/&lt;audience&gt;.txt, and the Markdown copy of any page at its address with .md; a docs MCP server and a skill are coming. With the install prompt it also acts on a cluster you name, a test cluster only: it asks before every change, verifies the image and chart signatures, never weakens a setting, and stops if you say the cluster is production.</p>
</figure>

## What is available

| What | Where | For | State |
| --- | --- | --- | --- |
| `llms.txt` | [`/llms.txt`](https://docs.clearancehq.dev/llms.txt) | An index of every page, with its summary, by audience ([llmstxt.org](https://llmstxt.org/) layout) | Available |
| Bundles by audience | `/llms/evaluate.txt`, `/llms/operate.txt`, `/llms/author.txt`, `/llms/audit.txt` | One file with the pages for one audience, short pages in full and long reference pages as a summary and a link; it opens with the release it was built for | Available |
| Markdown copies | Any page's address with `.md`, such as `/install.md`; the **Copy as Markdown** button on every page | One page, as text, with each diagram replaced by its description | Available |
| [The install prompt](install-prompt.md) | Copy and paste | Have an assistant walk the quickstart by hand on a kind cluster, or install the core on a test cluster, pinned to this release | Available; run once end to end on a fresh kind cluster by a separate assistant, and by [the docs evaluation](https://github.com/jfillman/clearance/tree/main/tools/docs/evals) on a fresh kind cluster for each release (the core only) |
| [The docs prompt](docs-prompt.md) | Copy and paste, with a bundle | Have an assistant answer from the docs only, citing the page | Available; scored by [the docs evaluation](https://github.com/jfillman/clearance/tree/main/tools/docs/evals) for each release: 37 questions across the four bundles |
| A docs MCP server | | Let an assistant search the docs offline, from the `clearance` binary | Coming |
| A skill | | Operating Clearance as a packaged skill | Coming |

"Coming" items are planned and not built; nothing on this site depends on them.

## Which to use

- **To try Clearance** with no assistant at all, the [quickstart](../quickstart-kind.md) is one script.
- **To have an assistant install it**, one command at a time with your yes, paste [the install prompt](install-prompt.md). It works from the docs of the
  release this site was built for.
- **To ask questions**, give an assistant the bundle for your role and paste [the docs prompt](docs-prompt.md). Pick
  the bundle by what you do: `evaluate` (deciding whether to use Clearance), `operate` (installing and running it),
  `author` (writing a gate or a provider), `audit` (checking evidence).

## What an assistant's answer is not

An answer is only as good as the page it cites. Check the citation before acting on an answer about a security
control, and treat a command an assistant proposes as a proposal: the install prompt shows every command that would
change a cluster and waits for you. If the docs and the code disagree, the code wins and the docs have a bug:
[open an issue](https://github.com/jfillman/clearance/issues).
