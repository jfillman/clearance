---
summary: "What an AI assistant can use to install and run Clearance: llms.txt, bundles by audience, Markdown copies, three copy-paste prompts and a skill."
brief: >-
  An assistant can read these docs too. /llms.txt lists every page with its
  summary; /llms/<audience>.txt bundles the pages for one audience in one file; every page has a Markdown copy at
  the same address with .md. Three prompts are ready to paste: the install prompt has an assistant install the
  Clearance chart, asking before each change to a cluster and refusing production; the production prompt has it write a
  production install as files and change no cluster; and the docs prompt has it answer
  only from a bundle, with a citation and the version, and say when the docs do not have the answer. The
  clearance-operator skill packages the prompts' rules, the operate pages and every error code; clearance-docs mcp
  (experimental) serves the docs over MCP, offline. This section is about using an assistant to run Clearance, not about Clearance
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

<figure class="clr-diagram" markdown>
![An assistant with a prompt reads the docs, and with the install prompt acts on a test cluster only after your yes](../visuals/ai-assistant.svg)
<figcaption>What an assistant uses, and what it may touch.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
You paste a prompt into an assistant. The assistant reads the docs: /llms.txt, the index of every page; a bundle per
audience at /llms/&lt;audience&gt;.txt; and the Markdown copy of any page at its address with .md. With the docs prompt it
answers from those only, citing the page, or says the answer is not in the docs. With the install prompt it also acts
on a test cluster you name, and each change waits for your yes; if you say the cluster is production or shares anything with production, or your answer is unclear, it stops. The
clearance-operator skill carries the same rules and docs for an assistant that loads skills, and clearance-docs mcp, a
separate program, serves the docs of a release over MCP, offline (experimental).
</details>
</figure>

## What is available

| What | Where | For | State |
| --- | --- | --- | --- |
| `llms.txt` | [`/llms.txt`](https://docs.clearancehq.dev/llms.txt) | An index of every page, with its summary, by audience ([llmstxt.org](https://llmstxt.org/) layout) | Available |
| Bundles by audience | `/llms/evaluate.txt`, `/llms/operate.txt`, `/llms/author.txt`, `/llms/audit.txt` | One file with the pages for one audience, short pages in full and long reference pages as a summary and a link; it opens with the release it was built for | Available |
| Markdown copies | Any page's address with `.md`, such as `/install.md`; the **Copy as Markdown** button on every page | One page, as text, with each diagram replaced by its description | Available |
| [The install prompt](install-prompt.md) | Copy and paste | Have an assistant walk the quickstart by hand on a kind cluster, or install the core on a test cluster, pinned to this release | Available; run once end to end on a fresh kind cluster by a separate assistant, and by [the docs evaluation](https://github.com/jfillman/clearance/tree/main/tools/docs/evals) on a fresh kind cluster for each release (the core only) |
| [The production prompt](production-prompt.md) | Copy and paste | Have an assistant write your production install as files on a branch: the Argo CD folder, the list of Secrets and a runbook. It never changes a cluster | Available; followed once, with written answers, by the agent that wrote it, and CI installs the folder it made. The evaluation for each release is written and not yet turned on |
| [The docs prompt](docs-prompt.md) | Copy and paste, with a bundle | Have an assistant answer from the docs only, citing the page | Available; scored by [the docs evaluation](https://github.com/jfillman/clearance/tree/main/tools/docs/evals) for each release: 37 questions across the four bundles |
| [`clearance-docs mcp`](docs-mcp.md) | `clearance-docs mcp --print-config` | An MCP server on stdio, in its own image and binary (not the `clearance` binary): an assistant searches the docs of your release offline, reads pages, schemas and error codes | Experimental |
| [The `clearance-operator` skill](#the-operating-skill) | [`skills/clearance-operator/`](https://github.com/jfillman/clearance/tree/main/skills/clearance-operator) in the repository | Installing, operating, upgrading and troubleshooting Clearance as a packaged [Agent Skill](https://agentskills.io/): both prompts' rules, the operate pages and every error code | Available; its kind install and five troubleshooting questions are [run by hand](https://github.com/jfillman/clearance/blob/main/skills/clearance-operator/EVAL.md), and [the first run](https://github.com/jfillman/clearance/issues/540), on v0.75.0, passed the install and scored every question in full |

"Coming" items are planned and not built; nothing on this site depends on them.

## Which to use

- **To try Clearance** with no assistant at all, the [quickstart](../quickstart-kind.md) is one script.
- **To have an assistant install it**, one command at a time with your yes, paste [the install prompt](install-prompt.md). It works from the docs of the
  release this site was built for.
- **To install for production**, paste [the production prompt](production-prompt.md). The assistant asks, and writes the files
  and a runbook; you review and merge them, and Argo CD applies them.
- **To let an assistant look things up itself**, add [`clearance-docs mcp`](docs-mcp.md) to it: the docs of the
  release you run, offline.
- **To ask questions**, give an assistant the bundle for your role and paste [the docs prompt](docs-prompt.md). Pick
  the bundle by what you do: `evaluate` (deciding whether to use Clearance), `operate` (installing and running it),
  `author` (writing a gate or a provider), `audit` (checking evidence).
- **To keep it at hand**, install [the operating skill](#the-operating-skill) in an assistant that loads skills: it
  brings the install prompt's rules, the docs prompt's rules and the operate docs with it, so nothing needs pasting.

## The operating skill

`skills/clearance-operator/` in the repository is an Agent Skill in the open format: a short `SKILL.md` and a
`references/` folder. The references are generated from these docs (the operate bundle, the three prompts, the install,
quickstart, image verification and troubleshooting pages, and every [error and refusal code](../e/index.md); the
product domain and upgrade pages are not copied, the skill links their live pages), and a check fails a pull request when they differ, so the skill says what
these pages say. The release in its commands is left as a placeholder; the skill has the assistant take it from the
live operate bundle or from you.

To install it in Claude Code, copy the folder into `~/.claude/skills/` (for you) or `.claude/skills/` in a project;
an assistant that reads the same format has its own skills folder. The skill holds the assistant to the prompts'
rules: it asks before every change to a test cluster, and for a production cluster it writes files and changes nothing.

[`clearance-docs mcp`](docs-mcp.md), a separate program that serves these docs over MCP offline, is experimental; the
skill uses it only if you have added it as an MCP server.

## What an assistant's answer is not

An answer is only as good as the page it cites. Check the citation before acting on an answer about a security
control, and treat a command an assistant proposes as a proposal: the install prompt shows every command that would
change a cluster and waits for you. If the docs and the code disagree, the code wins and the docs have a bug:
[open an issue](https://github.com/jfillman/clearance/issues).
