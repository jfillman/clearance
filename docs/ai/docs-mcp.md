---
summary: "clearance docs mcp (experimental): the docs of your binary's release as an MCP server on stdio, searchable by an assistant offline."
brief: >-
  clearance docs mcp runs a Model Context Protocol server on stdio that serves the docs built into the clearance
  binary: the pages of its own release, every error and refusal code, and the published JSON schemas. An assistant
  gets four read-only tools: search_docs, get_page (at depth 1, 2 or 3), get_schema and explain_code. It needs no
  network and cannot call a Clearance core or change anything. clearance docs mcp --print-config prints the JSON to
  add it to an assistant. Release binaries and images carry the docs; a plain go build does not, and the command
  says so. The command is experimental: its tools and output may change in any release.
audience: [operate, author]
depth: 3
component: api-cli-web
---

# The docs as an MCP server: `clearance docs mcp` (experimental)

`clearance docs mcp` serves these docs to an AI assistant over the
[Model Context Protocol](https://modelcontextprotocol.io/) (MCP), on stdio, from the `clearance` binary itself. The
docs are those of the binary's own release, built in when the binary was built, so the answers match the version you
run and nothing is fetched.

**Experimental.** The command, its tools and their output may change in any release, without the
[deprecation policy](../deprecations.md)'s notice.

## Add it to an assistant

```
clearance docs mcp --print-config
```

prints the JSON most assistants read for an MCP server, with the path of the binary you ran:

```json
{
  "mcpServers": {
    "clearance-docs": {
      "command": "/usr/local/bin/clearance",
      "args": ["docs", "mcp"]
    }
  }
}
```

Merge it into the assistant's MCP configuration. An assistant with a command line for this takes the same command and
arguments; for Claude Code: `claude mcp add clearance-docs -- clearance docs mcp`.

## The tools

| Tool | Arguments | Returns |
| --- | --- | --- |
| `search_docs` | `query`, optional `limit` (1 to 25, default 8) | Pages, best first: path, title, the heading of the best-matching section, a snippet, the summary, the page's depth and its URL. Keyword search over titles, summaries, briefs and text. |
| `get_page` | `path` (as `search_docs` gives it, or the page's address), optional `depth` | Depth 1: title, summary and URL. Depth 2: also the five-minute brief and the headings. Depth 3 (the default): the full Markdown. |
| `get_schema` | `name`, such as `evidence`, `policy` or `clearance-yaml` | The published JSON schema as text. An unknown name lists the schemas. |
| `explain_code` | `code`, such as `DG-PROTECTED` | What the code means, the usual cause, the fix and its [error page](../e/index.md). |

Every tool is read-only and marked so (`readOnlyHint`, and `openWorldHint: false`): the server holds the docs in
memory and has no client for a Clearance core, a cluster or any other service. A miss (no such page, schema or code) is
a tool error that names what does exist.

## What is built in

- Every page of this site, as its Markdown with its front matter (summary, brief, audience, depth), release
  placeholders filled for the binary's release.
- [`docs/errors.yaml`](../e/index.md), the error and refusal codes.
- The JSON schemas under `schemas/`.

Release binaries and the release image carry them. A plain `go build ./cmd/clearance` does not: the copy is made by
`make docs-corpus` (`go run ./tools/docscorpus`) before the build, as the Dockerfile and the release build do, and a
binary built without it stops with `this binary was built without the docs`. Why the copy is made at build time is in
[ADR 0014](../adr/0014-docs-mcp-embeds-a-generated-copy.md). The docs add about 2 MB to the binary.

## Limits

- The search is keyword matching, not semantic search: use the words the docs use ("outage policy", "break-glass").
- Pages only: no diagrams' images (each diagram's text description is in the page) and no API contract; the contract
  is published with each release.
- Answers are only as good as the pages. If the docs and the code disagree, the code wins and the docs have a bug.
