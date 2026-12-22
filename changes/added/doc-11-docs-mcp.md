- `clearance-docs mcp` (experimental): the docs of a release as an MCP server on stdio, for an AI assistant, offline and
  read-only: `search_docs`, `get_page`, `get_schema` and `explain_code`. `clearance-docs mcp --print-config` prints the
  JSON to add it to an assistant. It is a separate program in its own Go module (`tools/clearance-docs`), published as the
  image `clearance-docs` with the release's docs built in (about 2 MB); the `clearance` binary and its module gain no
  MCP code or dependency. A `go install` or plain `go build` has no docs
  ([docs/ai/docs-mcp.md](docs/ai/docs-mcp.md), ADR 0014).
