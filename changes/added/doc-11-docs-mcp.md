- `clearance docs mcp` (experimental): the docs of the binary's own release as an MCP server on stdio, for an AI
  assistant, offline and read-only: `search_docs`, `get_page`, `get_schema` and `explain_code`. `clearance docs mcp
  --print-config` prints the JSON to add it to an assistant. Release binaries and images embed the docs (about 2 MB);
  a plain `go build` does not ([docs/ai/docs-mcp.md](docs/ai/docs-mcp.md), ADR 0014).
