---
summary: "clearance docs mcp uses the official MCP Go SDK and embeds a copy of the docs made at build time, not a committed copy."
brief: >-
  clearance docs mcp serves the docs to an assistant over MCP from the binary. Two choices follow. The protocol comes
  from the official Go SDK, github.com/modelcontextprotocol/go-sdk, pinned to a tagged stable release, not from
  hand-written JSON-RPC. The docs reach the binary as a copy that tools/docscorpus writes into
  internal/docsmcp/corpus before a release-style build, ignored by git, as the web UI bundle is: go:embed cannot
  reach docs/ from a package under internal/, a package at the repository root or under docs/ would be a new public
  Go package, and a committed copy would change in every docs pull request. A plain go build embeds only a
  placeholder, and the command says the docs are not built in. The Dockerfile, make build-release and CI's
  release-style job make the copy and test that the binary embeds it.
audience: [author]
depth: 3
component: api-cli-web
---

# 0014. `clearance docs mcp`: the official MCP Go SDK, and a docs copy made at build time

## Status

Accepted

## Date

2026-12-20

## Context

`clearance docs mcp` (DOC-11, experimental) serves the docs of the binary's own release to an AI assistant over the
Model Context Protocol on stdio, offline. Two things had to be decided.

**The protocol.** MCP is JSON-RPC with a handshake, capability negotiation, tool schemas and structured results, and
its specification still changes. A minimal implementation in this repository would have no dependency but would have
to follow every revision by hand. The official Go SDK follows the specification and is maintained with it.

**How the docs get into the binary.** `go:embed` reads only files in or below the package's own directory, so a package
under `internal/` cannot embed `docs/` and `schemas/`. The options were:

- a package at the repository root or under `docs/`: it could embed the files where they are, but it would be an
  importable package outside `internal/`, a new public Go surface (`tools/publicapi/allowlist.txt`) for a feature that
  is experimental;
- a copy committed under `internal/`, kept fresh by a test: every docs pull request (most of this repository's pull
  requests) would also have to regenerate and commit the copy, and two docs pull requests would conflict in it;
- a copy made at build time and ignored by git, the way the web UI's bundle reaches `internal/web/static`.

## Decision

- The server uses `github.com/modelcontextprotocol/go-sdk` (package `mcp`), pinned in `go.mod` to a tagged release
  (v1.9.1, stable). Its licence is Apache-2.0, with code not yet relicensed under MIT; its dependencies are MIT, BSD
  and Apache-2.0. Only `internal/docsmcp` and `cmd/clearance/docs_mcp.go` import it.
- `tools/docscorpus` copies `docs/**/*.md`, `docs/errors.yaml`, `schemas/*.schema.json` and `VERSION` into
  `internal/docsmcp/corpus`, which git ignores except for a committed placeholder; `internal/docsmcp/corpus.go` embeds
  the directory. `make docs-corpus` runs it; `make build-release`, the `Dockerfile` and the `web-ui` CI job run it
  before `go build` and then `CLEARANCE_REQUIRE_DOCS_CORPUS=1 go test -run TestEmbeddedCorpus ./internal/docsmcp`,
  which fails on the placeholder. The CI job also runs the built binary as an MCP server (`TestBinaryOverStdio`).
- A binary built without the copy (a plain `go build`) refuses `clearance docs mcp` with a message naming the step.
  The tests read the docs from the repository itself, so a docs change that breaks the server fails `go test`.

## Consequences

- Docs pull requests change nothing for the server; the copy is always the tree being built.
- A plain `go build` or `go install` binary has no docs for the server; release binaries and images do. The command
  says so instead of serving nothing.
- The binary grows by about 2 MB for the docs and about 2 MB for the SDK (the PR that added it measured both).
- A new kind of file the server should read is added to `docsmcp.CorpusFiles` and, if it lives outside `docs/` and
  `schemas/`, to the Dockerfile's `COPY` lines.
- Moving the SDK to a new minor release is an ordinary dependency update; a major release, or leaving the SDK, is a
  new record.
