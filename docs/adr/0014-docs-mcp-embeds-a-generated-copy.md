---
summary: "The docs MCP server is a separate binary in its own Go module, on the official MCP Go SDK, with a build-time docs copy."
brief: >-
  clearance-docs mcp serves the docs to an assistant over MCP. It ships as a separate binary in its own Go module
  (tools/clearance-docs), importing nothing from the core, so the core keeps its rule that it holds no MCP server and
  imports no MCP SDK. The protocol comes from the official Go SDK, pinned to a tagged stable release, not hand-written
  JSON-RPC. The docs reach the binary as a copy that tools/clearance-docs/gen writes into the module before a
  release-style build, ignored by git, as the web UI bundle is: go:embed cannot reach docs/ from inside the module, and a
  committed copy would change in every docs pull request. A plain go build or go install embeds only a placeholder, and
  the program says so. The release image, make build-docs-mcp and CI's go job make the copy and test it.
audience: [author]
depth: 3
component: api-cli-web
---

# 0014. `clearance-docs mcp`: a separate module and binary, the official MCP Go SDK, and a docs copy made at build time

## Status

Accepted

## Date

2026-12-20

## Context

`clearance-docs mcp` (DOC-11, experimental) serves the docs of the binary's own release to an AI assistant over the
Model Context Protocol on stdio, offline. Three things had to be decided.

**Where it lives.** The core's rule (R-3, R-5; enforced by `internal/boundary`: `TestTheCoreImportsNoMCPOrModelSDK`,
`TestTheCoreHasNoSessionStoreMCPOrDispatchCode`) is that the core holds no MCP server and imports no MCP or model SDK.
A first version of this feature put `clearance docs mcp` in the `clearance` binary and failed those tests, correctly. The
boundary tests are not changed and take no exemption.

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

- The server is a separate program: `tools/clearance-docs`, with its **own `go.mod`** (module
  `github.com/jfillman/clearance/tools/clearance-docs`, the path of its directory, as `internal/argosrc/globparity`
  does). It imports nothing from the core module, so the root module and the `clearance` binary carry no MCP code and
  no MCP dependency, and the boundary tests pass unchanged. It ships as its own binary and its own release image
  (`clearance-docs`), to keep the boundary rule whole. A nested `go.mod` keeps the root's `go vet ./...` and
  `go test ./...` out of it, so CI vets and tests it in its own step.
- The server uses `github.com/modelcontextprotocol/go-sdk` (package `mcp`), pinned in `tools/clearance-docs/go.mod` to a
  tagged release (v1.9.1, stable). The SDK's licence is Apache-2.0 for code, with code not yet relicensed still under
  MIT; its LICENSE states that documentation contributions (excluding specifications) are licensed under CC-BY-4.0. We
  use no SDK documentation, so the CC-BY-4.0 clause does not bind us. Its dependencies are MIT, BSD and Apache-2.0.
- `tools/clearance-docs/gen` (`go run ./gen` there, or `make docs-corpus`) copies `docs/**/*.md`, `docs/errors.yaml`,
  `schemas/*.schema.json` and `VERSION` into one gzip-compressed tar, `corpus.tar.gz`, in
  `tools/clearance-docs/internal/docsmcp/corpus` (reproducible: sorted entries, fixed modes and times, no gzip name or
  time), which git ignores except for a committed placeholder; `internal/docsmcp/corpus.go` embeds the directory and
  decompresses the archive into memory at start. `make build-docs-mcp`, the image's
  Dockerfile and CI's `go` job run it before `go build` and then `CLEARANCE_REQUIRE_DOCS_CORPUS=1 go test -run
  TestEmbeddedCorpus ./internal/docsmcp`, which fails on the placeholder. CI also runs the built binary as an MCP
  server (`TestBinaryOverStdio`).
- A binary built without the copy (a plain `go build` or `go install`) refuses `clearance-docs mcp` with a message naming
  the step. The tests read the docs from the repository itself, so a docs change that breaks the server fails the
  module's `go test`.

## Consequences

- Docs pull requests change nothing for the server; the copy is always the tree being built.
- A plain `go build` or `go install` binary has no docs for the server; release binaries and images do. The command
  says so instead of serving nothing.
- The `clearance` binary does not grow: the SDK and the docs are in `clearance-docs`, about 2 MB larger for the docs.
- A second Go module means a second `go.mod` to keep tidy and update (Dependabot or equivalent must cover `tools/clearance-docs`).
- A new kind of file the server should read is added to `docsmcp.CorpusFiles` and, if it lives outside `docs/` and
  `schemas/`, to `tools/clearance-docs/Dockerfile`'s `COPY` lines.
- Moving the SDK to a new minor release is an ordinary dependency update; a major release, or leaving the SDK, is a
  new record.
