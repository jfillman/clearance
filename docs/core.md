---
summary: "The Go core's reference in pages: the binary and API, configuration, tokens, the evidence ledger, the decision engine and the store."
brief: >-
  The Go core is one static binary that decides and records. Its reference was one long page and is now seven, each
  with its own summary: the binary and its API, configuration and metrics, sign-in, the clearance token and
  attestations, the evidence ledger, key rotation, the witness and sync, the decision engine with authentication, and
  the store. Old links into the long page keep working: this page moves them to the new page that holds the section.
audience: [operate, author, audit]
depth: 3
component: core
---

# The Go core

The Go core is the single `clearance` binary: it decides and records, enforces nothing and holds no session. Its
reference is split into the pages below.

## The pages

- [The Go core: the binary and its API](core/binary-api.md): The Go core: the clearance binary's subcommands and the core's HTTP API, with registered providers, decisions, outcomes and records, and clients.
- [The Go core: the foreign profile](core/foreign-profile.md): The foreign profile: how a gateway with no session asks the core for a decision with a plain AuthZEN request.
- [The Go core: configuration and metrics](core/configuration.md): Every environment variable of the Go core, how it maps to chart values, and the core's Prometheus metrics, including exception surge.
- [The Go core: sign-in, the clearance token and attestations](core/tokens.md): Fresh sign-in for person writes, the clearance token's format, claims and verification, and change attestations with trusted roots.
- [The Go core: the evidence ledger](core/ledger.md): The evidence ledger: a transparency log of record hashes, its state in readyz and the chain, alerts, volume and rebuilding, and its keys.
- [The Go core: rotating the log key, the witness and sync](core/ledger-keys.md): Rotating the ledger's log key, the witness, the local anchored checkpoint, what is not built, and the sync sender, sync receiver and hosted-recorder mode.
- [The Go core: the decision engine, policy bundles and authentication](core/decisions-and-auth.md): The decision engine, policy bundles, database authentication, workload authentication and the signing key sets of other issuers.
- [The Go core: the ext\_authz adapter](core/extauthz.md): The Envoy ext_authz adapter, clearance-extauthz, its mapping, its failures and its chart values.
- [The OpenTelemetry exporter](core/otel.md): clearance-otel, the optional image that sends a span for each runtime decision, and what it can read.
- [The Go core: the store, building and testing](core/store.md): The Postgres store with its one writer, coverage reads and background indexes, chain-suspect state, and building and testing the core.

## Links to the old page

This page used to hold the whole reference. A link into one of its old sections, such as `/core/#the-signed-grant-feed-c-10-built`,
moves you to the page that holds the section now. That move needs JavaScript; with it off, pick the page from the list above.
