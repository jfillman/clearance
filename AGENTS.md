# Clearance core: working notes for agents and new contributors

Clearance is change assurance: it decides whether a change may proceed and records every decision in a
hash-chained evidence chain. This repository is the open-source core (Go, Apache-2.0). It is part of the Hangar
platform family and keeps that family's look; it must still build, install and run with nothing from Hangar.

Read `README.md` and `CONTRIBUTING.md` first. This file adds what a session needs to work here without a long brief.

## Layout

- `cmd/`: the binaries. `internal/`, `pkg/`: the core packages (decide, gate, evidence, store, api, server, ...).
- `providers/`: the `cmd/` mains, Dockerfiles and the CMP plugin and PreSync wait mains of argocd, observe-k8s and observe-aws; their
  library packages are under `internal/providers/`. The only importable packages are in `tools/publicapi/allowlist.txt`: a new
  one needs a stability doc (Stable, Beta, Internal) and an approved plan; otherwise put it under `internal/`.
- `charts/`: five Helm charts (clearance, clearance-argocd-agent, clearance-observe-k8s, clearance-observe-aws,
  clearance-witness). Chart versions come from the release tag; `Chart.yaml` stays `0.0.0-dev`.
- `contract/`: the generated OpenAPI documents. `client/`: the Go client. `clients/python/`: the generated Python
  client. `schemas/`: the published JSON schemas.
- `register/`, `terraform/`: GitHub Actions. `tools/`: test and release tooling. `docs/`: mkdocs site.

## Checks (what CI runs; run the ones your change touches before opening a PR)

Go 1.26 (CI pins 1.26.12). Python 3.11 and 3.13 for the client.

```
go vet ./...
test -z "$(gofmt -l .)"
go test -race ./...                    # Postgres tests skip without CLEARANCE_TEST_DSN
tools/fuzz-all.sh 10s
go run ./tools/pyclient -check && pytest -q clients/python
helm lint charts/<chart> --strict -f charts/<chart>/ci/<file>-values.yaml
go test ./internal/tools/charttest/
tools/dco/check.sh origin/main HEAD
```

Docker and kind jobs (`tools/chart-install-test/run.sh`, `tools/upgrade-test/run.sh`, the `cmp-*` scripts) run in CI;
run them locally only when your change touches charts, upgrades or the CMP plugin. Required checks on `main`: `go`,
`web-ui`, `changelog-frozen`, `render`, `install`, `agentgateway-conformance`, `docs`, `dco`, `actions-pinned`
(`.github/required-checks.txt`). No other job may have one of these names.

## Generated files: regenerate in the same PR

- API contract: `go generate ./internal/server ./internal/api` rewrites `contract/clearance-core.json` and
  `contract/clearance-api.json`. Tests fail if they are stale.
- Python client: `go run ./tools/pyclient` (CI runs `-check`).
- Schema `$id`s: `go test ./schemas -update`, then regenerate the contract.
- Chart golden files: `internal/tools/charttest/testdata`.
- The operating skill's references: `make docs-skill` rewrites `skills/clearance-operator/references/` after a change
  to an operate page, a prompt under `docs/ai/` or `docs/errors.yaml` (`make docs-check` fails when they are stale).

## Rules

- **Decisions.** Read `docs/adr/` before changing anything an ADR covers; a new technical decision gets an ADR in the same PR.
- **Sign off every commit**: `git commit -s`, trailer matching the author. The `dco` check covers every non-merge
  commit.
- Branch from `main`; one change per pull request; never push to `main`; do not merge your own PR.
- Merge commits, not squash or rebase.
- Changelog: add your entry as one file `changes/<section>/<name>.md` in the same PR as the change
  ([changes/README.md](changes/README.md)); never edit `CHANGELOG.md` or write under `## [Unreleased]` (a test fails).
  Docs change in the same PR as the behaviour. Release PRs change only `VERSION`,
  `clients/python/src/clearance_client/_version.py`, `CHANGELOG.md` and `changes/` (`go run ./tools/changelog
  -release X.Y.Z` writes the section and deletes the entries); maintainers cut tags.
- **Release readiness: the embedded UI.** Before a release PR is opened, run `gh release list --repo jfillman/clearance-ui`
  and compare its latest release with `version=` in `web-ui.lock`. They match, or the release PR body says why the lock
  is behind. A bump is its own PR (change both lines of the lock, check the sha256 against a download, `make web-ui-verify`).
  This is a manual step on purpose: CI makes no network call to find the latest release.
- **Stand alone.** Nothing here may need a repository, cluster, chart, service or name of the platform family
  (see `README.md`) to build, install or run. New API groups, labels and annotations derive from the product-domain
  setting (`internal/product`), never a literal domain. `internal/tools/namecheck` fails on any new platform name outside
  the changelog and test fixtures (`allow.txt` for code, `allow-docs.txt` for `docs/` and `README.md`): reword, do not
  add to its allow lists, and lower a file's count in the same PR when you remove a name. Existing names are being removed
  in a planned separation, so do not remove them either unless your task says so. The family's colours and type are
  intended.
- **Public repository.** No customer names, pricing, business reasoning, account ids or hosted-service internals in
  code, docs, commits, PRs or issues.
- **Public contract.** A change to an API route or field, the evidence schema, a wire protocol, chart values, CLI
  flags, a client's surface or a schema needs an approved plan. If yours is not covered, ask first.
- **Report honestly.** Say which checks you ran, which you skipped, and which fail.
- **AI tools.** What every contributor who uses one owes the reader is in [CONTRIBUTING.md](CONTRIBUTING.md#using-ai-tools).

## Asking

Open an issue labelled `needs-architect` with the question, what you checked, and what you would do if you had to
choose.
