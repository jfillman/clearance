---
summary: "Lists every artifact a release publishes and where to verify it, which parts are stable, beta or internal, and how versions and deprecations work."
brief: >-
  This page is for anyone who consumes a Clearance release: its charts, images, API, clients, actions or check
  runs. It lists each artifact the release workflow publishes on a vX.Y.Z tag, with its location, how to verify
  it and its stability. It then says which parts are stable, beta or internal, how the embedded UI is released,
  the version policy while the core is 0.x and from 1.0, and how an item is deprecated and removed. A final
  section covers the names that depend on the product domain. Locations and signing identities are copied from
  the release workflow, so replace vX.Y.Z with the tag and the owner placeholder with the repository owner.
audience: [operate, author]
depth: 3
component: install
---

# What a release publishes, and what you may depend on

Status: Built. This page is for anyone who consumes a Clearance release: installs its charts, pulls its images, calls
its API, imports its clients, uses its actions or checks its check runs. It lists every artifact a release publishes
with where it lives and how to verify it, then says which parts are **stable**, **beta** or **internal**, how
versions move, and how an item leaves.

The artifact list is the release workflow, `.github/workflows/release.yaml`, which runs on a `vX.Y.Z` tag. Locations and
signing identities below are copied from it. Replace `vX.Y.Z` with the release tag, `X.Y.Z` with its version, and
`<owner>` with the repository owner (`jfillman` for the upstream project).

## What each release publishes

The signing identity for everything signed is the release workflow of this repository at the tag:
`https://github.com/<owner>/clearance/.github/workflows/release.yaml@refs/tags/vX.Y.Z`, with the OIDC issuer
`https://token.actions.githubusercontent.com`. No long-lived release key exists. `cosign verify` and `cosign
verify-attestation` take them as `--certificate-identity` and `--certificate-oidc-issuer`
([verify-images.md](verify-images.md) has the full commands, offline too).

<!-- consumers:artifacts -->

| Artifact | Location | How to verify | Stability |
|---|---|---|---|
| Image `clearance` (the core, api and CLI) | `ghcr.io/<owner>/clearance:vX.Y.Z`, linux/amd64 and linux/arm64 | `cosign verify` on the image, with the identity above; SPDX SBOM and provenance attached to the index | Stable (name and tag scheme) |
| Image `clearance-argocd-agent` | `ghcr.io/<owner>/clearance-argocd-agent:vX.Y.Z` | `cosign verify`, as above | Stable (name and tag scheme) |
| Image `clearance-cmp` (the Argo CD plugin) | `ghcr.io/<owner>/clearance-cmp:vX.Y.Z` | `cosign verify`, as above | Stable (name and tag scheme) |
| Image `clearance-wait` (the PreSync wait) | `ghcr.io/<owner>/clearance-wait:vX.Y.Z` | `cosign verify`, as above | Stable (name and tag scheme) |
| Image `clearance-observe-k8s` | `ghcr.io/<owner>/clearance-observe-k8s:vX.Y.Z` | `cosign verify`, as above | Stable (name and tag scheme) |
| Image `clearance-observe-aws` | `ghcr.io/<owner>/clearance-observe-aws:vX.Y.Z` | `cosign verify`, as above | Stable (name and tag scheme) |
| Image `clearance-witness` | `ghcr.io/<owner>/clearance-witness:vX.Y.Z` | `cosign verify`, as above | Stable (name and tag scheme) |
| Image `clearance-slack` | `ghcr.io/<owner>/clearance-slack:vX.Y.Z` | `cosign verify`, as above | Stable (name and tag scheme) |
| Image `clearance-grc` | `ghcr.io/<owner>/clearance-grc:vX.Y.Z` | `cosign verify`, as above | Stable (name and tag scheme) |
| Image `clearance-extauthz` (the Envoy ext_authz adapter, beta) | `ghcr.io/<owner>/clearance-extauthz:vX.Y.Z` | `cosign verify`, as above | Stable (name and tag scheme) |
| Image `clearance-otel` (the OpenTelemetry exporter; its `clearance.*` span attribute names and `otelExport` values are beta too; [core/otel.md](core/otel.md)) | `ghcr.io/<owner>/clearance-otel:vX.Y.Z` | `cosign verify`, as above | Beta |
| Image `clearance-docs` (the docs MCP server, experimental) | `ghcr.io/<owner>/clearance-docs:vX.Y.Z` | `cosign verify`, as above | Stable (name and tag scheme) |
| Image `clearance-vanta-mock` (a test double for the GRC push, for tests only) | `ghcr.io/<owner>/clearance-vanta-mock:vX.Y.Z` | `cosign verify`, as above | Internal |
| Chart `clearance` | `oci://ghcr.io/<owner>/charts/clearance`, version `X.Y.Z` | `cosign verify ghcr.io/<owner>/charts/clearance@<digest>`; the digest is in the release notes and the signed image manifest | Stable (published values keys) |
| Chart `clearance-argocd-agent` | `oci://ghcr.io/<owner>/charts/clearance-argocd-agent`, version `X.Y.Z` | `cosign verify` on the chart digest, as above | Stable (published values keys) |
| Chart `clearance-observe-k8s` | `oci://ghcr.io/<owner>/charts/clearance-observe-k8s`, version `X.Y.Z` | `cosign verify` on the chart digest, as above | Stable (published values keys) |
| Chart `clearance-observe-aws` | `oci://ghcr.io/<owner>/charts/clearance-observe-aws`, version `X.Y.Z` | `cosign verify` on the chart digest, as above | Stable (published values keys) |
| Chart `clearance-witness` | `oci://ghcr.io/<owner>/charts/clearance-witness`, version `X.Y.Z` | `cosign verify` on the chart digest, as above | Stable (published values keys) |
| Python wheel and sdist `clearance-core-client` | Release assets `clearance_core_client-X.Y.Z-py3-none-any.whl` and the sdist; not on a package index | `sha256sum -c SHA256SUMS` | Beta |
| Go module packages | `github.com/<owner>/clearance` at the tag: `client/`, `pkg/issuerkeys`, `pkg/syncverify`, `sdk/gate` (the [Go gate SDK](gate-sdk.md)) and `sdk/gate/gatetest` (its test kit), and `providers/argocd/crd` (embedded installer YAML); `contract/clearance-core.json`, `contract/clearance-api.json`, `contract/sync.schema.json` and `schemas/*.schema.json` are published as release assets, and the Go packages of `contract` and `schemas` are not for import; fetched by `go get` at `vX.Y.Z`, not a release asset | The Go checksum database and your `go.sum`; the tag is cut on `main` by a maintainer | Stable (`client`, `pkg/issuerkeys`, `pkg/syncverify`); Beta (`sdk/gate`, `sdk/gate/gatetest`, `providers/argocd/crd`); Internal (the Go API of `contract` and `schemas`) |
| Contract documents | Release assets `clearance-core.json` and `clearance-api.json` | `sha256sum -c SHA256SUMS` | Stable (routes) |
| Schemas | Release assets `sync.schema.json` and every `*.schema.json` under `schemas/` (evidence, statement, change-attestation, change-description, change-request, kind, policy, clearance-yaml, agent-definition, gate) | `sha256sum -c SHA256SUMS` | Stable (evidence, statement, change-description); Beta (the rest) |
| Agent-definition schema | Release asset `agent-definition.schema.json`, from the `schemas/` directory: Clearance's schema for an agent definition. Its profile names the sections the core reads; any other profile key must be an object and the core passes it through unread, so a platform may add its own sections and check them with a stricter schema of its own; a definition review counts adding, changing or removing such a section as a change in authority (tier 2). The same holds for a trigger whose `type` is a lower-case word other than `manual`, `interval`, `alert` and `event`: its other fields are free, the core passes it through unread, and a definition review counts any change to it as a change in authority | `sha256sum -c SHA256SUMS` | Beta |
| `compat.json` (the compatibility table `clearance upgrade check` reads) | Release asset `compat.json` | `sha256sum -c SHA256SUMS` | Beta |
| Decision-replay corpus | Release asset `golden-corpus.jsonl`: decisions recorded from the reference engine with the Hangar policy pack, for consumers that check their own decision path against the core's. It will leave this list when that pack moves out of the core. | `sha256sum -c SHA256SUMS` | Beta |
| Gate subject corpus | Release asset `golden-subjects.jsonl`: change requests and the classification the Go core's gate gave each, recorded from the core by the gate's subject-corpus test. Each line names the gate policy it was recorded under in `baseline` (`lab`, `stamps`, `registries` or `tf-tier2`); a replay must use the same policy, which is defined by `corpusBaseline` in the gate package's subject_corpus_test.go at the same tag. | `sha256sum -c SHA256SUMS` | Beta |
| SBOM | Release asset `clearance-vX.Y.Z.spdx.json` (SPDX of the `clearance` image); also attested on the image | `cosign verify-attestation --type spdxjson` on the image, with the identity above; `sha256sum -c SHA256SUMS` for the file | Beta |
| Image manifest and trust root | Release assets `clearance-vX.Y.Z-images.json` (every image and chart by digest), its `.sigstore.json` bundle, each image's `<image>-vX.Y.Z.sigstore.json` bundle and `trusted_root.json` | `cosign verify-blob --bundle ... --trusted-root trusted_root.json` with the identity above, offline ([verify-images.md](verify-images.md)) | Beta |
| `SHA256SUMS` | Release asset `SHA256SUMS`: one line per other file in the release | Integrity only, not authenticity: it is not signed. Check it against the release page; use the signed image manifest for the images and charts | Stable |
| Action `register` | `<owner>/clearance/register@vX.Y.Z`, from `register/action.yml`; fetched by `uses:` at the tag, not a release asset | Pin the tag's commit SHA; the action builds `clearance` from its own checkout | Stable |
| Action `terraform` | `<owner>/clearance/terraform@vX.Y.Z`, from `terraform/action.yml`; fetched by `uses:` at the tag, not a release asset | Pin the tag's commit SHA; the action builds `clearance` from its own checkout | Stable |
| Action `gate` | `<owner>/clearance/gate@vX.Y.Z`, from `gate/action.yml`: the generic CLI gate ([cli-gate.md](cli-gate.md)); fetched by `uses:` at the tag, not a release asset | Pin the tag's commit SHA; the action builds `clearance` from its own checkout | Experimental |

<!-- /consumers:artifacts -->

`SHA256SUMS` is written by `tools/release-assets.sh` just before the release is created. It lists every regular file in the
release's `dist/` directory by bare name (wheel, sdist, SBOM, `compat.json`, the contract documents, the schemas, the image
manifest, the Sigstore bundles and `trusted_root.json`), sorted, and does not list itself.

The Go module packages and the actions are not built or signed by the workflow: the tag itself is the publication.
Every other Go package is under `internal/` and is not importable. `tools/publicapi/allowlist.txt` lists the importable ones, each
with its stability in its package comment, and a test fails when a package outside `internal/` is added without both.

## Stability

Three words. They say what a release will not change under you.

- **Stable**: documented, tested, and changed only under the [version policy](#version-policy) and the
  [deprecation rule](#deprecation).
- **Beta**: usable and kept working in practice, but it may change in a minor release with a CHANGELOG entry and no
  deprecation period.
- **Internal**: not a surface. It can change or disappear in any release without notice.

**Stable**

- The five charts' published values keys, as documented in each chart's README (`charts/<chart>/README.md`) and
  `values.yaml`.
- The HTTP routes in the two contract documents, `contract/clearance-core.json` and `contract/clearance-api.json`
  (methods, paths, parameters, request and response fields, error codes).
- The evidence, statement and change-description schemas, `schemas/evidence.schema.json`,
  `schemas/statement.schema.json` and `schemas/change-description.schema.json`.
- The images' names and tag scheme (`ghcr.io/<owner>/<image>:vX.Y.Z`), except the GRC test double, which is Internal.
- The CLI commands and flags documented in [cli.md](cli.md), and `clearance packet` with the flags in
  [packet.md](packet.md), except `--stream` and `--reason-file`, which are Beta (below).
- The group directory settings of the core and the api ([directory.md](directory.md#kinds-and-settings)):
  `CLEARANCE_DIRECTORY_KIND` (`backstage`, `file` or unset), `CLEARANCE_DIRECTORY_URL`, `CLEARANCE_DIRECTORY_TOKEN_FILE`,
  `CLEARANCE_DIRECTORY_TOKEN_AUDIENCE`, `CLEARANCE_DIRECTORY_FILE` and `CLEARANCE_DIRECTORY_POLL_SECONDS`, and the
  clearance chart's `directory.kind`, `directory.backstage.url`, `directory.backstage.tokenFile` and
  `directory.backstage.tokenAudience`. `BACKSTAGE_URL`, `BACKSTAGE_TOKEN_FILE` and the chart's `backstage.url` and
  `backstage.tokenAudience` are their deprecated aliases (below).
- The `register` and `terraform` actions' inputs and outputs (tables below).
- The check-run names and title prefix and the comment marker (table below).
- The Go packages `client/`, `pkg/issuerkeys` and `pkg/syncverify` (their exported API). `tools/publicapi/allowlist.txt`
  lists every importable package and a test fails on any other. `syncverify.RecordBytes` returns a record's canonical JSON,
  its `hash` included: the line a packet's `evidence/records.jsonl` has for it. The hash is SHA-256 of the same JSON
  without that field.

**Beta**

- The Python client, `clearance-core-client`, including `verify_token` and the `verify` extra (`trusted_key_file`,
  `trusted_thumbprints`, `require_token`; off by default).
- Search and coverage over a mirrored stream: `GET /v1/sync/streams/{id}/evidence` and
  `GET /v1/sync/streams/{id}/coverage` ([sync/search.md](sync/search.md)), new in this release.
- The Go package `providers/argocd/crd` (it embeds the installer YAML).
- The Go gate SDK, `sdk/gate` ([gate-sdk.md](gate-sdk.md)): its exported API. New in this release. It imports the
  module's internal packages; those stay Internal.
- The gate SDK's test kit, `sdk/gate/gatetest` ([gate-sdk.md](gate-sdk.md#the-test-kit-gatetest)), and the
  conformance suite's gate role, `clearance conformance --role gate --kind <kind> [--level L1|L2]`
  ([provider-protocol.md](provider-protocol/conformance.md#gate-sdk-4)): the kit's exported API, the role's flags, its assertion
  ids and levels, and the report's `kind`, `level` and `want`. New in this release.
- The generic CLI gate ([cli-gate.md](cli-gate.md), new in this release): the commands `clearance gate hold`,
  `release`, `report` and `run`, their flags and exit codes (0 cleared, 3 holding, 1 refused or unreachable, 2 usage),
  and the configuration schema `clearance.gate/v1` (`schemas/gate.schema.json`). Its `gate` action is Experimental.
- The command `clearance policy check` ([cli/commands.md](cli/commands.md#clearance-policy-check-beta), new in 0.81.0): its
  flags, its exit codes (0 accepted, 1 refused or a source is missing, 2 usage) and its output.
- A gate's trust in the clearance token (SDK-19, new in this release, off by default;
  [trust-model.md](gate/trust-model.md)): `sdk/gate` `Config.TrustedKeys`, `TrustedThumbprints`, `RequireToken`,
  `LoadTrustedKeys` and `ErrUnpinnedKey`; the flags `--trusted-key-file`, `--trusted-key-thumbprint` and
  `--require-token` and the variables `CLEARANCE_TRUSTED_KEY_FILE`, `CLEARANCE_TRUSTED_KEY_THUMBPRINTS` and
  `CLEARANCE_REQUIRE_TOKEN` on `clearance hold`, `release` and `register` and on `clearance gate hold`, `release` and
  `run`; the inputs `trusted-key-file`,
  `trusted-key-thumbprint` and `require-token` of the `terraform` and `register` actions (in the table below, whose
  rows are otherwise Stable). The `gate` action takes the same inputs and is Experimental as a whole.
- The Argo CD agent's `parent-source` annotation on an Application (`D/parent-source` under a product domain `D`; the
  legacy name is `clearance.hangar.io/parent-source`): its name and its value, a JSON array of Argo CD source objects of
  at most 64 KiB ([gate.md](gate/annotation-parent.md#a-switched-application-follows-its-parent-the-parent-source-annotation-cf-19)). New in
  this release; it may change in a minor release with a CHANGELOG entry until it is promoted to Stable.
- The adoption form of an Argo CD Application (new in 0.81.0;
  [annotation-opt-in.md](gate/annotation-opt-in.md#a-new-application-held-from-its-first-version)): the plugin parameter `adopt`, the
  plugin's error code `CMP-REFUSED-NOT-ADOPTED`, the agent's metric `clearance_agent_unadopted_applications{reason}`
  (`waiting_for_core`, `blocked`) and the agent chart's alert `ClearanceApplicationNotAdopted`. The code keeps its meaning, like every
  code of the plugin; the rest may change in a minor release with a CHANGELOG entry until it is promoted to Stable. The text of the agent's status is for people.
- The `record-reader` role (new in this release; [clearance-api/record-reader.md](clearance-api/record-reader.md)):
  `CLEARANCE_API_RECORD_READERS`, the chart value `api.recordReaders` (Beta, unlike the chart values above) and the
  `id: <seq>` line a record stream begins with.
- The Argo CD glob engine setting: the plugin sidecar's `CLEARANCE_ARGOCD_GLOB` (`3.5` default, or `3.6`). The agent
  chart's `argocd.globEngine`, which renders it into the sidecar patch, is a new values key and follows the Stable
  chart-values rule above like every other key; only the sidecar setting is Beta
  ([install-argocd-plugin.md](install-argocd-plugin.md)).
- `observe-k8s policy check --namespaces a,b <file>` (new in this release): its exit status (non-zero when the policy records writes in one of the namespaces without their content). The text it prints is for people.
- The core's opt-in `/metrics` endpoint (`CLEARANCE_METRICS_LISTEN`, chart `core.metricsListen`): a separate listener, off by default, in the Prometheus text format. The Go runtime names (`go_goroutines`, `go_memstats_*`, `go_gc_*`) and the core's gauges (`clearance_core_verify_records`, `clearance_core_verify_total_records`) may gain or lose series in a minor release with a CHANGELOG entry. The api's endpoint (`CLEARANCE_API_METRICS_LISTEN`) is Beta on the same terms.
- The core's ledger and gate metrics on the same listener (new in this release): `clearance_ledger_state{state}`, `clearance_ledger_pending_records`, `clearance_ledger_last_witnessed_timestamp_seconds`, `clearance_ledger_tier3_wait`, `clearance_ledger_checkpoint_failures_total{reason}` (written only while the ledger is on) and `clearance_gate_holding{reason}`; from 0.78.0 also `clearance_gate_clears_total{names}`, `clearance_grant_feed_entries{cluster}` and `clearance_grant_feed_max_entries`, with the alert `ClearanceGrantFeedNearLimit`. Their names, label names and label values are listed in [core.md](core/configuration.md#metrics); they are never renamed (a replacement is added and the old one deprecated), and they may gain series in a minor release with a CHANGELOG entry.
- The core's `clearance_records_written_total{kind,source}` on the same listener and the observe-k8s collector's opt-in `/metrics` endpoint (`--metrics-listen`, `CLEARANCE_OBSERVE_METRICS_LISTEN`, chart `metricsListen`): `clearance_observe_events_received_total`, `clearance_observe_events_filtered_total{rule}`, `clearance_observe_exceptions_total{exception,kind,actor}`, `clearance_observe_undetailed_writes_total{object_namespace}`, `clearance_observe_audit_detail_missing{object_namespace}`, `clearance_observe_queue_bytes` and `clearance_observe_queue_oldest_seconds` (new in this release). The names and label names are listed in [core.md](core/configuration.md#metrics) and [observe-k8s.md](observe-k8s/collector.md#metrics) and are never renamed (a replacement is added and the old one deprecated); label values follow the deployment's providers, rules and actors, and series may be added in a minor release with a CHANGELOG entry.
- The Argo CD agent's opt-in `/metrics` endpoint (`--metrics-listen`, `CLEARANCE_AGENT_METRICS_LISTEN`, chart `metricsListen`; new in this release): `clearance_agent_trusted_keys`, `clearance_agent_feed_reads_total{result}` (`verified`, `untrusted_key`, `refused`, `unavailable`) and `clearance_agent_feed_verified_timestamp_seconds` ([docs/gate/trust-model.md](gate/trust-model.md#the-agents-metrics)).
- The core's records rate per sender (new in this release): the 429 with `Retry-After` on `POST /v1/records`, the settings
  `CLEARANCE_RECORDS_RATE` and `CLEARANCE_RECORDS_BURST`, the chart values `core.recordsRateLimit.perSecond` and `.burst`,
  and the counter `clearance_records_rejected_total{source,reason}` (reason `sender-rate`) on the core's metrics listener.
  The defaults (50 a second, burst 500) may change in a minor release with a CHANGELOG entry; the metric's names and label
  names are never renamed, and new `reason` values may be added in a minor release. The Go client's `ErrRateLimited` and
  `APIError.RetryAfter`, and the Python client's `CoreRequestError.retry_after`, follow their packages' rules
  ([core.md](core/binary-api.md#decisions-outcomes-and-records), [provider-protocol.md](provider-protocol/protocol.md#the-records-rate)).
- The core's bound on writes in flight (new in this release): the 503 with `Retry-After` on `POST /v1/records`, the settings
  `CLEARANCE_RECORDS_INFLIGHT` and `CLEARANCE_RECORDS_INFLIGHT_WAIT`, the chart values `core.recordsInflight.max` and
  `.wait`, the `busy` value of `clearance_records_rejected_total`'s `reason`, and the gauge `clearance_records_inflight`.
  The defaults (64 slots, a 2 s wait) may change in a minor release with a CHANGELOG entry; the metric names and label
  names are never renamed. The Go client's `UnavailableError.RetryAfter` and the Python client's
  `CoreUnavailable.retry_after` follow their packages' rules ([core.md](core/binary-api.md#decisions-outcomes-and-records),
  [provider-protocol.md](provider-protocol/protocol.md#a-busy-core)).
- The core's measure of evidence size (new in this release): the settings `CLEARANCE_EVIDENCE_WARN_RECORD_BYTES` and
  `CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES`, the chart values `core.evidenceWarn.recordBytes` and `.senderHourBytes`, and
  the metrics `clearance_record_size_bytes{sender}`, `clearance_sender_hour_size_bytes`,
  `clearance_sender_hour_untracked_total` and `clearance_change_size_bytes`. The defaults (1 MiB, 64 MiB) and the buckets may
  change in a minor release with a CHANGELOG entry; the metric names, the label name and its values are never renamed. The
  text of the log line is for people ([core.md](core/configuration.md#evidence-size)).
- The core's exception surge alert (new in this release; chart `core.alerts.exceptionSurge.enabled`, `.factor`, `.minPerHour`): `ClearanceExceptionSurge`. Its severity, expression and duration and the values' defaults may change in a minor release with a CHANGELOG entry; the runbook is [Exception surge](core/configuration.md#exception-surge).
- The collector's exception surge alert (new in this release; observe-k8s chart `alerts.enabled`, `alerts.labels`, `alerts.exceptionSurge.enabled`, `.factor`, `.minPerHour`, all off by default): a `PodMonitor` for the collector's metrics port (`alerts.enabled`) and the `PrometheusRule` with `ClearanceObserveExceptionSurge`, from `clearance_observe_exceptions_total`. Its severity, expression and duration and the values' defaults may change in a minor release with a CHANGELOG entry; see [Exception surge](observe-k8s/collector.md#exception-surge).
- The collector's audit detail alert (new in this release; observe-k8s chart `alerts.auditDetail.enabled`, off by default): `ClearanceObserveAuditDetailMissing` in the same `PrometheusRule`, from `clearance_observe_audit_detail_missing`. Its severity, expression and duration may change in a minor release with a CHANGELOG entry; see [Audit detail](observe-k8s/collector.md#audit-detail).
- The core's ledger alerts (new in this release), in the `clearance-ledger` group of the same opt-in `PrometheusRule`: `ClearanceLedgerStalled` (critical with `CLEARANCE_LEDGER_TIER3_WAIT` on, warning with it off) and `ClearanceLedgerCheckpointFailing` (warning). Their names, severities, expressions and durations may change in a minor release with a CHANGELOG entry; the runbook is [Ledger alerts](core/ledger.md#ledger-alerts).
- The AWS collector's reader roles and rule regions (new in this release; observe-aws chart `aws.reader.roleARN` and `.externalId`,
  `aws.trailReader.roleARN` and `.externalId`, and `eventRuleRegions`, all empty by default; the members `reader`, `trailReader` and
  `ruleRegions` of the collector's `--config`), and the health check `role-assumed`. They may change in a minor release with a
  CHANGELOG entry; see [Onboarding an account](observe-aws.md#onboarding-an-account).
- The core's opt-in alerts (chart `core.alerts.enabled`, `core.alerts.labels`, `core.alerts.verifiedStaleAfter`): a `PodMonitor` and a `PrometheusRule` with the alerts `ClearanceChainSuspect` and `ClearanceChainVerificationStale`. Their names, severities and the values may change in a minor release with a CHANGELOG entry; they read the Beta core gauges above and `clearance_chain_suspect`, `clearance_chain_verified_count` and `clearance_chain_verified_timestamp_seconds`. When `ClearanceChainSuspect` fires, check the chain with [`clearance chain verify`](cli/chain-and-support.md#clearance-chain-verify); once the finding is investigated, [`clearance chain clear-suspect`](cli/chain-and-support.md#clearance-chain-clear-suspect) clears the marker and the core's next start records the clear in the chain, if the audit append succeeds (check the core log; a retry on a later start is skipped while a new uncleared marker exists, so clear that first).
- The comparison with the witnesses at a start (new in this release;
  [core.md](core/ledger.md#the-witnesses-are-asked-at-every-start)): `ledger.comparison` in `/readyz`,
  `ledger.requireWitnessAtStart` and `CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START`. A chain-suspect state can now come
  from a start, with a reason that begins with `core start:`.
- Evidence packets of mirrored streams (new in this release): `clearance packet --stream`, and the packet fields
  `header.chain.stream` and `header.mirrored_streams_not_read` ([packet.md](packet.md#a-packet-of-a-mirrored-stream)).
- `clearance packet --reason-file` and its codes (new in 0.81.0; [packet.md](packet.md#why-no-packet-was-made-in-one-word)). A
  release can add a code: take one you do not know as `failed`.

**Experimental**

- The `gate` action (`gate/action.yml`, new in this release; the generic CLI gate's action, [cli-gate.md](cli-gate.md)):
  its inputs and outputs (table below) may change in any release, with a CHANGELOG entry. Docs write its reference as
  `<owner>/clearance/gate@<ref>`.

**Internal**

- Everything under `internal/` and `tools/`, test data, and any route or field not in a contract document.
- The Go API of `contract/` and `schemas/`: the published surface is the release assets drawn from them
  (`clearance-core.json`, `clearance-api.json`, `sync.schema.json` and `schemas/*.schema.json`), not every file there.

Anything this page does not name, such as the images' contents and flags and the schemas other than the three named
stable, is Beta in the table above; read the table's word as the commitment.

### A hold that waits on the evidence ledger

A change in `holding` with `evidence_wait` needs no person: its approvals are complete, and the core clears it by itself once
the [evidence ledger](core/ledger.md#the-evidence-ledger-c-3) can checkpoint again. A consumer that shows what a hold needs must
read that field (`GET /v1/clearances` and the change itself carry it): show that the change waits on the ledger, with
`evidence_wait.reason`, and ask nobody to clear it. A change that shows only its approvals looks finished while it is not. One
exception: when an approval is set aside while the change waits (`approvals[].set_aside`), the field stays and the
`requirement` is open again, so that change does need a person; count only the approvals without `set_aside`.

The core's `ledger.state` records ([core.md](core/ledger.md#the-state-in-the-evidence-chain)) are the history of the same trouble
(Beta: `detail` may gain keys in a minor release with a CHANGELOG entry).

### Check runs and the comment marker

The GitHub App posts two check runs on a pull request's head and at most one comment, from `internal/githubapp/githubapp.go`.
Tools that read them match on these strings.

<!-- consumers:check-runs -->

| Item | Value | Meaning | Stability |
|---|---|---|---|
| Check-run name | `Clearance / agent-identity` | The agent-identity verdict | Stable |
| Check-run name | `Clearance / agent-scope` | The agent-scope verdict | Stable |
| Title prefix | `needs a person: ` | Starts the title of the agent-scope check run of a pull request that needs a person's merge; the run is neutral, never success | Stable |
| Comment marker | `<!-- clearance:provenance -->` | Marks the App's comment on the pull request. The App posts the comment only when its comments setting is `agent-failures`, the pull request is agent-authored and a verdict failed; a passing pull request gets the two check runs and no comment | Stable |

<!-- /consumers:check-runs -->

### The actions' inputs and outputs

From each action's `action.yml`. Each needs `permissions: id-token: write` on the calling job. The `terraform` action's `step` input is `hold`, `release` or `report`, and the `gate` action's (experimental) `hold`, `release`, `report` or `run`; the Required column says which steps need each input (checked against `action.yml` and the `clearance hold`, `release` and `report` and `clearance gate` commands). An input marked `no` is optional in every step.

<!-- consumers:actions -->

| Action | Kind | Name | Required | Default |
|---|---|---|---|---|
| `register` | input | `url` | yes | |
| `register` | input | `app` | yes | |
| `register` | input | `env` | yes | |
| `register` | input | `cluster` | yes | |
| `register` | input | `after` | yes | |
| `register` | input | `before` | no | `""` |
| `register` | input | `audience` | no | `clearance` |
| `register` | input | `trusted-key-file` | no | `""` |
| `register` | input | `trusted-key-thumbprint` | no | `""` |
| `register` | input | `require-token` | no | `false` |
| `register` | input | `args` | no | `""` |
| `register` | output | `result` | | |
| `terraform` | input | `step` | all steps | |
| `terraform` | input | `url` | all steps | |
| `terraform` | input | `plan` | all steps | |
| `terraform` | input | `clearance` | release, report | `""` |
| `terraform` | input | `app` | hold | `""` |
| `terraform` | input | `env` | hold | `""` |
| `terraform` | input | `backend` | hold | `""` |
| `terraform` | input | `state-key` | hold | `""` |
| `terraform` | input | `workspace` | no | `default` |
| `terraform` | input | `binary` | no | `terraform` |
| `terraform` | input | `json` | no | `""` |
| `terraform` | input | `apply-log` | report | `""` |
| `terraform` | input | `audience` | no | `clearance` |
| `terraform` | input | `trusted-key-file` | hold, release | `""` |
| `terraform` | input | `trusted-key-thumbprint` | hold, release | `""` |
| `terraform` | input | `require-token` | hold, release | `false` |
| `terraform` | input | `args` | no | `""` |
| `terraform` | output | `clearance` | | |
| `terraform` | output | `result` | | |
| `terraform` | output | `state` | | |
| `gate` | input | `step` | all steps | |
| `gate` | input | `url` | all steps | |
| `gate` | input | `config` | no | `gate.yaml` |
| `gate` | input | `clearance` | release, report | `""` |
| `gate` | input | `exit-code` | report | `""` |
| `gate` | input | `apply-log` | no | `""` |
| `gate` | input | `apply` | run | `""` |
| `gate` | input | `audience` | no | `clearance` |
| `gate` | input | `trusted-key-file` | hold, release, run | `""` |
| `gate` | input | `trusted-key-thumbprint` | hold, release, run | `""` |
| `gate` | input | `require-token` | hold, release, run | `false` |
| `gate` | input | `args` | no | `""` |
| `gate` | output | `clearance` | | |
| `gate` | output | `result` | | |
| `gate` | output | `state` | | |

<!-- /consumers:actions -->

## Clearance UI

The web UI is a separate repository, [clearance-ui](https://github.com/jfillman/clearance-ui), released on its own
`vX.Y.Z` tags. It is published two ways, and a host chooses one:

- **The package** `@jfillman/clearance-ui`: the views and the design kit, for a host that embeds them in its own
  application. It is a git-tag dependency (`"@jfillman/clearance-ui": "jfillman/clearance-ui#vX.Y.Z"`), the tagged commit
  holds the built `dist/`, and nothing builds at install. The tag is the package version.
- **The tarball** `clearance-ui-web-X.Y.Z.tar.gz`: the standalone shell that `clearance web` serves, attached to that
  tag's GitHub release with a `clearance-ui-web-X.Y.Z.tar.gz.sha256` file beside it.

**Which UI a Clearance release carries.** `web-ui.lock` in this repository names the clearance-ui repository, the
`version` and the `sha256` of that version's tarball. The release build runs `make web-ui` (`go run ./tools/webui`),
which downloads the tarball over https, refuses it unless its sha256 is the one in `web-ui.lock` (the `.sha256` file
beside the tarball is never read), and extracts it into the binary and image. So the tarball and its sha256 for a
Clearance release are the `version` and `sha256` lines of `web-ui.lock` at that release's tag, and the package tag is
`v` plus that `version`. [web.md](web.md#building-the-bundle-in) describes the step.

**What a host may depend on.** [The host contract](https://github.com/jfillman/clearance-ui/blob/main/docs/contract.md)
lists every export of the package marked stable or beta, what a host supplies (a transport, a router, Material UI's
theme provider and the query parameters the views navigate by), the peer ranges, what counts as a breaking change, and
the two identity models: the person's own token (what `clearance web` does) and a delegate that names the person in the
on-behalf-of header (`X-Clearance-On-Behalf-Of` by default; a deployment can rename it with
`CLEARANCE_ON_BEHALF_OF_HEADER`, so a host sends the name its core is set to), which the core accepts only from
principals in `CLEARANCE_DELEGATES`
([core.md](core.md)). A view that needs an API route a core release lacks is a breaking change of the package.

## Version policy

One release version covers the images, the charts and the clients: `vX.Y.Z` names them all, and the charts and the
Python client are built at that version.

Each contract document keeps its own `info.version` as an **API revision**, separate from the release version. A minor
revision is additive (a new route, a new optional field); a major revision is breaking. The one exception, a security fix in
a patch release, is below. The revision a release shipped is in that release's copy of the document, which is also a
release asset. 0.77.0 has no GitHub
release: its copy is in the `contract/` folder at the tag `v0.77.0`.

| Contract document | Revision | First shipped in |
|---|---|---|
| `clearance-core.json` | 1.0.0 | v0.27.0 |
| `clearance-core.json` | 1.2.0 | v0.76.0 |
| `clearance-core.json` | 1.3.0 | v0.76.1 |
| `clearance-core.json` | 1.5.0 | v0.77.0 |
| `clearance-core.json` | 1.7.0 | v0.78.0 |
| `clearance-core.json` | 1.8.0 | v0.79.0 |
| `clearance-api.json` | 1.1.0 | v0.31.0 |
| `clearance-api.json` | 1.2.0 | v0.76.0 |
| `clearance-api.json` | 1.8.0 | v0.77.0 |
| `clearance-api.json` | 1.9.0 | v0.79.0 |

The current revision is read from `contract/*.json` on `main`; when a release changes one, this table gains a row for it.
Up to v0.75.0 an additive change did not move the revision, so two releases with the same revision can differ by added
routes and fields.

CI checks each pull request's two documents against the base branch's (`internal/tools/contractcheck`). An additive
change fails without a new minor revision. A breaking one fails without a new major revision: a route, field or component
removed, a field newly required in a request or newly optional in a response, a response's type or set of values changed,
a request's narrowed, and any change the check cannot show to be additive.
A response that names another component is additive when that component promises all that the old one did, and the old one
stays in the document.
(`contract/sync.schema.json` carries no `info.version`: it is a schema, covered by the table above.)

While the core is 0.x:

- A breaking change to a stable item needs a **minor** release bump, a CHANGELOG entry under a **Breaking** heading, and
  an upgrade note in [upgrade.md](upgrade.md).
- Patch releases never break a stable item, with one exception: a security fix may narrow what a stable item accepts in a
  patch release. Its entry stands under **Security** and says what is refused now, an upgrade note says what to do, and
  the contract's revision moves by a minor step.

From 1.0 the release version follows [semantic versioning](https://semver.org/spec/v2.0.0.html): a breaking change to a
stable item is a major release.

Beta items may change in any minor release; the CHANGELOG says so. Internal items carry no promise.

### Client compatibility

The promise runs one way: a client keeps working against a **newer** core release whose contract documents have the
same major API revision as the client was built for (the Python client's `CONTRACT_VERSION`; for the Go client, the
revision in `contract/` at the release tag it is pinned to). The release-to-revision table above shows which releases
those are. The clients ignore a response field they do not know, so an additive (minor) revision does not break them.
Strict response decoding (`Options.StrictResponses` in Go, `strict_responses=True` in Python) refuses unknown fields
again, for callers that want that.

CI tries this with the last two releases on every pull request and before each release: their Go client and their
published Python wheel read answers that follow the current contract, with every optional field present.

A client newer than its core is not covered. Its models may require a response field the older core does not send
(the Python client refuses a change view without `task_id`, which older cores lack, in either mode), and a request
option it offers may be refused by a core that predates it (`publish_definitions(bundled=...)`). Upgrade the core
first, or pin the client to the core's release.

A response field whose values the contract types as a plain string may gain a value in an additive revision; the
clients pass it through unchanged and never refuse it, in either mode. The proposer kind is one: a change's
`proposer_kind` is `person`, `agent`, `system` or `unknown` (`system`, the Argo CD plugin's registrations, is the
newest; [gate.md](gate/people.md#proposer-kinds)). Code that classifies on it should treat `system` as `person`, but not as
evidence of a human: `system` never yields a `confirmed-human` provenance level (it records `unknown`). Show a value
it does not know as it is.

A reader of `GET /v1/keys` skips a kind of key that it does not know ([the rule](core/tokens.md#verifying)).

Clients released before this change are strict by default. They already have an opt-in that tolerates unknown fields
without upgrading: `Options.AllowUnknownFields` in Go and `allow_unknown_fields=True` in Python. In the new clients
those options are no longer needed: the Go field is ignored and deprecated, and the Python argument is accepted and
ignored.

### The evaluation request's two shapes (GW-8)

In [`contract/clearance-core.json`](https://github.com/jfillman/clearance/blob/main/contract/clearance-core.json) the
request body of `POST /access/v1/evaluation` is `anyOf` two schemas. `DecideEvaluationRequest`, the native shape, is
closed (`additionalProperties: false`, as its parser is strict). `DecideForeignRequest`, the shape of
[the foreign profile](core/foreign-profile.md#the-foreign-profile-gw-2), is open (the core ignores a member it does not know)
and requires `subject.id`, `action.name` and, unless the action is an MCP protocol method, `resource.id`; every other
member may be absent or null. A body that mixes the two is therefore accepted from a `foreign` provider and refused from
a native one. The core reads a body by the provider's profile, never by its shape.

The schema is shape only, and where it and a parser differ the core's parser decides:

- The native schema does not say that `subject.type` is `principal`, that `context.now` is there, or which resource type
  an action takes.
- The core matches a member name in any case, the schema in one.
- The core reads `context.args` only when `action.properties.args` is absent or null, so a malformed `context.args`
  behind a good `action.properties.args` is ignored, while the schema checks both.
- The core caps identifiers in bytes of UTF-8 ([the caps](agent-path.md)). The schema says each cap in the field's
  description and not as `maxLength`, which counts characters, so a body over a cap passes the schema and the core refuses it.

The clients do not model this as a union: each shape is its own model and the native one is unchanged. The generated
clients' surface grows (the Python client's `ForeignRequest` and the models it uses; the Go client's `ForeignRequest`,
its parts and `Client.EvaluateForeign`); nothing that existed changes, so a caller needs no change.

## Deprecation

A stable item is marked deprecated in the CHANGELOG and on this page for at least one minor release before it is
removed; [deprecations.md](deprecations.md) holds the full policy (the longer period it sets, at least 90 days and two
minor releases, is the one that applies) and the list of deprecated items. The mark names the item, the release that deprecated it and what replaces it. Until it is removed it keeps
working.

Deprecated now: the `clearance-observe-k8s` chart value `rules.argoControllerSubject` (0.69.0; replaced by
`argocd.applicationControllerServiceAccount`; `D-argo-controller-subject`, announced in 0.82.0). As a renamed chart value it is read until the next
major chart version ([upgrade.md](upgrade/settings-and-names.md#chart-value-renames)). The `clearance` chart's
`ledger.existingSecret` and a string `ledger.key` (out of use since 0.60.0; `D-ledger-values`, announced in 0.82.0; replaced by `ledger.key.existingSecret` and
`ledger.key.item`), read until the next major chart version too. The group directory's Backstage names (0.72.0): the core's and the api's
`BACKSTAGE_URL` and `BACKSTAGE_TOKEN_FILE` (`D-backstage-env`, replaced by `CLEARANCE_DIRECTORY_URL` and
`CLEARANCE_DIRECTORY_TOKEN_FILE`) and the clearance chart's `backstage.url` and `backstage.tokenAudience`
(`D-backstage-values`, replaced by `directory.backstage.url` and `directory.backstage.tokenAudience`); the earliest removal is
in [deprecations.md](deprecations.md).

## Names that depend on the product domain

Four names derive from the product-domain setting ([product-domain.md](product-domain.md)): the schema `$id` base, the
change-attestation predicate type, the API group of the `ClearanceGrant` CRD, and the label and annotation key prefix.
Each is stable in its domain-derived form: `https://D/schemas/`, `https://D/change-attestation/v1`, the group `D` and the
prefix `D/`, where `D` is the configured domain. The schema `$id` base applies only to the schemas published from the
change-description work on (`change-description`, `kind`, `policy`, `clearance-yaml` and `agent-definition`), and comes from
the compiled-in default, `clearancehq.dev` since 0.75.0 (`https://clearancehq.dev/schemas/`); the schemas published before
them, the evidence and statement schemas among them, keep their own `$id` whatever the domain. From 0.75.0 every install
names its domain: no chart and no service takes a default ([upgrade.md](upgrade/notes-0-69-to-0-75.md#0750-name-the-product-domain-on-every-install)).

The legacy strings in use today stay accepted for reading after the cutover to a domain of its own, and are retired only
under the [deprecation rule](#deprecation). The legacy forms are listed in product-domain.md.

Treat a schema `$id` as an identifier, not as a URL to fetch: it need not resolve. Take the schema from the release
asset, or from `schemas/` at the tag.
