---
summary: "Every environment variable of the Go core, how it maps to chart values, and the core's Prometheus metrics, including exception surge."
brief: >-
  All core configuration comes from the environment, and an empty variable counts as unset. The page lists the
  variables, and what it changes. It then lists the metrics served on /metrics when CLEARANCE_METRICS_LISTEN is
  set, and the exception surge alert.
audience: [operate]
depth: 3
component: core
---

# The Go core: configuration and metrics

## Configuration

All configuration comes from the environment. An empty variable counts as unset.

| Variable | Meaning |
|---|---|
| `CLEARANCE_DSN` | The Postgres DSN. Required unless `--memory`. |
| `CLEARANCE_DIRECTORY_KIND`, `CLEARANCE_DIRECTORY_URL`, `CLEARANCE_DIRECTORY_TOKEN_FILE`, `CLEARANCE_DIRECTORY_TOKEN_AUDIENCE` | The [group directory](../directory.md#kinds-and-settings)'s kind (`backstage`, `file`, or unset: taken from what is set) and the `backstage` kind's catalog URL, token file (default `/var/run/clearance/backstage-token`) and token audience (logged, not checked). `BACKSTAGE_URL` and `BACKSTAGE_TOKEN_FILE` are deprecated aliases (`D-backstage-env`): the new names win, and the old ones log one warning at start. |
| `CLEARANCE_DIRECTORY_FILE`, `CLEARANCE_DIRECTORY_POLL_SECONDS` | The [group directory file](../directory.md) (OS-13): the gate's groups and app owners without Backstage. The core refuses to start when it and a catalog URL (`CLEARANCE_DIRECTORY_URL` or `BACKSTAGE_URL`) are both set, or when the file is invalid. The file is re-read every `CLEARANCE_DIRECTORY_POLL_SECONDS` (default 10) without a restart; a valid new file is recorded as `directory.load`, an invalid one is refused and the last good one stays in force. |
| `CLEARANCE_DB_AUTH` | `password` (default: the DSN's password, exactly as before) or `iam` (a token minted for each connection, no stored password). [Database authentication](decisions-and-auth.md#database-authentication). |
| `CLEARANCE_DB_IAM_PROVIDER`, `CLEARANCE_DB_IAM_REGION`, `CLEARANCE_DB_SSL_ROOT_CERT_FILE` | `iam` only: the token provider (default `aws-rds`), its region (default: read from the database host name), and the pinned CA bundle (required). Setting one without `CLEARANCE_DB_AUTH=iam` is an error. The same variables apply to clearance-api, `clearance-slack` and the `chain verify` and `packet` commands. |
| `CLEARANCE_LISTEN` | Listen address (default `:8080`). |
| `CLEARANCE_METRICS_LISTEN` | `host:port` of a separate listener that serves `/metrics` (Prometheus text): Go runtime memory (`go_memstats_heap_alloc_bytes`, `_heap_inuse_bytes`, `_heap_idle_bytes`, `_heap_released_bytes`, `_sys_bytes`, `_next_gc_bytes`), `go_goroutines`, GC cycles and pause, the verify-progress gauges `clearance_core_verify_records` and `clearance_core_verify_total_records`, and the chain, ledger and gate series; every one is listed under [Metrics](#metrics). The listener opens with the service port, before the chain is verified, so a scrape during a long start shows the verification advance (the gauges are the records verified and the chain length). **Unset (the default): no listener.** **Unauthenticated numbers** (no memory contents, no request data), so the network is the control: bind to the pod IP or `:PORT` only together with a NetworkPolicy that names who may scrape. Never on the service port; only `/metrics` is served there. A value that is not `host:port`, or a port in use, stops the core at start. See [Install](../install.md) for the chart values. |
| `CLEARANCE_TLS_LISTEN`, `CLEARANCE_TLS_CERT_FILE`, `CLEARANCE_TLS_KEY_FILE` | An optional https listener beside the plain one (all three or none); the certificate is re-read when its files change. `CLEARANCE_LISTEN=off` drops plain http and needs it. [tls.md](../tls.md). |
| `CLEARANCE_CLIENT_CA_FILE` | Beta (GW-5, [ADR 0009](../adr/0009-foreign-enforcement-points.md) decision 2). A PEM bundle of the certificate authorities whose client certificates the https listener accepts; needs `CLEARANCE_TLS_LISTEN`. The listener then asks for a client certificate and verifies it against this bundle only (not the system roots); a verified certificate's one URI SAN is the caller's principal, matched against provider `principals` like any other. A certificate that fails verification (another CA, expired, not for client authentication) fails the handshake; one with no URI SAN, two, or one that is not a SPIFFE ID (`spiffe://trust-domain/...`) is refused 401; neither falls back to a bearer token. A bearer token, when sent, is the credential even beside a good certificate; the certificate is used only when no token is sent. A URI SAN with a query or fragment is refused 401. The file is read once at start: rotating the client CA needs a restart. A file that is unreadable or holds no certificate stops the start. The plain listener never reads certificates. [tls.md](../tls.md#client-certificates). Chart: `tls.clientCAConfigMap`. |
| `CLEARANCE_PROVIDERS` | The registered providers (above). |
| `CLEARANCE_BUNDLES` | Comma-separated [policy bundle](decisions-and-auth.md#policy-bundles) files. Default none: the core rules only. (`CLEARANCE_PACKS` is gone; setting it is an error.) |
| `CLEARANCE_BUNDLE_SOURCES` | JSON object, source name to `{"url": "http(s)://...", "tokenFile": "..."}` or `{"file": "..."}`: where each source a bundle names is read at start. |
| `CLEARANCE_BUNDLE_SOURCE_WAIT` | How long the start keeps retrying a source that does not answer before it goes on with that bundle degraded (Go duration, default `10s`). |
| `CLEARANCE_ENV_LOWER_NAMES`, `CLEARANCE_ENV_LOWER_PREFIXES`, `CLEARANCE_ENV_LOWER_PROJECT_SUFFIXES`, `CLEARANCE_ENV_UPPER_REPO_PREFIXES` | How arguments name an environment tier, for R012 (below). Defaults: lower names `dev,development,sandbox,scratch`, no prefixes or suffixes. |
| `CLEARANCE_VERIFIERS` | Principal globs that may register changes and ask for provenance. |
| `CLEARANCE_VERIFIER_APP_BINDING` | `off` lets a verifier named `app-<app>-cicd/<sa>` register changes for any app. Default (enforcing): it registers manifest-tree changes, definition releases and described changes for `<app>` only (`DG-VERIFIER-APP`, 403), and supersedes only that app's changes and those that app's verifiers registered, so it cannot add names to another app's tree or answer for its change. A Terraform plan may name any app, but one that is stored for another app is registered again only by a verifier of the app that registered it first. Verifiers that are not named that way (OIDC workflows are bound to their repository instead) are not narrowed by it. |
| `CLEARANCE_DELEGATES` | Principal globs that may act for a person they name (in `CLEARANCE_ON_BEHALF_OF_HEADER`). |
| `CLEARANCE_ADMINS` | Principal globs (`user:<login>`) that may deny any held change and break glass. |
| `CLEARANCE_SYNC_REGISTRARS` | Principal globs that may register mirrored streams and get no other admin right ([registrars](../sync/routes.md#registrars), beta). Needs `CLEARANCE_SYNC_RECEIVE=true`. |
| `CLEARANCE_PROTECTED_ENVIRONMENTS` | Comma-separated `[<kind glob>:]<cluster glob>/<env glob>` entries (a kind-qualified entry applies to that kind only): the environments the gate protects. **Unset: every environment is protected** (fail closed). A change to any other is cleared at tier 0, reason `unprotected` ([gate.md](../gate/exceptions.md#protected-environments)). |
| `CLEARANCE_KIND_PACKS` | Comma-separated kind packs: a file (its Sigstore bundle beside it at `<file>.sigstore.json`) or `source:<name>`, read through `CLEARANCE_BUNDLE_SOURCES`. Unset: only the built-in kinds. An unsigned pack, one no listed signer signed, a reserved name or a name collision fails the start ([change-description.md](../change-description.md#kind-packs-sdk-2-beta)). Beta. |
| `CLEARANCE_KIND_SIGNERS` | A JSON list of `{"publicKeyFile"}` or `{"identity", "issuer"}` (exact): who may sign a kind pack. Required with `CLEARANCE_KIND_PACKS`. |
| `CLEARANCE_KIND_TRUSTED_ROOT` | A Sigstore `trusted-root.json` for keyless kind signers (required with one). `clearance conformance` also reads these three `CLEARANCE_KIND_*` variables, and `CLEARANCE_BUNDLE_SOURCES` and its wait for `source:` entries, in its deployment and gate roles ([provider-protocol.md](../provider-protocol/conformance.md#gate-sdk-4)). |
| `CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH` | *Reserved (SDK-10, experimental).* The targets that will require a verified apply path at tier 2 and above. The core records no apply path as verified yet, so **it refuses to start with a value**. Leave it unset ([cli-gate.md](../cli-gate.md#the-apply-path)). |
| `CLEARANCE_BREAKGLASS_MAX_TTL` | The longest break-glass window, a Go duration from `1m` to `4h` (default `4h`, the ceiling). |
| `CLEARANCE_FRESH_AUTH_TIER2` | The longest sign-in age that may clear a tier 2 change, a Go duration from `1m` to `24h`. **Unset (the product default): no requirement.** [Fresh sign-in](tokens.md#fresh-sign-in-and-the-surface-g3-g4). |
| `CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS` | The same limit for clearing a tier 3 change and for opening or closing break-glass. Recommended `15m` where tier 3 or break-glass is used. Unset: a tier 3 clear uses the tier 2 limit; break-glass has none. |
| `CLEARANCE_FRESH_AUTH_DELEGATES` | `exempt` (default) or `require`: whether a delegate-named person's write must forward the sign-in time (`X-Clearance-Auth-Time`, unix seconds). |
| `CLEARANCE_FRESH_AUTH_TOKEN_TIME` | `accept` or `refuse`: with a limit set, whether the time a person's token was made (`iat`) counts as the sign-in when the token has no `auth_time`. Unset refuses, as `refuse` does. Any other value stops the start. `clearance web` reads it too. [More](tokens.md#sign-in-time-not-sent). |
| `CLEARANCE_VIAS_EXTRA` | Surface names a person's write may claim in `X-Clearance-Via` beside `cli`, `web`, `slack` and `api`: the deployment's portal (comma-separated lowercase words). |
| `CLEARANCE_DELEGATE_PERSON_ALLOWED` | Globs (`user:<login>`) a person a delegate names must match, the delegate path's counterpart of `CLEARANCE_OIDC_ALLOWED_USERS`. Unset: any `user:<name>` the delegate says (the behaviour before it existed). |
| `CLEARANCE_EXPIRE_SECONDS` | How often holding changes past their TTL are expired (default 60, at most 86400). |
| `CLEARANCE_VERIFY_LISTEN` | The hosted verify page's own listen address (P-3, [statement.md](../statement.md)). **Unset (the default): no listener, no public page.** Not to be set before the security review pass. Its settings (`CLEARANCE_STATEMENT_*`, `CLEARANCE_VERIFY_*`) are refused without it |
| `CLEARANCE_STATEMENT_LOG_KEYS_FILE`, `CLEARANCE_STATEMENT_WITNESS_POLICY_FILE`, `CLEARANCE_STATEMENT_INDEPENDENT_WITNESSES` | The trust inputs of the statement checks and the witnesses you assert you do not run (default none: no statement can say it is independently witnessed). [statement.md](../statement.md) |
| `CLEARANCE_VERIFY_PUBLIC_URL`, `CLEARANCE_VERIFY_RATE_PER_CLIENT`, `CLEARANCE_VERIFY_BURST_PER_CLIENT`, `CLEARANCE_VERIFY_RATE_GLOBAL`, `CLEARANCE_VERIFY_BURST_GLOBAL`, `CLEARANCE_VERIFY_TRUSTED_PROXY_HOPS`, `CLEARANCE_VERIFY_DIRECT_EXPOSURE`, `CLEARANCE_VERIFY_MAX_CHECKS`, `CLEARANCE_VERIFY_RESULT_CACHE` | The verify page's base URL, limits, trusted proxy hops and concurrent checks (defaults 30/10 and 600/100 requests a minute and burst, 0 hops, 2 checks). [statement.md](../statement.md) |
| `CLEARANCE_RECORDS_INFLIGHT`, `CLEARANCE_RECORDS_INFLIGHT_WAIT` | `POST /v1/records`' writes in flight: slots in the duplicate lookup and the append (default `64`, `0` to 100000; `0` is no bound) and how long a write waits for one, a Go duration (default `2s`, `0s` to `20s`). Without a slot a write is 503 with `Retry-After: 1` and writes nothing ([Writes in flight](binary-api.md#decisions-outcomes-and-records)). Chart `core.recordsInflight.max` and `.wait`. |
| `CLEARANCE_RECORDS_RATE`, `CLEARANCE_RECORDS_BURST` | `POST /v1/records`' limit per authenticated sender: records a second (default `50`, `0` to 1000000; `0` is no limit) and the burst (default `500`, at least 1). Over it a write is 429 with `Retry-After` and writes nothing ([The records rate per sender](binary-api.md#decisions-outcomes-and-records)). Chart `core.recordsRateLimit.perSecond` and `.burst`. |
| `CLEARANCE_EVIDENCE_WARN_RECORD_BYTES`, `CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES` | Sizes in bytes over which the core logs a line: one record (default `1048576`, 1 MiB) and all records of one signed-in caller in an hour (default `67108864`, 64 MiB). `0` turns each off. Nothing is refused for its size ([Evidence size](#evidence-size)). Chart `core.evidenceWarn.recordBytes` and `.senderHourBytes`. |
| `CLEARANCE_PACKET_READS_PER_HOUR` | Allowed reads of one packet delivery the core serves and records an hour (default `60`, 1 to 100000); past it `GET /v1/packets/{id}` is 429 with `Retry-After` and writes no record. [assurance.md](../assurance.md). |
| `CLEARANCE_MAX_CLOCK_SKEW` | How far an evaluation's `context.now` may be from the core's clock, a Go duration (default `5m`, at most `24h`). `0` turns the check off, and `clearance core` refuses that without `--memory`: a decision record's `ts` is the evaluation's `now` and is verified, so a kept chain never takes an unbounded one. A test core on a fixed clock runs `clearance core --memory --insecure-dev-auth --max-clock-skew 0`. |
| `CLEARANCE_CORRELATION_BUSINESS_KEY` | The one W3C baggage key whose value a decision's record keeps, hashed, as the claimed `business_ref` (default unset: no baggage is read). A decision whose calling provider has `intent_capture: full` keeps **the value itself**, not a hash. A baggage key is an RFC 7230 token of at most 64 characters; anything else stops the core starting. Setting it without `CLEARANCE_CORRELATION_HMAC_KEY_FILE` stops the core starting. Chart `core.correlation.businessKey`. [evidence.md](../evidence/fields-by-revision.md#trace-and-business-correlation-oc-1) |
| `CLEARANCE_CORRELATION_HMAC_KEY_FILE` | A file of at least 32 random bytes (at most 4096), used as they are: the key of the HMAC-SHA-256 that `business_ref` is recorded as, except for a provider with `intent_capture: full`, whose records keep the value itself. The core reads it at start; clearance-api reads the same key for `GET /v1/evidence?business=`. A shorter file stops either starting. Chart `core.correlation.hmacKey.existingSecret` and `.key` (default `hmac-key`), mounted at `/etc/clearance/correlation/`. [evidence.md](../evidence/fields-by-revision.md#trace-and-business-correlation-oc-1) |
| `CLEARANCE_VERIFY_INTERVAL` | The wait between two background passes that re-verify the whole evidence chain, a Go duration (default `24h`, at least `1h`; a smaller value is refused at start). The wait starts when a pass ends, so the time from one pass's start to the next is the interval plus the pass's own length. A pass also runs at once after a start from a checkpoint and about a minute after a start from genesis. A bad record puts the core in the chain-suspect state; a restart re-runs the check and does not clear it (below). |
| `CLEARANCE_AGENTS_DIR` | Bundled agent definitions (`*.yaml`). Default none. |
| `AGENT_LOGINS` | GitHub logins agents open PRs as. Default none: an agent PR is known by its Clearance record or its trailers. |
| `MODEL_ROUTES` | `alias=upstream,...`: the model aliases a definition release may name. When unset they are not checked. |
| `RUNTIME_IMAGES_EXTRA` | Globs a definition's `runtime.image` may match. |
| `CLEARANCE_TRUSTED_REGISTRIES` | Comma-separated image prefixes, each ending in `/`, that a tier-1 image bump may come from; an image bump from anywhere else is tier 2 (`image:not-trusted-registry`) and held for the owner group. Unset: any registry (the product default). |
| `CLEARANCE_GATE_UNBOUND_TREE` | `flag` (default) or `refuse`. A manifest-tree registration whose `treeDigest` is a placeholder (64 copies of one hex digit, or sha256 of nothing) is registered and flagged (`tree:unbound`, `subject.flags: ["unbound-tree"]`, the record's subject carries the commit only), or refused `DG-UNBOUND` (400). Planned: `refuse` becomes the default one release after this flag ships ([gate.md](../gate/subjects.md#the-manifest-tree-digest-built)). |
| `CLEARANCE_SIGNING_KEY_FILE` | The [clearance token](tokens.md#the-clearance-token) signing key: a PEM ECDSA P-256 private key (SEC 1 `EC PRIVATE KEY` or PKCS #8 `PRIVATE KEY`), read once at start. Unset: no tokens are issued, and the core logs a warning. |
| `CLEARANCE_SIGNING_KMS` | A KMS key reference. Reserved: the KMS signer is not built, and the core refuses to start with it set. |
| `CLEARANCE_TOKEN_TTL` | Each token's life, a Go duration (default `15m`; `1m` to `24h`, and at least four times `CLEARANCE_EXPIRE_SECONDS`, the refresh interval). |
| `CLEARANCE_TOKEN_ISSUER` | The tokens' `iss`, which verifiers check (default `clearance`). |
| `CLEARANCE_GITHUB_APP_ID`, `CLEARANCE_GITHUB_APP_KEY_FILE`, `CLEARANCE_GITHUB_APP_WEBHOOK_SECRET_FILE` | The Clearance GitHub App. Set all three or none. The key and secret are read from files. |
| `CLEARANCE_HCP_RUN_TASK_CONFIG_FILE` | The HCP Terraform run task (G-TF-6): a JSON file of installations `{organization, host, hmacKeyFile, environment}` ([docs/terraform-gate.md](../terraform-gate.md#the-hcp-terraform-run-task-g-tf-6-built-not-live-verified)). Unset: `POST /v1/terraform/run-task` answers 404. Needs `hcp-run-task:*` in `CLEARANCE_VERIFIERS`. |
| `CLEARANCE_GITHUB_APP_COMMENTS` | `off` (default) or `agent-failures`. |
| `CLEARANCE_GITHUB_API` | The GitHub API base (default `https://api.github.com`). |
| `CLEARANCE_AUDIENCE` | The audience of this cluster's workloads' tokens (TokenReview, or the `aud` of a `jwks` check), and the audience of the foreign cluster's tokens (default `clearance`). |
| `CLEARANCE_WORKLOAD_AUTH`, `CLEARANCE_WORKLOAD_ISSUER`, `CLEARANCE_WORKLOAD_MAX_TOKEN_AGE`, `CLEARANCE_WORKLOAD_KEY_REFRESH`, `CLEARANCE_WORKLOAD_KEY_MAX_STALE` | `tokenreview` (default) or `jwks`: verify callers' service-account tokens locally against the cluster's own issuer keys, with no cluster-scoped binding. See [Workload authentication](decisions-and-auth.md#workload-authentication). |
| `CLEARANCE_OIDC_ISSUER`, `CLEARANCE_OIDC_AUDIENCE` | People's OIDC issuer and their ID tokens' audience. Set both or neither. |
| `CLEARANCE_OIDC_JWKS_URL` | Default `<issuer>/keys`. |
| `CLEARANCE_OIDC_CA_FILE` | A PEM file with the CA of an issuer behind a private CA. Trusted besides the system roots, for this issuer's keys only, and read at the start. Needs `CLEARANCE_OIDC_ISSUER`. |
| `CLEARANCE_OIDC_KEY_REFRESH`, `CLEARANCE_OIDC_KEY_MAX_STALE` | How often the issuer's signing keys are fetched again (1m to 1h, default 5m) and how long they are trusted after the last good fetch (up to 24h, default 1h). The same two settings exist for GitHub Actions (`CLEARANCE_GITHUB_OIDC_KEY_*`) and another cluster (`CLEARANCE_FOREIGN_KEY_*`). See [Signing key sets of the other issuers](decisions-and-auth.md#signing-key-sets-of-the-other-issuers). |
| `CLEARANCE_OIDC_USER_CLAIM` | Default `email`. |
| `CLEARANCE_OIDC_ALLOWED_USERS` | Comma-separated globs on that claim. Required with an issuer, because a valid token from an issuer that federates GitHub could belong to anyone with a GitHub account. |
| `CLEARANCE_FOREIGN_ISSUER`, `CLEARANCE_FOREIGN_CLUSTER`, `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS`, `CLEARANCE_FOREIGN_JWKS_URL` | Another cluster's service-account issuer, its name, the `<namespace>/<sa>` globs it may use, and its JWKS (default `<issuer>/jwks.json`). These were `TOWER_*` before v0.29.0. |
| `CLEARANCE_AUTHZEN_PUBLIC_URL` | The `https` base URL (no path, query or credentials) that `GET /.well-known/authzen-configuration` names as the policy decision point; unset, that route is 404 and the core never takes the address from a request. A value that is not such a URL stops the core starting. Chart: `core.authzen.publicURL`. |
| `CLEARANCE_FOREIGN_CLUSTERS` | Several other clusters, as a JSON list: `[{"cluster":"prod-cluster","issuer":"https://oidc.example.com/prod-cluster","serviceAccounts":["clearance-system/clearance-argocd-agent","argocd-apps/argocd-apps-repo-server"]}]` (an entry may add an `https` `jwksURL`; it defaults to `<issuer>/jwks.json`). Each entry needs `cluster`, an `https` `issuer` and `serviceAccounts`; the core refuses to start on an entry missing one, an issuer or `jwksURL` that is not `https`, an issuer that is `CLEARANCE_OIDC_ISSUER` or the GitHub Actions one, text after the list, two entries with the same issuer or the same cluster name, or an entry that repeats the issuer or cluster of the single `CLEARANCE_FOREIGN_*` form above (which keeps working, beside the list). A caller is `<cluster>/<namespace>/<sa>` whichever form named its cluster, and a service account that only one cluster allows is refused when it arrives under another cluster's issuer (when both allow it, each issuer's token authenticates as that cluster's own principal). JSON, as `CLEARANCE_PROVIDERS` is: an entry has several fields and a list of globs, which a comma-separated variable cannot hold. Chart: `foreignClusters`. |
| `CLEARANCE_GITHUB_OIDC_AUDIENCE` | GitHub Actions tokens' audience. GitHub Actions callers are off when it is unset. |
| `CLEARANCE_GITHUB_OIDC_ALLOWED` | Comma-separated globs on the token's `sub` (default `repo:*`). |
| `CLEARANCE_CI_ISSUERS` | Other CI systems whose OIDC ID tokens are trusted as a repository identity (CI identity support, GitLab CI first; a contract addition). A JSON list: `[{"name":"gitlab","issuer":"https://gitlab.example.com","audience":"clearance","allowed":["repo:gitlab.example.com/acme/*"]}]`. An entry may add `jwksURL` (default: the `jwks_uri` of `<issuer>/.well-known/openid-configuration`, `https` only), `repositoryClaim` (default `project_path`; GitHub Enterprise Server says `repository`), `refClaim` (default `ref`), `pipelineClaim` (default `pipeline_id`), `keyRefresh` and `keyMaxStale`. GitHub Actions is the built-in entry and keeps `CLEARANCE_GITHUB_OIDC_*`; an entry that names its issuer is refused. The core refuses to start on an entry without `audience` or `allowed` (an issuer signs a token for every project on its host), an issuer that is not `https`, a reserved `name` (`github`, `user`, `system`), a repeated name or issuer, an issuer another route owns, unknown fields or text after the list. A verified token is the principal `<name>:repo:<host>/<path>` (`gitlab:repo:gitlab.example.com/acme/shop`), kind `ci-identity`, where `<host>` is the configured issuer's host, so two hosts cannot collide; its `repository` claim is `<host>/<path>` lower-cased and the gate's `DG-REPO` binds the caller to it, exactly as for GitHub (whose principal stays `github:repo:<owner>/<name>:...` and whose repository stays `<owner>/<name>`). `allowed` globs match `repo:<host>/<path>`, and `*` crosses `/`, so `repo:gitlab.example.com/acme/*` covers subgroups. Like every workflow principal it can register changes only when `CLEARANCE_VERIFIERS` lists it (`gitlab:repo:gitlab.example.com/acme/*`). Chart: `ciIssuers`. |

The deployment's vocabulary: names that belong to the platform Clearance is deployed in, each with a
product-neutral default (`internal/vocab`).

| Variable | Meaning | Default |
|---|---|---|
| `CLEARANCE_ON_BEHALF_OF_HEADER` | The header a delegate names a person in. | `X-Clearance-On-Behalf-Of` |
| `CLEARANCE_TRAILER_PREFIX` | The prefix of the commit trailers an agent's commit carries (`<prefix>Task:`, `Session:`, `Run:`, `Agent:`). | `Clearance-` |
| `CLEARANCE_RUN_IDENTITY_NAMESPACE` | The namespace a workload agent's service account must live in (`<ns>/<agent>`). | `agent-runs` |
| `CLEARANCE_BASELINE_DENY_PATHS` | Path globs every agent is denied, whatever its definition says. | `CODEOWNERS,**/CODEOWNERS,.github/**` |
| `CLEARANCE_BASELINE_DENY_FIELDS` | JSON pointers every agent is denied. | none |
| `CLEARANCE_GATE_OUTSIDE_GROUPS` | The gate baseline's outside groups (group refs). | none |
| `CLEARANCE_GATE_OWNER_FALLBACK` | The owner group of a change nobody names an owner for. | none: the first outside group, if there is one |
| `CLEARANCE_V0_PROVIDER` | `name/version` that rows written before providers were recorded are projected with. | `unrecorded/unrecorded` |
| `CLEARANCE_ATTEST_KEY_FILE` | Change attestations, **static** backend (tests, labs): a PEM ECDSA P-256 private key, read once at start. Never with `CLEARANCE_ATTEST_FULCIO_URL`. | unset |
| `CLEARANCE_ATTEST_FULCIO_URL` | Change attestations, **keyless** backend: the Fulcio base URL (https; http only for loopback or an in-cluster Service name, `<svc>.<ns>.svc`). Needs `CLEARANCE_ATTEST_REKOR_URL`. | unset |
| `CLEARANCE_ATTEST_REKOR_URL` | The Rekor v1 log: required with Fulcio, optional with a static key (unlogged without). | unset |
| `CLEARANCE_ATTEST_OIDC_TOKEN_FILE` | Keyless: the core's OIDC identity token, re-read on every signing and never cached. | `/var/run/clearance/attest-oidc-token` |
| `CLEARANCE_AUTOMATION_SUBJECTS` | Comma-separated patterns (`*` the only wildcard, case-insensitive) on an approver's name or subject that mark automation: a bot account, a service or agent identity. A match is refused `DG-APPROVER-AUTOMATION` ([gate.md](../gate/people.md#tier-3-approvers-are-people-c-14-built)). `none` empties the list. | `*[bot]`, `*-bot`, `bot-*`, `agent:*`, `system:*`, `svc-*`, ... (see gate.md) |
| `CLEARANCE_AUTOMATION_ISSUERS` | The same on an approver's issuer when they sign in themselves. | Kubernetes, GitHub Actions and ID-JAG issuers |
| `CLEARANCE_APPROVER_ALIASES` | Groups of names that are one person, `a=b=c;d=e`. Two approvals resolving to one group are `DG-APPROVER-SAME`. | none |
| `CLEARANCE_AI_COAUTHORS` | Comma-separated matchers, `<email>` or `Name <email>` (case-insensitive), on the `Co-Authored-By`, `Assisted-by` and `Generated-by` trailers an AI coding agent outside Clearance leaves. A PR with no record and no other agent signal where any of its commits carries one is `unattested`, a warning that never fails a check ([provenance-app.md](../provenance-app.md#ai-co-author-trailers-agent-unattested-built)). `none` turns it off. | Claude Code, OpenAI Codex, Copilot CLI, Cursor, aider (by email) |

The evidence ledger is **off unless `CLEARANCE_LEDGER_DIR` is set** ([The evidence ledger](ledger.md#the-evidence-ledger-c-3)):

| Variable | Meaning | Default |
|---|---|---|
| `CLEARANCE_LEDGER_DIR` | The Tessera volume: a mounted, writable, single-writer directory. Setting it turns the ledger on and requires the next two. Any other `CLEARANCE_LEDGER_*` variable (the key source, store, prefix and origin too) without it is refused (it would silently do nothing). | unset: off |
| `CLEARANCE_LEDGER_KEY_SOURCE` | `file` or `minted`: where the log's signing key comes from ([Keys](ledger.md#keys)). | `file` |
| `CLEARANCE_LEDGER_KEY_FILE` | Source `file`: the log's signing key, a signed-note Ed25519 secret key, read from the file at start and never printed. Its name is the log's origin. Refused with `minted`. | required with `file` |
| `CLEARANCE_LEDGER_KEY_STORE` | Source `minted`: where the core keeps the private half. `secret` (a Kubernetes Secret in the core's own namespace) is the only store. Refused with `file`. | `secret` |
| `CLEARANCE_LEDGER_KEY_SECRET_PREFIX` | Source `minted`, store `secret`: the name prefix of the key Secrets (generation N is `<prefix>-N`). The chart sets it. | required with `minted` |
| `CLEARANCE_LEDGER_ORIGIN` | Source `minted`: the log's name, the key name of its signed notes. No spaces or `+`. Refused with `file` (the key file names the log). | `clearance-ledger` |
| `CLEARANCE_LEDGER_WITNESS_POLICY_FILE` | The witness policy: `witness <name> <vkey> <url>` per witness (the vkey is the witness's cosignature key, type 0x04), `group <name> <n\|any\|all> <members...>`, and `quorum <name>`. At least one witness; `quorum none` is refused. | required |
| `CLEARANCE_LEDGER_RETIRED_KEYS_FILE` | Source `file`: vkeys of the log's retired signing keys (same name, other keys), one per line. Refused with `minted` (the key table is the one source of truth). | none |
| `CLEARANCE_LEDGER_CHECKPOINT_INTERVAL` | A Go duration, 1s to 1h: how often a grown log is checkpointed and sent to the witnesses, and how often the witnesses are asked again when it has not grown. | `1m` |
| `CLEARANCE_LEDGER_TIER3_WAIT` | `true` or `false`: a tier 3 change waits while evidence cannot be checkpointed. | `true` |
| `CLEARANCE_LEDGER_STALL_AFTER` | A Go duration: how long records may wait for a witnessed checkpoint before the ledger counts as stalled. | three intervals plus the 20 s witness timeout |
| `CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START` | `true` or `false`: after a start, refuse every write until each witness has answered that no record is missing ([The witnesses are asked at every start](ledger.md#the-witnesses-are-asked-at-every-start)). | `false` |
| `CLEARANCE_SYNC_SEND` | `true` turns the [sync sender](ledger-keys.md#the-sync-sender-c-26) on. Every other `CLEARANCE_SYNC_SEND_*` variable with it off is an error. | off |
| `CLEARANCE_SYNC_SEND_URL`, `CLEARANCE_SYNC_SEND_STREAM` | The receiver's base URL (https, or http on a loopback address) and the stream id it registered this chain under. Required with the sender. | |
| `CLEARANCE_SYNC_SEND_BINDING` | `checkpoint` (needs the ledger) or `none`. | `checkpoint` |
| `CLEARANCE_SYNC_SEND_TOKEN_FILE` | The audience-bound token, read on every request. | `/var/run/secrets/clearance-sync/token` |
| `CLEARANCE_SYNC_SEND_CURSOR_FILE` | Where to keep the receiver's head between runs, for a start when the receiver cannot be asked. | none |
| `CLEARANCE_SYNC_SEND_MAX_RECORDS`, `CLEARANCE_SYNC_SEND_MAX_BODY` | Records per batch (at most 2000) and bytes per request (at most 16 MiB). | 500, 4 MiB |
| `CLEARANCE_SYNC_SEND_MAX_RECORD_BYTES` | The largest canonical record the sender sends (at most 256 KiB). A record above it stops the sender with that reason; a receiver with a smaller limit refuses what it cannot take. | 256 KiB |
| `CLEARANCE_SYNC_SEND_INTERVAL`, `CLEARANCE_SYNC_SEND_MAX_BACKOFF` | How often an idle sender looks for new records (1s to 1h) and the longest wait between failed attempts (1s to 6h). | `5s`, `15m` |

The source of truth is the package documentation of `internal/core`, `internal/bundles`, `internal/vocab` and
`authn.EnvVars`. `clearance register`
reads `CLEARANCE_URL` and GitHub Actions' `GITHUB_EVENT_PATH`, `GITHUB_REPOSITORY`, `GITHUB_SHA` and
`GITHUB_ACTOR`.

## Metrics

With `CLEARANCE_METRICS_LISTEN` set (chart `core.metricsListen`) the core serves `/metrics` in the Prometheus text format
on its own listener. These are every series it writes. **The names, the label names and the label values are a
contract** (Beta, [consumers.md](../consumers.md)): a release never renames one; a replacement is added and the old one
deprecated through the deprecation counter below. No label carries unbounded values (no change ids, names, addresses
or free text).

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `go_goroutines` | gauge | | Goroutines that exist now. |
| `go_memstats_alloc_bytes`, `go_memstats_heap_alloc_bytes`, `go_memstats_heap_inuse_bytes`, `go_memstats_heap_idle_bytes`, `go_memstats_heap_released_bytes`, `go_memstats_heap_sys_bytes`, `go_memstats_stack_inuse_bytes`, `go_memstats_sys_bytes`, `go_memstats_next_gc_bytes` | gauge | | The Go runtime's memory, in the names the Go client's collector uses. |
| `go_memstats_mallocs_total`, `go_memstats_alloc_bytes_total`, `go_gc_cycles_total`, `go_gc_pause_seconds_total` | counter | | Heap objects and bytes allocated, GC cycles, total GC pause. |
| `clearance_core_verify_records` | gauge | | Records of the chain verified so far at start. |
| `clearance_core_verify_total_records` | gauge | | Records the chain held when the start verification began. |
| `clearance_chain_verified_count` | gauge | | Records the last clean background verification covered (0 before the first). |
| `clearance_chain_verified_timestamp_seconds` | gauge | | When that pass ended, Unix seconds (0 before the first; kept in memory, so 0 again after a restart). |
| `clearance_chain_suspect` | gauge | | 1 in chain-suspect (writes refused), else 0. |
| `clearance_deprecated_use_total` | counter | `item` (a deprecation id from [deprecations.md](../deprecations.md)) | Uses of a deprecated item; no series until one is used. |
| `clearance_records_written_total` | counter | `kind`: the record kind (a closed list: the kinds `POST /v1/records` takes and the core's own; every record of a tool call, whatever its tool, is `tool.call`). `source`: the name of the provider that wrote the record, as registered in `CLEARANCE_PROVIDERS`, or `core` for the core's own records | Records appended to the evidence chain since the core started, counted once their transaction commits. A repeat the core de-duplicates writes nothing and is not counted. `source` is never read from a request, and a series appears with its first record. |
| `clearance_records_rejected_total` | counter | `source`: the registered provider's name, as for `clearance_records_written_total`. `reason`: `sender-rate` (the sender was over `CLEARANCE_RECORDS_RATE`, 429) or `busy` (no write slot within `CLEARANCE_RECORDS_INFLIGHT_WAIT`, 503 with `Retry-After`; a request that ended on its own while it waited is not counted) | Writes `POST /v1/records` refused with nothing written. `source` is never read from a request; a series appears with its first refusal. |
| `clearance_reports_not_acted_on_total` | counter | `source`: the registered provider's name, as for `clearance_records_written_total`. `reason`: `cluster` (the provider may not report for the cluster: its `protection` entries, or another provider's) or `destination` (the report's destination or app is not that of the change it names) | Reports about a change (`deploy.outcome`, `deploy.exception`, `deploy.degraded`) that were recorded with `unattached` and changed nothing. No series until there is one. |
| `clearance_records_inflight` | gauge | | Writes of `POST /v1/records` in the duplicate lookup and the append now: the slots in use, at most `CLEARANCE_RECORDS_INFLIGHT` (with the bound off, the same count without a ceiling). |
| `clearance_record_size_bytes` | histogram | `sender`: `caller` (somebody signed in), `no_sign_in` (a request from outside without a sign-in: a packet read by credential, an acceptance receipt, the GitHub webhook, the HCP Terraform run task) or `core` (the core itself) | The size of each record appended to the core's own chain, as stored. Counted once its transaction commits. |
| `clearance_sender_hour_size_bytes` | histogram | | The size of all records of one signed-in caller in one hour of the clock: one value for each caller and hour, added when the hour has ended. A restart loses the hour that is running. |
| `clearance_sender_hour_untracked_total` | counter | | Records that `clearance_sender_hour_size_bytes` leaves out, because more than 4,096 callers wrote in that hour. |
| `clearance_change_size_bytes` | histogram | | The size of a change's own stored record (all its fields as JSON, with its description and its serving objects), each time it is stored. |
| `clearance_ledger_state` | gauge | `state`: `current`, `checkpointing`, `witness-unavailable`, `witness-rejected`, `stalled` | The [evidence ledger](ledger.md#the-evidence-ledger-c-3)'s state, as in `/readyz`: 1 for the current state, 0 for the other four; all five are always written. |
| `clearance_ledger_pending_records` | gauge | | Chain records not yet under a witnessed checkpoint (`chain - witnessed` in `/readyz`). |
| `clearance_ledger_last_witnessed_timestamp_seconds` | gauge | | When the last witnessed checkpoint was stored, Unix seconds. Read from the store at start, so it survives a restart; 0 when there is none. |
| `clearance_ledger_tier3_wait` | gauge | | 1 when `CLEARANCE_LEDGER_TIER3_WAIT` is on (a tier 3 change waits while evidence cannot be checkpointed). |
| `clearance_ledger_checkpoint_failures_total` | counter | `reason`: `witness-unavailable` (a witness request failed: down, past the witness timeout (20 s), 5xx; a request the core cancelled, at a stop or once the other witnesses met the policy, is not counted), `witness-rejected` (a witness refused a checkpoint), `store` (storing the witnessed checkpoint failed, such as a statement timeout), `mark` (a batch marking the records under it failed) | Failures on the way to a stored, marked checkpoint. All four series start at 0. |
| `clearance_gate_holding` | gauge | `reason`: `evidence-wait` (the change has `evidence_wait`: its approvals are in and it waits for the ledger), `approvals` (every other held change) | Changes in `holding` now. Counted every 30 s by a worker the core's background loop starts (its own goroutine, so a slow read never delays expiry or token work) and cached: a scrape never reads the store. 0 until the first count. |
| `clearance_grant_feed_entries` | gauge | `cluster` | Live clearance tokens on the cluster, counted when the core last signed its [grant feed](../gate/release-records.md#the-signed-grant-feed-c-10-built) or tried to (at least every 2 minutes; no series before the first time). It counts up to one more than the limit. |
| `clearance_grant_feed_max_entries` | gauge | | The most entries one grant feed lists (2,000). |
| `clearance_gate_clears_total` | counter | `names`: `compared` (every person behind the change has a name of a form the approver has too, and none is the approver's), `not-comparable` (one has a login where the approver has an email address, or the reverse, and no approver alias joins them), `no-person` (no person's name is behind the change) | Approvals this process recorded, by whether [the rule against clearing your own change](../gate/people.md) could compare the names. `compared` does not say that they are different people: two logins of one person compare as two names. All three series start at 0. |

The `clearance_ledger_*` series are written only while the ledger is on; with it off there are none. A scrape never
makes the core unready and never reads the database. The chart's opt-in alerts on these series are under
[Grant feed limit](#grant-feed-limit), [Exception surge](#exception-surge), [Ledger alerts](ledger.md#ledger-alerts) and in [The store](store.md#the-store-internalstore).

Which provider fills the chain, and with what: `sum by (source, kind) (rate(clearance_records_written_total[1h]))`.
Which sender is held back by its rate: `sum by (source) (rate(clearance_records_rejected_total{reason="sender-rate"}[5m]))`.
Whether the core sheds writes for load: `sum by (source) (rate(clearance_records_rejected_total{reason="busy"}[5m]))`, beside
`clearance_records_inflight`.

### Evidence size

The core measures how much evidence it is sent, and refuses nothing for its size. The metrics above count by size and never
name a sender. When a record is over `CLEARANCE_EVIDENCE_WARN_RECORD_BYTES`, or a signed-in caller's records of the hour are
over `CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES`, the core logs one warning that begins with `evidence size:`. It names the
sender, the kind of record, its size (`bytes`) and, for a signed-in caller, the size of its records so far this hour
(`sender_hour_bytes`). It holds no value from the record. There is at most one line an hour for each sender and kind, so after a
line for one large record there is no second line when the same sender passes the hour's size with that kind.

An hour is an hour of the clock. A sender that writes across the change of the hour can write just under twice the size within
60 minutes without a line.

Two limits keep the memory and the log small when very many callers write in one hour. Only the first 4,096 callers of an hour
have a sum, so a later one gets no line for its hour's size, only for one large record. And the core writes at most 4,096 of these
lines an hour for signed-in callers, all kinds together. `clearance_sender_hour_untracked_total` rises when the first limit is
reached.

- A sender is whoever signed in to the core. A delegate such as the Slack app signs in as itself, so everybody who uses it
  counts as one sender.
- The records of a mirrored stream are not measured here: that sender has a body limit and a rate of its own
  ([sync](../sync/receivers.md)).

### Grant feed limit

A cluster's grant feed lists at most 2,000 live clearances: one for each running application, and one for each change cleared
in the last 7 days. **With more, the core stops signing the feed.** Every grant on the cluster then expires within about 15
minutes, and with the admission policy in `Deny` every protected namespace there refuses its writes. The core logs `gate:
re-signing grant feeds failed` every minute.

With chart `core.alerts.enabled`, `ClearanceGrantFeedNearLimit` (warning) fires when a cluster has been above 80 percent of the
limit for 10 minutes. An application that was deleted keeps its last clearance in the feed.

### Exception surge

**`ClearanceExceptionSurge`** (warning, Beta), in the `clearance-ingest` group of the core's `PrometheusRule`. It renders only with
chart `core.alerts.exceptionSurge.enabled` (default `false`; it needs `core.alerts.enabled`). It fires when the
`deploy.exception` records of the last hour, from every sender together, have for 30 minutes been both above
`core.alerts.exceptionSurge.factor` (default 10) times the hourly average of the last 7 days and above
`core.alerts.exceptionSurge.minPerHour` (default 50). The value in the description is the last hour's count.

- **It needs 7 days of Prometheus retention to mean anything.** With less (a shorter retention, or metrics turned on less
  than 7 days ago) the average is too low, and any hour above `minPerHour` can fire it.
- **It clears by itself if the surge goes on**: the surge is part of the 7 days it is compared with, so a rate that stays
  high for most of a day becomes the new normal.
- **It counts `deploy.exception` records only.** The Kubernetes audit collector reports what it finds as `observation` and
  `assessment` records, so a noisy controller it sees does not move this alert: watch
  `clearance_observe_exceptions_total` ([observe-k8s.md](../observe-k8s/collector.md#metrics)), or turn on the collector chart's own
  `ClearanceObserveExceptionSurge` ([observe-k8s.md](../observe-k8s/collector.md#exception-surge)).
- **What to do.** Find the sender with
  `sum by (source) (increase(clearance_records_written_total{kind="deploy.exception"}[1h]))`, then read its newest exceptions
  (`GET /v1/exceptions?tool=deploy.exception`): many objects with one actor is usually a controller writing to objects
  a grant covers, and many applications at once is usually a sender's own configuration. Either way the records are evidence:
  fix the cause, do not delete them.
