---
summary: "The Clearance chart values for the image, callers and policy, people and other identities, the database and External Secrets Operator."
brief: >-
  Each value becomes one of the core's environment variables, and an empty value leaves the core's default. This
  page has the values for the image, callers and policy (productDomain is required), people's sign-in and other
  identities, the database, and External Secrets Operator.
audience: [operate]
depth: 3
component: install
---

# Chart values: image, callers, identities and database

*Following along? Go back to [step 4](../start/follow-along.md#step-4).*

This page explains the values at length. Start with [which settings matter, and when](settings.md); it also links to a short
list of every setting.

## Names the chart does not know

Each chart's `values.schema.json` names every setting with its type, and Helm refuses the rest, at any level. The message
says where, and which name:

```text
Error: values don't meet the specifications of the schema(s) in the following chart(s):
clearance:
- at '/core': additional properties 'replicaz' not allowed
```

Maps whose keys are yours stay open: labels, annotations, node selectors, `resources`, and Kubernetes objects such as
`extraEnv` or `tolerations`. So does `global`, which charts share: a misspelt name there, for example in place of
`global.imageRegistry`, is still ignored. When your own chart has this one as a dependency, put
its values under the dependency's key (`clearance:`, or its alias). `enabled` is accepted there, for your `condition`.
An unknown name under that key is refused, and your names under `global` pass.

## Every value

Each value becomes one of the variables in [core.md](../core/configuration.md#configuration); an empty value leaves the variable
unset, so the core's default applies. Lists are joined with commas.

### Image

| Value | Default | Meaning |
|---|---|---|
| `image.repository` | empty: `<global.imageRegistry, default ghcr.io>/jfillman/clearance` | A value here is used as written. |
| `image.tag` | `v` + the chart's appVersion | The release that packaged the chart. |
| `image.digest` | | `sha256:...` of the image index; used instead of the tag. Pin by digest in production. It also wins over the chart's version, so change it in the same commit as every upgrade: otherwise the new chart runs the old image. |
| `image.pullPolicy`, `imagePullSecrets` | `IfNotPresent`, `[]` | |
| `global.imageRegistry`, `global.imagePullSecrets` | empty | One registry for every image the chart renders (a mirror): it replaces the registry part (`ghcr.io`); an image's own `repository`, when set, wins. [Verifying images, offline and from a mirror](../verify-images.md). Every Clearance chart has them, and ignores other keys under `global`, which are a parent chart's own. |
| `nameOverride`, `fullnameOverride`, `commonLabels` | | |

### Callers and policy

| Value | Variable | Meaning |
|---|---|---|
| `productDomain` | `CLEARANCE_PRODUCT_DOMAIN` | **Required**, no default: the chart refuses to render while it is empty, and the error says what to add. A new install: `clearancehq.dev`. An existing install: the legacy domain by name, which keeps its names ([upgrade.md](../upgrade/notes-0-69-to-0-75.md#0750-name-the-product-domain-on-every-install)). The core signs change attestations under it. Set the same value on the agent and observe-k8s charts. [product-domain.md](../product-domain.md). |
| `providers` | `CLEARANCE_PROVIDERS` | The registered providers, `{name, version, principals, kinds?, intent_capture?, definitions?, conformance?}` ([core.md](../core/binary-api.md#registered-providers-clearance_providers)). Without one nobody may evaluate or record. `definitions: true` (one provider at most) may publish its cluster-pinned agent definitions. |
| `verifiers` | `CLEARANCE_VERIFIERS` | Principal globs that may register changes and ask for provenance. |
| `delegates` | `CLEARANCE_DELEGATES` | Principal globs that may act for a person they name. |
| `admins` | `CLEARANCE_ADMINS` | `user:<login>` globs that may deny any held change and break glass (`POST /v1/breakglass`). |
| `policy.bundles` | `CLEARANCE_BUNDLES` | Policy bundles, each `{name, configMap, key}` (key default `bundle.json`): a ConfigMap you manage, mounted for the core and the api at `/etc/clearance/bundles/<name>/` ([core.md](../core/decisions-and-auth.md#policy-bundles)). Default: the core rules only. |
| `policy.sources` | `CLEARANCE_BUNDLE_SOURCES` | Where each bundle source is read at start, by name: `{url, sendToken?, tokenAudience?, tokenExpirationSeconds?}` (with `sendToken` the pod sends a projected service-account token, of `tokenAudience` or else the API server's default audience, mounted at `/var/run/clearance/sources/<name>`), or `{configMap, key?}` (a file). |
| `policy.sourceWait` | `CLEARANCE_BUNDLE_SOURCE_WAIT` | How long the start retries a source that does not answer before going on with its bundle degraded (default `10s`; [core.md](../core/decisions-and-auth.md#policy-bundles)). |
| `policy.egress` | | NetworkPolicy egress rules for the core and the api to reach the sources (with `networkPolicy.enabled`). |
| `policy.environments.*` | `CLEARANCE_ENV_*` | `lowerNames`, `lowerPrefixes`, `lowerProjectSuffixes`, `upperRepoPrefixes`: how arguments name an environment tier. |
| `vocabulary.*` | `CLEARANCE_ON_BEHALF_OF_HEADER`, `_TRAILER_PREFIX`, `_RUN_IDENTITY_NAMESPACE`, `_BASELINE_DENY_PATHS`, `_BASELINE_DENY_FIELDS`, `_V0_PROVIDER` | The deployment's vocabulary ([core.md](../core/configuration.md#configuration)); empty values keep the core's defaults. |
| `vocabulary.aiCoauthors` | `CLEARANCE_AI_COAUTHORS` | The AI co-author matchers (`<email>` or `Name <email>`). Unset (null): the core's default list; an empty list `[]` turns the check off (rendered as `none`). |
| `gate.outsideGroups`, `gate.ownerFallback` | `CLEARANCE_GATE_OUTSIDE_GROUPS`, `CLEARANCE_GATE_OWNER_FALLBACK` | The groups that clear what an owner may not, and the group that owns a change nobody else owns (default none). |
| `auth.workload.audience` | `CLEARANCE_AUDIENCE` | Callers' token audience (default `clearance`). |
| `gate.expireSeconds` | `CLEARANCE_EXPIRE_SECONDS` | How often expired changes are swept (60). |
| `core.recordsInflight.max`, `core.recordsInflight.wait` | `CLEARANCE_RECORDS_INFLIGHT`, `CLEARANCE_RECORDS_INFLIGHT_WAIT` | `POST /v1/records`' writes in flight: slots in the duplicate lookup and the append (empty: `64`; `0` turns the bound off) and how long a write waits for one (empty: `2s`; at most `20s`). Without a slot a write is 503 with `Retry-After: 1` and writes nothing; the senders in this repository wait and send it again ([core.md](../core/binary-api.md#decisions-outcomes-and-records)). |
| `core.recordsRateLimit.perSecond`, `core.recordsRateLimit.burst` | `CLEARANCE_RECORDS_RATE`, `CLEARANCE_RECORDS_BURST` | `POST /v1/records`' limit per authenticated sender: records a second (empty: `50`; `0` turns it off) and the burst (empty: `500`). Over it a write is 429 with `Retry-After` and writes nothing; the senders in this repository wait and send it again ([core.md](../core/binary-api.md#decisions-outcomes-and-records)). |
| `core.evidenceWarn.recordBytes`, `core.evidenceWarn.senderHourBytes` | `CLEARANCE_EVIDENCE_WARN_RECORD_BYTES`, `CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES` | Sizes in bytes over which the core logs a line that names the sender: one record (empty: 1 MiB) and all records of one signed-in caller in an hour (empty: 64 MiB). `0` turns each off. Nothing is refused for its size ([core.md](../core/configuration.md#evidence-size)). |
| `core.packetReadsPerHour` | `CLEARANCE_PACKET_READS_PER_HOUR` | Allowed reads of one packet delivery served and recorded an hour (empty: `60`; 1 to 100000). Past it a read is 429 and writes no record ([assurance.md](../assurance.md)). |
| `core.authzen.publicURL` | `CLEARANCE_AUTHZEN_PUBLIC_URL` | The `https` base URL (no path, query or credentials) that `GET /.well-known/authzen-configuration` names as the policy decision point, for a foreign gateway to find `POST /access/v1/evaluation` by. Empty: that route is 404. Never taken from a request. |
| `core.maxClockSkew` | `CLEARANCE_MAX_CLOCK_SKEW` | How far an evaluation's `context.now` may be from the core's clock, a Go duration (empty: `5m`; at most `24h`). The core refuses `0` (off) here: off is for `clearance core --memory` test cores. |
| `core.correlation.businessKey` | `CLEARANCE_CORRELATION_BUSINESS_KEY` | The one W3C baggage key whose value a decision's record keeps as the claimed `business_ref`: its HMAC-SHA-256, or the value itself when the calling provider has `intent_capture: full`. Needs `core.correlation.hmacKey.existingSecret`, or the chart does not render. Empty (the default): no baggage is read. The `traceparent` header is always read into the claimed `trace_id` and `span_id` ([evidence.md](../evidence/fields-by-revision.md#trace-and-business-correlation-oc-1)). |
| `core.correlation.hmacKey.existingSecret`, `.key` | `CLEARANCE_CORRELATION_HMAC_KEY_FILE` | An existing Secret (never created by the chart) and its key (default `hmac-key`) holding at least 32 random bytes, the `business_ref` HMAC key, mounted read-only (mode 0400) for the core and clearance-api at `/etc/clearance/correlation/`. Make it with `openssl rand 32 > hmac-key` and `kubectl create secret generic clearance-correlation --from-file=hmac-key`. |
| `core.verifyInterval` | `CLEARANCE_VERIFY_INTERVAL` | The wait between two background passes that re-verify the whole evidence chain, a Go duration (empty: `24h`; at least `1h`); it starts when a pass ends. The core starts from a signed checkpoint and verifies only the records after it; this pass is what finds a record edited in place. A clean pass changes nothing; if a pass finds a bad record, the core refuses every write (503) and `/readyz` answers 503 `{"state":"chain-suspect","seq":N,"reason":"..."}`. A restart does not clear that: the core refuses to start on a bad record the start's own check reaches, and otherwise starts in chain-suspect again from the stored marker, without the background pass, until an operator clears it ([core.md](../core.md)). |
| `gate.agentLogins` | `AGENT_LOGINS` | GitHub logins agents open PRs as (default none). |
| `gate.modelRoutes` | `MODEL_ROUTES` | `alias=upstream` pairs a definition release may name. |
| `gate.runtimeImagesExtra` | `RUNTIME_IMAGES_EXTRA` | Globs a definition's `runtime.image` may match. |
| `gate.protectedEnvironments` | `CLEARANCE_PROTECTED_ENVIRONMENTS` | `[<kind glob>:]<cluster glob>/<env glob>` entries the gate protects. **Empty: every environment is protected** (fail closed); a change anywhere else is cleared at tier 0 (`unprotected`) and recorded ([gate.md](../gate/exceptions.md#protected-environments)). |
| `gate.kindPacks` | `CLEARANCE_KIND_PACKS` | Signed kind packs to load: file paths (bundle at `<file>.sigstore.json`) or `source:<name>` ([change-description.md](../change-description.md#kind-packs-sdk-2-beta)). Empty: only the built-in kinds. Needs `gate.kindSigners`. Beta. |
| `gate.kindSigners` | `CLEARANCE_KIND_SIGNERS` | Who may sign a kind pack: `{publicKeyFile}` or `{identity, issuer}` entries, matched exactly. |
| `gate.kindTrustedRoot` | `CLEARANCE_KIND_TRUSTED_ROOT` | A Sigstore `trusted-root.json` path, for keyless signers. |
| `gate.breakglassMaxTTL` | `CLEARANCE_BREAKGLASS_MAX_TTL` | The longest break-glass window (empty: `4h`, the ceiling; at least `1m`). |
| `gate.freshAuthTier2` | `CLEARANCE_FRESH_AUTH_TIER2` | The longest sign-in age that may clear a tier 2 change (Go duration, `1m` to `24h`; empty: no requirement). |
| `gate.freshAuthTier3Breakglass` | `CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS` | The same for clearing tier 3 and opening or closing break-glass (empty: tier 3 uses the tier 2 limit, break-glass none). [Freshness](../core/tokens.md#fresh-sign-in-and-the-surface-g3-g4). |
| `gate.freshAuthDelegates` | `CLEARANCE_FRESH_AUTH_DELEGATES` | `exempt` (default) or `require`: a delegate-named person's write must forward the sign-in time. |
| `gate.freshAuthTokenTime` | `CLEARANCE_FRESH_AUTH_TOKEN_TIME` | `accept` or `refuse`: what a token without `auth_time` is worth when a limit is set. Empty accepts, with a warning. [Which providers send it](../core/tokens.md#sign-in-time-not-sent). |
| `gate.viasExtra` | `CLEARANCE_VIAS_EXTRA` | Surface names a write may claim beside `cli`, `web`, `slack`, `api` (the deployment's portal). |
| `gate.delegatePersonAllowed` | `CLEARANCE_DELEGATE_PERSON_ALLOWED` | Globs (`user:<login>`) a person named by a delegate must match (empty: any). |
| `gate.unknownClusterScopedTier` | `CLEARANCE_UNKNOWN_CLUSTER_TIER` | Tier (2 or 3) of a changed cluster-scoped object whose kind no table names. Default 2; set 3 on a platform that is mostly cluster-scoped configuration (OpenShift). |
| `gate.trustedRegistries` | `CLEARANCE_TRUSTED_REGISTRIES` | Image prefixes, each ending in `/`, a tier-1 image bump may come from; others are tier 2. Empty: any registry (the product default). |
| `gate.unboundTree` | `CLEARANCE_GATE_UNBOUND_TREE` | `flag` or `refuse`: a manifest-tree registration whose `treeDigest` is a placeholder (64 copies of one digit, or sha256 of nothing) is flagged `tree:unbound` and binds to its commit only, or refused `DG-UNBOUND`. Empty: `flag` (the default for one release, then `refuse` is planned; [gate.md](../gate/subjects.md#the-manifest-tree-digest-built)). |
| `agentDefinitions.configMap` | `CLEARANCE_AGENTS_DIR` | A ConfigMap of bundled agent definitions, mounted at `/etc/clearance/agents`. |

### People and other identities

| Value | Variable | Meaning |
|---|---|---|
| `oidc.issuer`, `oidc.audience` | `CLEARANCE_OIDC_ISSUER`, `CLEARANCE_OIDC_AUDIENCE` | People's OIDC issuer and audience, together or not at all. For `clearance login --fresh`, also register its redirect address at the issuer ([login --fresh](../cli/commands.md#login-fresh)). |
| `oidc.allowedUsers` | `CLEARANCE_OIDC_ALLOWED_USERS` | Required with an issuer: an issuer that federates GitHub signs in anyone. |
| `oidc.jwksURL`, `oidc.userClaim` | `CLEARANCE_OIDC_JWKS_URL`, `CLEARANCE_OIDC_USER_CLAIM` | Defaults `<issuer>/keys`, `email`. |
| `oidc.caConfigMap`, `oidc.caKey` | `CLEARANCE_OIDC_CA_FILE` | A ConfigMap with the issuer's private CA, under `caKey` (default `ca.crt`), for the core, the api, the web UI and clearance-slack. Trusted besides the public roots, for the calls to the issuer only ([tls.md](../tls.md#an-identity-provider-behind-a-private-ca)). |
| `foreignClusters[]` (`cluster`, `issuer`, `serviceAccounts`, `jwksURL`) | `CLEARANCE_FOREIGN_CLUSTERS` | Workloads of other clusters, such as a portal on another cluster, as a list (JSON in the variable). Each entry needs all but `jwksURL`, the issuer must be `https`, and no two share an issuer or a name. |
| `githubActions.audience`, `githubActions.allowed` | `CLEARANCE_GITHUB_OIDC_AUDIENCE`, `CLEARANCE_GITHUB_OIDC_ALLOWED` | GitHub Actions callers (`clearance register` in CI); off while the audience is empty. |
| `ciIssuers[]` (`name`, `issuer`, `audience`, `allowed`; optional `jwksURL`, `repositoryClaim`, `refClaim`, `pipelineClaim`, `keyRefresh`, `keyMaxStale`) | `CLEARANCE_CI_ISSUERS` | Other CI systems whose OIDC tokens are trusted as a repository identity (GitLab CI first), as a list (JSON in the variable). `allowed` is required. A verified token is the principal `<name>:repo:<host>/<path>`; list it in `verifiers` to let it register. See [core.md](../core.md) and [Register from GitLab CI](../gate/subjects.md#register-from-gitlab-ci-os-9-built-live-check-not-run). |
| `oidc.keyRefresh`, `oidc.keyMaxStale`; `githubActions.*` the same; `foreignClusters[].keyRefresh`, `.keyMaxStale` | `CLEARANCE_OIDC_KEY_*`, `CLEARANCE_GITHUB_OIDC_KEY_*`; for an entry of `foreignClusters`, its own JSON fields in `CLEARANCE_FOREIGN_CLUSTERS` | How each issuer's signing keys are kept: fetched again every `keyRefresh` (1m to 1h, default `5m`) by a timer, trusted at most `keyMaxStale` after the last good fetch (up to 24h, default `1h`), then that issuer's tokens are refused until a fetch succeeds; strings such as `5m` or `1h30m`; needs the issuer set ([core.md](../core/decisions-and-auth.md#signing-key-sets-of-the-other-issuers)). `/readyz` lists the state of every set. |
| `githubApp.enabled`, `githubApp.appId` | `CLEARANCE_GITHUB_APP_ID` | The Clearance GitHub App. |
| `githubApp.existingSecret`, `githubApp.privateKeyKey`, `githubApp.webhookSecretKey` | `CLEARANCE_GITHUB_APP_KEY_FILE`, `..._WEBHOOK_SECRET_FILE` | The Secret and its keys, mounted read-only (mode 0400) at `/etc/clearance/github-app/`. |
| `hcpRunTask.enabled`, `.existingSecret`, `.installations` | `CLEARANCE_HCP_RUN_TASK_CONFIG_FILE` | The HCP Terraform run task: one installation per organization, its HMAC key a key of the Secret, mounted at `/etc/clearance/hcp-run-task/` ([docs/terraform-gate.md](../terraform-gate.md#the-hcp-terraform-run-task-g-tf-6-built-not-live-verified)). |
| `githubApp.comments`, `githubApp.api` | `CLEARANCE_GITHUB_APP_COMMENTS`, `CLEARANCE_GITHUB_API` | `off` or `agent-failures`; the API base. |
| `token.signingKey.existingSecret`, `token.signingKey.key` | `CLEARANCE_SIGNING_KEY_FILE` | The clearance token signing key: an existing Secret (never created by the chart) and its key (default `signing-key.pem`), mounted read-only (mode 0400) for the core only at `/etc/clearance/signing/`. Empty: no tokens ([the clearance token signing key](chart.md#the-clearance-token-signing-key)). |
| `token.ttl`, `token.issuer` | `CLEARANCE_TOKEN_TTL`, `CLEARANCE_TOKEN_ISSUER` | Each token's life (empty: `15m`; at least four `gate.expireSeconds`) and its `iss` (empty: `clearance`). |
| `sync.send.enabled`, `.url`, `.stream`, `.binding`, `.audience` | `CLEARANCE_SYNC_SEND`, `..._URL`, `..._STREAM`, `..._BINDING` | The [sync sender](../sync/sender-and-verifier.md#the-sender) (off): mirrors the chain to a receiver. `audience` is the receiver's, for the projected token (`sync.send.tokenExpirationSeconds`, 3600) mounted read-only at `/var/run/secrets/clearance-sync/`. `binding: checkpoint` needs `ledger.enabled`. `.cursorFile`, `.maxRecords`, `.maxBodyBytes`, `.interval`, `.maxBackoff` are the optional limits; `.egress` the NetworkPolicy rules to the receiver. Any of them with the sender off is refused at render. |
| `sync.receive.enabled`, `.limits.maxEntries`, `.limits.maxBodyBytes`, `.limits.maxRecords`, `.limits.maxStreamBodyBytes`, `.rate.requestsPerSecond`, `.rate.bytesPerSecond`, `.maxQueue`, `.refusalInterval`, `.registrars`, `.witness.keys`, `.witness.min` | `CLEARANCE_SYNC_RECEIVE`, `..._MAX_ENTRIES`, `..._MAX_BODY`, `..._MAX_RECORDS`, `..._MAX_STREAM_BODY`, `..._RATE`, `..._MAX_QUEUE`, `..._REFUSAL_INTERVAL`, `..._REGISTRARS`, `..._WITNESS_KEYS_FILE`, `..._WITNESS_MIN` | The [sync receiver](../sync/receivers.md#the-entries-receiver) (off): `POST /v1/sync/entries`. Needs a `providers` entry with `routes: [sync.entries]` and `kinds: [audit.event]`, or `admins`, or `registrars`. The provider is the prerequisite of `POST /v1/sync/entries` only: entries are accepted only from a principal that matches such a provider. With `admins` or `registrars` alone the core starts and an admin or a [registrar](../sync/routes.md#registrars) can register a mirrored stream (`PUT /v1/sync/streams/{id}`), whose registered principals then submit records and checkpoints with no entries provider; callers authenticate with `auth.workload`, and one in another namespace needs `networkPolicy.core.from`. `witness.keys` (public cosignature verifier keys, one per line, in a ConfigMap) makes the receiver [verify witness cosignatures](../sync/receivers.md#witness-cosignatures) on mirrored checkpoints and refuse one that fails; `witness.min` (default 1) is how many distinct witnesses must have cosigned. Any setting with it off is refused at render. |
| `directory.kind` | `CLEARANCE_DIRECTORY_KIND` | The [group directory](../directory.md)'s kind: `backstage`, `file`, or empty (taken from the values that are set). Without a directory, no person can clear a tier-2 or tier-3 change. |
| `directory.backstage.url`, `.tokenFile`, `.tokenAudience` | `CLEARANCE_DIRECTORY_URL`, `CLEARANCE_DIRECTORY_TOKEN_FILE`, `CLEARANCE_DIRECTORY_TOKEN_AUDIENCE` | The `backstage` kind: a Backstage catalog, the group directory and app owners. The token is projected for `tokenAudience` (empty: `backstage`) at `/var/run/clearance/backstage-token`, unless `tokenFile` names one you mount. |
| `directory.groups`, `directory.apps`, `directory.existingConfigMap`, `directory.pollSeconds` | `CLEARANCE_DIRECTORY_FILE`, `CLEARANCE_DIRECTORY_POLL_SECONDS` | The `file` kind, for an install with no Backstage: rendered into a ConfigMap mounted in the core and the api, or a ConfigMap you manage. Setting it with a catalog URL is refused at render. |
| `backstage.url`, `backstage.tokenAudience`, `backstage.tokenExpirationSeconds` | `BACKSTAGE_URL`, `BACKSTAGE_TOKEN_FILE` | Deprecated aliases of `directory.backstage.url`, `.tokenAudience` and `.tokenExpirationSeconds` ([D-backstage-values](../deprecations.md)); the new values win. With only these set the render is as before. |
| `directory.backstage.tokenExpirationSeconds` | | The projected token's life in seconds (3600 when unset). |

### Database

| Value | Meaning |
|---|---|
| `database.existingSecret`, `database.key` | The core's DSN (`CLEARANCE_DSN`), key `uri`. Default with `cnpg.enabled`: `<fullname>-pg-app`. With `externalSecrets.database.dsn`: `<fullname>-db`. `<fullname>` is the release's name, with `-clearance` added when the name does not contain it. With `database.auth: password`, one of the three is required; with `iam` the chart refuses all three. |
| `database.auth`, `database.iam.provider`, `database.iam.region` | `password` (default) or `iam`: a token minted per connection and no stored password ([core.md](../core/decisions-and-auth.md#database-authentication)). With `iam`, the Secret-based values below are refused. |
| `database.connection.{host,port,name,user,readerUser}`, `database.tls.caConfigMap` | `iam` only: the DSNs (`postgresql://<user>@<host>:<port>/<name>?sslmode=verify-full`, the api's with `readerUser`) and the ConfigMap (key `ca.pem`) that holds the pinned CA. `host`, `name`, `user` and `caConfigMap` are required; `readerUser` only while `api.enabled` (a core-only install needs no reader role). |
| `database.reader.existingSecret`, `database.reader.key` | The api's read-only DSN (`CLEARANCE_API_DSN`). Default with the CNPG reader: `<fullname>-pg-reader`; otherwise the core's Secret, opened read-only (prefer a reader role). |
| `cnpg.enabled`, `cnpg.instances`, `cnpg.imageName`, `cnpg.database`, `cnpg.owner`, `cnpg.storage.*`, `cnpg.resources` | A CloudNativePG `Cluster` named `<fullname>-pg` (needs the CNPG operator). Removing the release, or turning it off, [leaves the database there](chart.md#removing-the-release-keeps-the-database). |
| `cnpg.reader.enabled`, `cnpg.reader.name`, `cnpg.reader.passwordSecret` | The read-only role (`clearance_reader`): created at initdb with `SELECT` on the owner's tables by default privileges; CNPG manages its login from a basic-auth Secret that also carries `uri` (the api's DSN). |
| `cnpg.operatorNamespace` | Allowed to reach the instances' status port (`cnpg-system`). |

### External Secrets Operator

`externalSecrets.enabled`, `apiVersion` (`external-secrets.io/v1`), `secretStoreRef.{name,kind}` and
`refreshInterval`, then `{key, property}` pairs in your store:

| Value | Creates |
|---|---|
| `externalSecrets.githubApp.privateKey`, `.webhookSecret` | `<fullname>-github-app`, used by `githubApp` when `existingSecret` is empty. |
| `externalSecrets.database.dsn` | `<fullname>-db` (key `uri`): a Postgres outside the chart. |
| `externalSecrets.reader.password` | `<fullname>-pg-reader`: basic-auth for the CNPG reader role plus the api's `uri`, built from the one password. |
