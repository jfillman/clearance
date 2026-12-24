---
summary: "How to install the Clearance core and read API from the image and Helm chart on Kubernetes 1.27 or newer, with every value and sizing."
brief: >-
  Clearance needs a Kubernetes cluster 1.27 or newer and a Postgres database. The chart runs the core as exactly
  one Recreate replica holding Postgres's writer lock, and clearance-api as two read-only replicas. Pods are
  hardened and a default-deny NetworkPolicy is rendered. Secrets are always references: the DSN, the signing key
  and the GitHub App key are Secrets you create, and productDomain is required, so the chart refuses to render
  without it. The page gives a minimal install, a separate witness chart for the evidence ledger, every chart
  value, the token signing key, hosted-recorder mode, measured start-time and write sizing, upgrade behaviour,
  detecting tampering with chain-suspect, and the one-writer rule. helm test verifies the chain read-only.
  OpenShift and the Argo CD plugin have their own pages.
audience: [operate]
depth: 3
component: install
---

# Installing Clearance

**Status: Built and deployed.** The image (`ghcr.io/jfillman/clearance`) and the Helm chart
(`oci://ghcr.io/jfillman/charts/clearance`) are built and published by the release workflow from the first tag after
R-2 (v0.27.0). The chart's install test passes on a fresh kind cluster in CI (`.github/workflows/chart.yaml`), and
the release workflow reruns it on the published chart and image.

Clearance installs on any Kubernetes cluster (1.27 or newer). It needs a Postgres database and nothing else: no
Autopilot, no Backstage, no other platform. Those are integrations you can turn on with values.

Want to see it work first? [The ten-minute quickstart](quickstart-kind.md) installs this chart and the Argo CD plugin on a
throwaway kind cluster and walks one change from held to cleared.

## What you get

| Feature | What the chart does |
|---|---|
| **One writer** | The core (`clearance core`) is always **one replica** with the `Recreate` strategy. It holds Postgres's advisory writer lock for its whole life, so a second core fails to start instead of forking the evidence chain. There is no `core.replicas` value; setting one is an error. |
| **The read API** | clearance-api (`clearance api`), two replicas behind a PodDisruptionBudget (`minAvailable: 1`), a rolling update that never drops below that. It reads with a read-only role, never takes the lock and never writes. |
| **Hardened pods** | The image is one static Go binary on distroless static, nonroot, pinned by digest: no shell, no package manager. Every pod runs as uid 65532 with a read-only root filesystem, all capabilities dropped, no privilege escalation and seccomp `RuntimeDefault`. |
| **Default-deny network** | A NetworkPolicy denies all ingress and egress for every pod of the release. The core and the api each get only DNS, Postgres, the Kubernetes API server (TokenReview), and the callers and egress you list. With no `networkPolicy.core.from`, no pod can reach the core. |
| **Secrets by reference** | No secret value is ever a chart value. The DSN comes from a Secret you name (or the one CloudNativePG writes); the GitHub App's key and webhook secret are mounted as files from a Secret (or one an ExternalSecret creates). The chart renders no `Secret` object. |
| **Service identity** | Callers in the cluster send a projected service-account token for the audience `clearance`; the core and the api verify it by TokenReview (the chart binds `system:auth-delegator` to their service accounts, nothing more). Backstage calls carry a projected token for the `backstage` audience. |
| **Optional pieces** | A CloudNativePG `Cluster` with a read-only `clearance_reader` role, ExternalSecrets for the App and the reader's password, Gateway API `HTTPRoute`s for the core (or just its webhook) and the api. |
| **`helm test`** | Runs `clearance chain verify` against the database, read-only: the evidence chain verifies from genesis. |

## Install

```shell
kubectl create namespace clearance
# The core's DSN, as a Secret you manage (key uri). Or turn on cnpg.enabled and skip this.
kubectl -n clearance create secret generic clearance-db --from-literal=uri='postgres://clearance:...@db:5432/clearance'

helm install clearance oci://ghcr.io/jfillman/charts/clearance --version 0.75.0 -n clearance -f values.yaml
helm test clearance -n clearance --logs        # chain verify
```

A minimal `values.yaml` that lets one provider decide and record and one CI identity register changes. Its first line is
required: **every Clearance chart that reads the product domain refuses to render without it** ([product-domain.md](product-domain.md)).
A new install names `clearancehq.dev`; an install that is upgrading names the legacy domain instead and keeps its names
([upgrade.md](upgrade.md#0750-name-the-product-domain-on-every-install)).

```yaml
productDomain: clearancehq.dev
database:
  existingSecret: clearance-db
providers:
  - {name: my-gateway, version: "1.0.0", principals: ["agents/my-gateway"]}
verifiers: ["ci/deploy-gate"]
networkPolicy:
  core:
    from:
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: agents}}
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ci}}
  postgres:
    to:
      - ipBlock: {cidr: 10.0.12.0/24}    # where your Postgres is
```

Three kinds of pod call the core: the Argo CD repo-server, the agent, and, with the Argo CD plugin, the PreSync wait Jobs in the
application namespaces. The Jobs' namespaces are not known in advance, so admit them by pod label from any namespace, next to your
other peers (reachability only; the core still authenticates the Job's token; the key follows `productDomain`):

```yaml
networkPolicy:
  core:
    from:
      - namespaceSelector: {}
        podSelector: {matchLabels: {clearancehq.dev/injected: wait}}
```

A caller's pod mounts its token for the core's audience and sends it as `Authorization: Bearer <token>`:

```yaml
volumes:
  - name: clearance-token
    projected:
      sources:
        - serviceAccountToken: {path: token, audience: clearance, expirationSeconds: 3600}
```

The core authenticates it as `<namespace>/<serviceaccount>`, which is what `providers[].principals`, `verifiers`,
`delegates` and `api.auditors` match (fnmatch globs).

Services: `<release>-core` and `<release>-api` on port 8080 (`clearance-core` and `clearance-api` when the release is
named `clearance`).

## Install a witness

A witness cosigns the ledger's checkpoints, so the core can prove its log was not rewritten. It is a separate chart,
`clearance-witness`, and should run outside the core's failure domain (its own namespace at least, ideally another cluster).
One replica only. The names below are examples.

1. Make the keys, on a machine you trust. The secret keys go to files (mode 0600) and only the public keys are printed:

   ```shell
   clearance ledger keygen --witness --name example-witness --out witness.key   # prints the witness's public vkey
   clearance ledger keygen --name example-log --out ledger.key                  # prints the log's public vkey
   ```

2. Create the two Secrets from those files. The chart never creates them:

   ```shell
   kubectl create namespace clearance-witness
   kubectl -n clearance-witness create secret generic example-witness-key --from-file=witness-key=witness.key
   kubectl -n clearance create secret generic clearance-ledger-key --from-file=ledger-key=ledger.key
   ```

3. Install the witness with the log's public key as the one log it cosigns for:

   ```yaml
   # witness-values.yaml
   existingSecret: example-witness-key
   key: witness-key
   logs: |
     <the log's public vkey from step 1>
   ```

   ```shell
   helm install witness oci://ghcr.io/jfillman/charts/clearance-witness --version <version> -n clearance-witness -f witness-values.yaml
   ```

   The Service is `<release>-clearance-witness` on port 8080, so `witness-clearance-witness.clearance-witness.svc:8080`
   here. The witness's state volume is a claim, not scratch space: keep it. [Chart README](https://github.com/jfillman/clearance/blob/main/charts/clearance-witness/README.md).

4. Point the core at it and upgrade the `clearance` release. The vkey is the witness's public key from step 1:

   ```yaml
   ledger:
     enabled: true
     key:
       source: file
       existingSecret: clearance-ledger-key
       item: ledger-key
     witnessPolicy: |
       witness example-witness <the witness's public vkey> http://witness-clearance-witness.clearance-witness.svc:8080
       quorum example-witness
     egress:                       # with networkPolicy.enabled: the core may reach the witness
       - to:
           - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: clearance-witness}}
         ports: [{protocol: TCP, port: 8080}]
   ```

5. Check it. `/readyz` on the core shows `ledger.state: current` once a checkpoint is witnessed, and the core log has
   `ledger: checkpoint witnessed`. With `core.alerts.enabled`, `ClearanceLedgerStalled` fires if the witness stays away:
   [Ledger alerts](core/ledger.md#ledger-alerts).

Both charts' images are tagged `v` + the chart's appVersion (for example `v0.73.0`) unless you set `image.tag`.

## OpenShift

On OpenShift (4.19 or later, with OpenShift GitOps 1.21 or later): [Installing Clearance on OpenShift](install-openshift.md), a Draft guide that
states what has and has not been run, and its known limits.

## The Argo CD plugin

The deployment gate's Argo CD half, the `clearance-cmp` plugin, is a sidecar of Argo CD's repo-server and installs
separately from this chart: [Installing the Argo CD plugin](install-argocd-plugin.md) (the sidecar for the official
`argo-cd` Helm chart or plain manifests, every setting, `clearance-cmp doctor`, troubleshooting, upgrade). On the core
the one step is to list the repo-server's service account (`<namespace>/<serviceaccount>`) in `verifiers`.

## Every value

Each value becomes one of the variables in [core.md](core/configuration.md#configuration); an empty value leaves the variable
unset, so the core's default applies. Lists are joined with commas.

### Image

| Value | Default | Meaning |
|---|---|---|
| `image.repository` | empty: `<global.imageRegistry, default ghcr.io>/jfillman/clearance` | A value here is used as written. |
| `image.tag` | `v` + the chart's appVersion | The release that packaged the chart. |
| `image.digest` | | `sha256:...` of the image index; used instead of the tag. Pin by digest in production. |
| `image.pullPolicy`, `imagePullSecrets` | `IfNotPresent`, `[]` | |
| `global.imageRegistry`, `global.imagePullSecrets` | empty | One registry for every image the chart renders (a mirror): it replaces the registry part (`ghcr.io`); an image's own `repository`, when set, wins. [Verifying images, offline and from a mirror](verify-images.md). Every Clearance chart has them. |
| `nameOverride`, `fullnameOverride`, `commonLabels` | | |

### Callers and policy

| Value | Variable | Meaning |
|---|---|---|
| `productDomain` | `CLEARANCE_PRODUCT_DOMAIN` | **Required**, no default: the chart refuses to render while it is empty, and the error says what to add. A new install: `clearancehq.dev`. An existing install: the legacy domain by name, which keeps its names ([upgrade.md](upgrade.md#0750-name-the-product-domain-on-every-install)). The core signs change attestations under it. Set the same value on the agent and observe-k8s charts. [product-domain.md](product-domain.md). |
| `providers` | `CLEARANCE_PROVIDERS` | The registered providers, `{name, version, principals, kinds?, intent_capture?, definitions?, conformance?}` ([core.md](core/binary-api.md#registered-providers-clearance_providers)). Without one nobody may evaluate or record. `definitions: true` (one provider at most) may publish its cluster-pinned agent definitions. |
| `verifiers` | `CLEARANCE_VERIFIERS` | Principal globs that may register changes and ask for provenance. |
| `delegates` | `CLEARANCE_DELEGATES` | Principal globs that may act for a person they name. |
| `admins` | `CLEARANCE_ADMINS` | `user:<login>` globs that may deny any held change and break glass (`POST /v1/breakglass`). |
| `policy.bundles` | `CLEARANCE_BUNDLES` | Policy bundles, each `{name, configMap, key}` (key default `bundle.json`): a ConfigMap you manage, mounted for the core and the api at `/etc/clearance/bundles/<name>/` ([core.md](core/decisions-and-auth.md#policy-bundles)). Default: the core rules only. |
| `policy.sources` | `CLEARANCE_BUNDLE_SOURCES` | Where each bundle source is read at start, by name: `{url, sendToken?, tokenAudience?, tokenExpirationSeconds?}` (with `sendToken` the pod sends a projected service-account token, of `tokenAudience` or else the API server's default audience, mounted at `/var/run/clearance/sources/<name>`), or `{configMap, key?}` (a file). |
| `policy.sourceWait` | `CLEARANCE_BUNDLE_SOURCE_WAIT` | How long the start retries a source that does not answer before going on with its bundle degraded (default `10s`; [core.md](core/decisions-and-auth.md#policy-bundles)). |
| `policy.egress` | | NetworkPolicy egress rules for the core and the api to reach the sources (with `networkPolicy.enabled`). |
| `policy.environments.*` | `CLEARANCE_ENV_*` | `lowerNames`, `lowerPrefixes`, `lowerProjectSuffixes`, `upperRepoPrefixes`: how arguments name an environment tier. |
| `vocabulary.*` | `CLEARANCE_ON_BEHALF_OF_HEADER`, `_TRAILER_PREFIX`, `_RUN_IDENTITY_NAMESPACE`, `_BASELINE_DENY_PATHS`, `_BASELINE_DENY_FIELDS`, `_GATE_OUTSIDE_GROUPS`, `_GATE_OWNER_FALLBACK`, `_V0_PROVIDER` | The deployment's vocabulary ([core.md](core/configuration.md#configuration)); empty values keep the core's defaults. |
| `vocabulary.aiCoauthors` | `CLEARANCE_AI_COAUTHORS` | The AI co-author matchers (`<email>` or `Name <email>`). Unset (null): the core's default list; an empty list `[]` turns the check off (rendered as `none`). |
| `audience` | `CLEARANCE_AUDIENCE` | Callers' token audience (default `clearance`). |
| `gate.expireSeconds` | `CLEARANCE_EXPIRE_SECONDS` | How often expired changes are swept (60). |
| `core.recordsInflight.max`, `core.recordsInflight.wait` | `CLEARANCE_RECORDS_INFLIGHT`, `CLEARANCE_RECORDS_INFLIGHT_WAIT` | `POST /v1/records`' writes in flight: slots in the duplicate lookup and the append (empty: `64`; `0` turns the bound off) and how long a write waits for one (empty: `2s`; at most `20s`). Without a slot a write is 503 with `Retry-After: 1` and writes nothing; the senders in this repository wait and send it again ([core.md](core/binary-api.md#decisions-outcomes-and-records)). |
| `core.recordsRateLimit.perSecond`, `core.recordsRateLimit.burst` | `CLEARANCE_RECORDS_RATE`, `CLEARANCE_RECORDS_BURST` | `POST /v1/records`' limit per authenticated sender: records a second (empty: `50`; `0` turns it off) and the burst (empty: `500`). Over it a write is 429 with `Retry-After` and writes nothing; the senders in this repository wait and send it again ([core.md](core/binary-api.md#decisions-outcomes-and-records)). |
| `core.packetReadsPerHour` | `CLEARANCE_PACKET_READS_PER_HOUR` | Allowed reads of one packet delivery served and recorded an hour (empty: `60`; 1 to 100000). Past it a read is 429 and writes no record ([assurance.md](assurance.md)). |
| `authzen.publicURL` | `CLEARANCE_AUTHZEN_PUBLIC_URL` | The `https` base URL (no path, query or credentials) that `GET /.well-known/authzen-configuration` names as the policy decision point, for a foreign gateway to find `POST /access/v1/evaluation` by. Empty: that route is 404. Never taken from a request. |
| `core.maxClockSkew` | `CLEARANCE_MAX_CLOCK_SKEW` | How far an evaluation's `context.now` may be from the core's clock, a Go duration (empty: `5m`; at most `24h`). The core refuses `0` (off) here: off is for `clearance core --memory` test cores. |
| `core.correlation.businessKey` | `CLEARANCE_CORRELATION_BUSINESS_KEY` | The one W3C baggage key whose value a decision's record keeps as the claimed `business_ref`: its HMAC-SHA-256, or the value itself when the calling provider has `intent_capture: full`. Needs `core.correlation.hmacKey.existingSecret`, or the chart does not render. Empty (the default): no baggage is read. The `traceparent` header is always read into the claimed `trace_id` and `span_id` ([evidence.md](evidence.md#trace-and-business-correlation-oc-1)). |
| `core.correlation.hmacKey.existingSecret`, `.key` | `CLEARANCE_CORRELATION_HMAC_KEY_FILE` | An existing Secret (never created by the chart) and its key (default `hmac-key`) holding at least 32 random bytes, the `business_ref` HMAC key, mounted read-only (mode 0400) for the core and clearance-api at `/etc/clearance/correlation/`. Make it with `openssl rand 32 > hmac-key` and `kubectl create secret generic clearance-correlation --from-file=hmac-key`. |
| `core.verifyInterval` | `CLEARANCE_VERIFY_INTERVAL` | The wait between two background passes that re-verify the whole evidence chain, a Go duration (empty: `24h`; at least `1h`); it starts when a pass ends. The core starts from a signed checkpoint and verifies only the records after it; this pass is what finds a record edited in place. A clean pass changes nothing; if a pass finds a bad record, the core refuses every write (503) and `/readyz` answers 503 `{"state":"chain-suspect","seq":N,"reason":"..."}`. A restart does not clear that: the core refuses to start on a bad record the start's own check reaches, and otherwise starts in chain-suspect again from the stored marker, without the background pass, until an operator clears it ([core.md](core.md)). |
| `gate.agentLogins` | `AGENT_LOGINS` | GitHub logins agents open PRs as (default none). |
| `gate.modelRoutes` | `MODEL_ROUTES` | `alias=upstream` pairs a definition release may name. |
| `gate.runtimeImagesExtra` | `RUNTIME_IMAGES_EXTRA` | Globs a definition's `runtime.image` may match. |
| `gate.protectedEnvironments` | `CLEARANCE_PROTECTED_ENVIRONMENTS` | `[<kind glob>:]<cluster glob>/<env glob>` entries the gate protects. **Empty: every environment is protected** (fail closed); a change anywhere else is cleared at tier 0 (`unprotected`) and recorded ([gate.md](gate/exceptions.md#protected-environments)). |
| `gate.requireVerifiedApplyPath` | `CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH` | *Reserved (SDK-10, experimental).* The core records no apply path as verified yet, so the chart refuses to render with a value and the core refuses to start with one. Leave it empty ([cli-gate.md](cli-gate.md#the-apply-path)). |
| `gate.kindPacks` | `CLEARANCE_KIND_PACKS` | Signed kind packs to load: file paths (bundle at `<file>.sigstore.json`) or `source:<name>` ([change-description.md](change-description.md#kind-packs-sdk-2-beta)). Empty: only the built-in kinds. Needs `gate.kindSigners`. Beta. |
| `gate.kindSigners` | `CLEARANCE_KIND_SIGNERS` | Who may sign a kind pack: `{publicKeyFile}` or `{identity, issuer}` entries, matched exactly. |
| `gate.kindTrustedRoot` | `CLEARANCE_KIND_TRUSTED_ROOT` | A Sigstore `trusted-root.json` path, for keyless signers. |
| `gate.breakglassMaxTTL` | `CLEARANCE_BREAKGLASS_MAX_TTL` | The longest break-glass window (empty: `4h`, the ceiling; at least `1m`). |
| `gate.freshAuthTier2` | `CLEARANCE_FRESH_AUTH_TIER2` | The longest sign-in age that may clear a tier 2 change (Go duration, `1m` to `24h`; empty: no requirement). |
| `gate.freshAuthTier3Breakglass` | `CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS` | The same for clearing tier 3 and opening or closing break-glass (empty: tier 3 uses the tier 2 limit, break-glass none). [Freshness](core/tokens.md#fresh-sign-in-and-the-surface-g3-g4). |
| `gate.freshAuthDelegates` | `CLEARANCE_FRESH_AUTH_DELEGATES` | `exempt` (default) or `require`: a delegate-named person's write must forward the sign-in time. |
| `gate.viasExtra` | `CLEARANCE_VIAS_EXTRA` | Surface names a write may claim beside `cli`, `web`, `slack`, `api` (the deployment's portal). |
| `gate.delegatePersonAllowed` | `CLEARANCE_DELEGATE_PERSON_ALLOWED` | Globs (`user:<login>`) a person named by a delegate must match (empty: any). |
| `gate.unknownClusterScopedTier` | `CLEARANCE_UNKNOWN_CLUSTER_TIER` | Tier (2 or 3) of a changed cluster-scoped object whose kind no table names. Default 2; set 3 on a platform that is mostly cluster-scoped configuration (OpenShift). |
| `gate.trustedRegistries` | `CLEARANCE_TRUSTED_REGISTRIES` | Image prefixes, each ending in `/`, a tier-1 image bump may come from; others are tier 2. Empty: any registry (the product default). |
| `gate.unboundTree` | `CLEARANCE_GATE_UNBOUND_TREE` | `flag` or `refuse`: a manifest-tree registration whose `treeDigest` is a placeholder (64 copies of one digit, or sha256 of nothing) is flagged `tree:unbound` and binds to its commit only, or refused `DG-UNBOUND`. Empty: `flag` (the default for one release, then `refuse` is planned; [gate.md](gate/subjects.md#the-manifest-tree-digest-built)). |
| `agents.configMap` | `CLEARANCE_AGENTS_DIR` | A ConfigMap of bundled agent definitions, mounted at `/etc/clearance/agents`. |

### People and other identities

| Value | Variable | Meaning |
|---|---|---|
| `oidc.issuer`, `oidc.audience` | `CLEARANCE_OIDC_ISSUER`, `CLEARANCE_OIDC_AUDIENCE` | People's OIDC issuer and audience, together or not at all. |
| `oidc.allowedUsers` | `CLEARANCE_OIDC_ALLOWED_USERS` | Required with an issuer: an issuer that federates GitHub signs in anyone. |
| `oidc.jwksURL`, `oidc.userClaim` | `CLEARANCE_OIDC_JWKS_URL`, `CLEARANCE_OIDC_USER_CLAIM` | Defaults `<issuer>/keys`, `email`. |
| `foreignCluster.issuer`, `foreignCluster.cluster`, `foreignCluster.serviceAccounts`, `foreignCluster.jwksURL` | `CLEARANCE_FOREIGN_*` | Another cluster's workloads (a portal on another cluster); cluster and service accounts are required with an issuer. |
| `foreignClusters[]` (`cluster`, `issuer`, `serviceAccounts`, `jwksURL`) | `CLEARANCE_FOREIGN_CLUSTERS` | Several other clusters, as a list (JSON in the variable); each needs all but `jwksURL`, the issuer must be `https`, and no two share an issuer or a name, nor repeat `foreignCluster`. |
| `githubActions.audience`, `githubActions.allowed` | `CLEARANCE_GITHUB_OIDC_AUDIENCE`, `CLEARANCE_GITHUB_OIDC_ALLOWED` | GitHub Actions callers (`clearance register` in CI); off while the audience is empty. |
| `ciIssuers[]` (`name`, `issuer`, `audience`, `allowed`; optional `jwksURL`, `repositoryClaim`, `refClaim`, `pipelineClaim`, `keyRefresh`, `keyMaxStale`) | `CLEARANCE_CI_ISSUERS` | Other CI systems whose OIDC tokens are trusted as a repository identity (GitLab CI first), as a list (JSON in the variable). `allowed` is required. A verified token is the principal `<name>:repo:<host>/<path>`; list it in `verifiers` to let it register. See [core.md](core.md) and [Register from GitLab CI](gate/subjects.md#register-from-gitlab-ci-os-9-built-live-check-not-run). |
| `oidc.keyRefresh`, `oidc.keyMaxStale`; `foreignCluster.*` and `githubActions.*` the same; `foreignClusters[].keyRefresh`, `.keyMaxStale` | `CLEARANCE_OIDC_KEY_*`, `CLEARANCE_FOREIGN_KEY_*`, `CLEARANCE_GITHUB_OIDC_KEY_*`, an entry's JSON fields | How each issuer's signing keys are kept: fetched again every `keyRefresh` (1m to 1h, default `5m`) by a timer, trusted at most `keyMaxStale` after the last good fetch (up to 24h, default `1h`), then that issuer's tokens are refused until a fetch succeeds; strings such as `5m` or `1h30m`; needs the issuer set ([core.md](core/decisions-and-auth.md#signing-key-sets-of-the-other-issuers)). `/readyz` lists the state of every set. |
| `githubApp.enabled`, `githubApp.appId` | `CLEARANCE_GITHUB_APP_ID` | The Clearance GitHub App. |
| `githubApp.existingSecret`, `githubApp.privateKeyKey`, `githubApp.webhookSecretKey` | `CLEARANCE_GITHUB_APP_KEY_FILE`, `..._WEBHOOK_SECRET_FILE` | The Secret and its keys, mounted read-only (mode 0400) at `/etc/clearance/github-app/`. |
| `hcpRunTask.enabled`, `.existingSecret`, `.installations` | `CLEARANCE_HCP_RUN_TASK_CONFIG_FILE` | The HCP Terraform run task: one installation per organization, its HMAC key a key of the Secret, mounted at `/etc/clearance/hcp-run-task/` ([docs/terraform-gate.md](terraform-gate.md#the-hcp-terraform-run-task-g-tf-6-built-not-live-verified)). |
| `githubApp.comments`, `githubApp.api` | `CLEARANCE_GITHUB_APP_COMMENTS`, `CLEARANCE_GITHUB_API` | `off` or `agent-failures`; the API base. |
| `signing.existingSecret`, `signing.key` | `CLEARANCE_SIGNING_KEY_FILE` | The clearance token signing key: an existing Secret (never created by the chart) and its key (default `signing-key.pem`), mounted read-only (mode 0400) for the core only at `/etc/clearance/signing/`. Empty: no tokens ([below](#the-clearance-token-signing-key)). |
| `signing.kms` | `CLEARANCE_SIGNING_KMS` | A KMS key reference. Reserved: the core refuses to start with it until the KMS signer is built. |
| `token.ttl`, `token.issuer` | `CLEARANCE_TOKEN_TTL`, `CLEARANCE_TOKEN_ISSUER` | Each token's life (empty: `15m`; at least four `gate.expireSeconds`) and its `iss` (empty: `clearance`). |
| `sync.send.enabled`, `.url`, `.stream`, `.binding`, `.audience` | `CLEARANCE_SYNC_SEND`, `..._URL`, `..._STREAM`, `..._BINDING` | The [sync sender](sync.md#the-sender) (off): mirrors the chain to a receiver. `audience` is the receiver's, for the projected token (`sync.send.tokenExpirationSeconds`, 3600) mounted read-only at `/var/run/secrets/clearance-sync/`. `binding: checkpoint` needs `ledger.enabled`. `.cursorFile`, `.maxRecords`, `.maxBody`, `.interval`, `.maxBackoff` are the optional limits; `.egress` the NetworkPolicy rules to the receiver. Any of them with the sender off is refused at render. |
| `sync.receive.enabled`, `.limits.maxEntries`, `.limits.maxBody`, `.limits.maxRecords`, `.limits.maxStreamBody`, `.rate.requestsPerSecond`, `.rate.bytesPerSecond`, `.maxQueue`, `.refusalInterval`, `.witness.keys`, `.witness.min` | `CLEARANCE_SYNC_RECEIVE`, `..._MAX_ENTRIES`, `..._MAX_BODY`, `..._MAX_RECORDS`, `..._MAX_STREAM_BODY`, `..._RATE`, `..._MAX_QUEUE`, `..._REFUSAL_INTERVAL`, `..._WITNESS_KEYS_FILE`, `..._WITNESS_MIN` | The [sync receiver](sync.md#the-entries-receiver) (off): `POST /v1/sync/entries`. Needs a `providers` entry with `routes: [sync.entries]` and `kinds: [audit.event]`, or `admins`. The provider is the prerequisite of `POST /v1/sync/entries` only: entries are accepted only from a principal that matches such a provider. With `admins` alone the core starts and an admin can register a mirrored stream (`PUT /v1/sync/streams/{id}`), whose registered principals then submit records and checkpoints with no entries provider; callers authenticate with `auth.workload`, and one in another namespace needs `networkPolicy.core.from`. `witness.keys` (public cosignature verifier keys, one per line, in a ConfigMap) makes the receiver [verify witness cosignatures](sync.md#witness-cosignatures) on mirrored checkpoints and refuse one that fails; `witness.min` (default 1) is how many distinct witnesses must have cosigned. Any setting with it off is refused at render. |
| `directory.kind` | `CLEARANCE_DIRECTORY_KIND` | The [group directory](directory.md)'s kind: `backstage`, `file`, or empty (taken from the values that are set). Without a directory, no person can clear a tier-2 or tier-3 change. |
| `directory.backstage.url`, `.tokenFile`, `.tokenAudience` | `CLEARANCE_DIRECTORY_URL`, `CLEARANCE_DIRECTORY_TOKEN_FILE`, `CLEARANCE_DIRECTORY_TOKEN_AUDIENCE` | The `backstage` kind: a Backstage catalog, the group directory and app owners. The token is projected for `tokenAudience` (empty: `backstage`) at `/var/run/clearance/backstage-token`, unless `tokenFile` names one you mount. |
| `directory.groups`, `directory.apps`, `directory.existingConfigMap`, `directory.pollSeconds` | `CLEARANCE_DIRECTORY_FILE`, `CLEARANCE_DIRECTORY_POLL_SECONDS` | The `file` kind, for an install with no Backstage: rendered into a ConfigMap mounted in the core and the api, or a ConfigMap you manage. Setting it with a catalog URL is refused at render. |
| `backstage.url`, `backstage.tokenAudience`, `backstage.tokenExpirationSeconds` | `BACKSTAGE_URL`, `BACKSTAGE_TOKEN_FILE` | Deprecated aliases of `directory.backstage.url`, `.tokenAudience` and `.tokenExpirationSeconds` ([D-backstage-values](deprecations.md)); the new values win. With only these set the render is as before. |
| `directory.backstage.tokenExpirationSeconds` | | The projected token's life in seconds (3600 when unset). |

### Database

| Value | Meaning |
|---|---|
| `database.existingSecret`, `database.key` | The core's DSN (`CLEARANCE_DSN`), key `uri`. Default with `cnpg.enabled`: `<release>-pg-app`. With `externalSecrets.database.dsn`: `<release>-db`. With `database.auth: password`, one of the three is required; with `iam` the chart refuses all three. |
| `database.auth`, `database.iam.provider`, `database.iam.region` | `password` (default) or `iam`: a token minted per connection and no stored password ([core.md](core/decisions-and-auth.md#database-authentication)). With `iam`, the Secret-based values below are refused. |
| `database.connection.{host,port,name,user,readerUser}`, `database.tls.caConfigMap` | `iam` only: the DSNs (`postgresql://<user>@<host>:<port>/<name>?sslmode=verify-full`, the api's with `readerUser`) and the ConfigMap (key `ca.pem`) that holds the pinned CA. `host`, `name`, `user` and `caConfigMap` are required; `readerUser` only while `api.enabled` (a core-only install needs no reader role). |
| `database.reader.existingSecret`, `database.reader.key` | The api's read-only DSN (`CLEARANCE_API_DSN`). Default with the CNPG reader: `<release>-pg-reader`; otherwise the core's Secret, opened read-only (prefer a reader role). |
| `cnpg.enabled`, `cnpg.instances`, `cnpg.imageName`, `cnpg.database`, `cnpg.owner`, `cnpg.storage.*`, `cnpg.resources` | A CloudNativePG `Cluster` named `<release>-pg` (needs the CNPG operator). |
| `cnpg.reader.enabled`, `cnpg.reader.name`, `cnpg.reader.passwordSecret` | The read-only role (`clearance_reader`): created at initdb with `SELECT` on the owner's tables by default privileges; CNPG manages its login from a basic-auth Secret that also carries `uri` (the api's DSN). |
| `cnpg.operatorNamespace` | Allowed to reach the instances' status port (`cnpg-system`). |

### External Secrets Operator

`externalSecrets.enabled`, `apiVersion` (`external-secrets.io/v1`), `secretStoreRef.{name,kind}` and
`refreshInterval`, then `{key, property}` pairs in your store:

| Value | Creates |
|---|---|
| `externalSecrets.githubApp.privateKey`, `.webhookSecret` | `<release>-github-app`, used by `githubApp` when `existingSecret` is empty. |
| `externalSecrets.database.dsn` | `<release>-db` (key `uri`): a Postgres outside the chart. |
| `externalSecrets.reader.password` | `<release>-pg-reader`: basic-auth for the CNPG reader role plus the api's `uri`, built from the one password. |

### Workloads

| Value | Default | Meaning |
|---|---|---|
| `core.resources` | requests 500m / 128Mi, limit 512Mi | Sized for the start from genesis and the background verification: the core re-hashes the chain in one sequential pass, so only one core is ever busy and more CPU does not speed it up. Measured on one CPU (`GOMAXPROCS=1`; Apple M4 Pro, PostgreSQL 17.12 over loopback, a loaded machine, medians of 3 to 4 runs; method in [PR 313](https://github.com/jfillman/clearance/pull/313)): 1,000,000 records verify (`verifyStream`) at about 51,000 records/s (19.6 s) and a full store open at about 64,000 records/s (15.6 s), with 29 to 50 MB peak RSS; 100,000 records open in 1.6 s. The planning figure is the low end, 40,000 records/s per core, about 25 s of start per million records; at the half-core request a 1M-record chain verifies in about 50 s, inside two minutes. The store pass is only part of the start: with the evidence ledger on, the ledger check adds more. A slower CPU or a remote database takes longer in proportion: `/readyz` governs that wait, not `core.startupSeconds`: it holds traffic until the verification ends, so watch it (the startup probe only needs the process up). There is no CPU limit on purpose: a limit would throttle that pass. Memory is the measured peak plus headroom for serving; `GOMEMLIMIT` follows the limit. |
| `goMemLimit.{enabled,percent}` | true, 85 | Sets `GOMEMLIMIT` on every Go container (core, api, web, slack, grc) to `percent` of that container's own `resources.limits.memory`, computed in the chart (a whole number with a `Ki/Mi/Gi/Ti` or `K/M/G/T` suffix, or bytes); nothing is set for a container with no memory limit. Without it the Go runtime lets the heap reach about twice the live heap and returns freed memory to the OS lazily, so a pod's memory swings well above what it holds and can meet the OOM-killer; with it the collector works harder as the heap nears the limit. The limit also has to cover goroutine stacks and runtime overhead that `GOMEMLIMIT` does not count toward the heap goal, hence under 100%. |
| `{core,api,web,slack,grc}.goMemLimit` | `""` | Overrides one container: a Go size such as `200MiB`, or `off` for no soft limit. A `GOMEMLIMIT` in the container's `extraEnv` wins over both: the chart then adds none of its own, so the container names it once. Prefer this field to `extraEnv`. The chart refuses a render in which any container's env names a variable twice (for example an `extraEnv` entry that repeats one the chart sets), because Kubernetes and Argo CD patch a container's env by name and a repeated name fails that patch. |
| `core.metricsListen` | `""` (off) | `CLEARANCE_METRICS_LISTEN`: `host:port` of a separate listener for `/metrics` (Go runtime memory and goroutines, and the verify gauges `clearance_core_verify_records` and `clearance_core_verify_total_records`, which a scrape can follow while the chain is verified at start). **Unauthenticated numbers**: set it to `:PORT` only together with `networkPolicy.core.metricsFrom`. Set, the container declares a `metrics` port; with the default-deny policy on and no `metricsFrom`, nothing can reach it. The port must be a number (a named port such as `:http` fails the render). Details in [core.md](core.md). |
| `core.alerts.enabled`, `core.alerts.labels`, `core.alerts.verifiedStaleAfter` | `false`, `{}`, `50h` | Opt-in alerts on the evidence chain's health (Beta): a `PodMonitor` for the core pods and a `PrometheusRule` with `ClearanceChainSuspect` (critical) and `ClearanceChainVerificationStale` (warning: no clean background pass within `verifiedStaleAfter`; `for: 2h`, so a fresh core's first pass does not fire it), and, for the evidence ledger, `ClearanceLedgerStalled` (critical while tier 3 changes wait, else warning) and `ClearanceLedgerCheckpointFailing` (warning) ([Ledger alerts](core/ledger.md#ledger-alerts)). Needs the Prometheus Operator's CRDs; `labels` go on both objects (the operator's selectors). The chart refuses to render when `enabled` and `core.metricsListen` is empty, or when `verifiedStaleAfter` (one unit: `50h`, `3000m`) is not longer than `core.verifyInterval`. With alerts on, `core.verifyInterval` must be written in whole hours, minutes and seconds (`90m` or `1h30m`, not `1.5h`), which the chart can compare; the core itself accepts any Go duration. Details in [core.md](core.md). |
| `core.alerts.exceptionSurge.enabled`, `.factor`, `.minPerHour` | `false`, `10`, `50` | Opt-in inside the opt-in (Beta; it needs `core.alerts.enabled`, the chart refuses otherwise): the warning `ClearanceExceptionSurge`, when the `deploy.exception` records of the last hour are above `factor` (above 0, at most 100) times the hourly average of the last 7 days and above `minPerHour`, for 30 minutes. It needs 7 days of Prometheus retention to mean anything. [Exception surge](core/configuration.md#exception-surge). |
| `core.startupSeconds` | 300 | The startup probe's budget on `/healthz`; it does not bound the chain verification, which `/readyz` governs. The core listens first and answers `/healthz` (200) and `/readyz` (503, `{"state":"verifying","verified":N,"of":M}`) while it verifies the whole chain, so the probe passes once the process is up and a long chain no longer needs a long budget; readiness (`/readyz`) holds traffic until the verification ends. Raise it only for a slow start before the listener opens. |
| `core.serviceAccount.{create,name,annotations}` | create | |
| `core.{podAnnotations,podLabels,nodeSelector,tolerations,affinity,priorityClassName,hostAliases,extraEnv,extraVolumes,extraVolumeMounts}` | | |
| `api.enabled` | true | |
| `api.replicas` | 2 | |
| `api.pdb.{enabled,minAvailable}` | true, 1 | |
| `api.auditors`, `api.notifiers` | | `CLEARANCE_API_AUDITORS`, `CLEARANCE_API_NOTIFIERS`. |
| `api.observationReaders` | | `CLEARANCE_API_OBSERVATION_READERS`: principal globs of machine pollers that read coverage, observations, observation health and exceptions, nothing else (O-5). |
| `api.feedReaders` | | `CLEARANCE_API_FEED_READERS`: `[{principal, cluster}]`, who reads a cluster's grant feed (a grant-sync agent). |
| `api.pool`, `api.definitionsInterval` | 5, 30 | `CLEARANCE_API_POOL`, `CLEARANCE_API_DEFINITIONS_INTERVAL`. |
| `api.coverageConcurrency`, `api.coverageWaitSeconds`, `api.coverageCacheSeconds` | 2, 3, 0 (off) | `CLEARANCE_API_COVERAGE_CONCURRENCY`, `CLEARANCE_API_COVERAGE_WAIT_SECONDS`, `CLEARANCE_API_COVERAGE_CACHE_SECONDS`: how many coverage reads compute at once (the rest get 503 with `Retry-After`), and how long an answer is reused (it carries `Age`). |
| `api.resources`, `api.serviceAccount.*`, `api.topologySpreadConstraints` and the same pod settings as the core | | |
| `api.sessionReaders` | | `CLEARANCE_API_SESSION_READERS`: principal globs of gateways that read the evidence of the tasks they opened, nothing else (GW-6); `*` is refused. |
| `slack.enabled` | false | clearance-slack ([slack.md](slack.md)): a separate Deployment and image; adds its service account to `delegates`, `api.notifiers` and `api.observationReaders` and opens the core's and api's ingress to it. |
| `slack.existingSecret`, `slack.publicUrl`, `slack.slackClientId`, `slack.idpClientId` | | Required with it on: the Secret (keys `bot-token`, `app-token`, `signing-secret`, `client-secret`, `idp-client-secret`, `dsn`), the https URL of the link pages, Sign in with Slack's client id, the IdP client id. The issuer, claim and allowlist are `oidc.*`. |
| `slack.transport`, `slack.webUrl`, `slack.clearMaxTier`, `slack.forwardAuthTime`, `slack.routes.*` | socket, "", 2, true | See slack.md. |
| `slack.ledgerReminderEvery` | "" (6h) | `CLEARANCE_SLACK_LEDGER_REMINDER`: how often the `ops` channel is told again that the evidence ledger is still unhealthy, a Go duration (`0s`: no reminders). See [slack.md](slack.md). |
| `grc.enabled` | false | clearance-grc ([grc-push.md](grc-push.md)): a separate Deployment and image; adds its service account to `api.notifiers` and registers it in the core as the provider of `grc.push` and `grc.report` alone. Needs `api.enabled`. |
| `grc.existingSecret`, `grc.linkBase`, `grc.vanta.{clientId,evidenceResourceId,reportResourceId,baseUrl}` | | Required with it on (the report id and the base URL are optional): the Secret (key `client-secret`), the https URL of the Clearance UI the items link back to, and the Vanta application's ids. |
| `grc.envs`, `grc.mappings`, `grc.interval`, `grc.reportInterval`, `grc.window`, `grc.maxItems`, `grc.maxAttempts`, `grc.backoffBase`, `grc.backoffMax`, `grc.minSetRatio`, `grc.resendEvery`, `grc.unreadyAfter` | prod, soc2/2017, 5m, 24h, 90 days, 5000, 5, 2s, 2m, 0.8, 6h, 30m | See grc-push.md. `grc.allowShrink` (false: leave it) and `grc.useProxy`. `networkPolicy.grc.{internet,cidrs,extraEgress}`: the hub's egress (public 443 by default; `cidrs` pins it). |
| `networkPolicy.slack.{from,internet,extraEgress}`, `httpRoutes.slack.*` | | Who reaches the link pages; whether Slack's 443 is open to the internet; the IdP's egress. |
| `service.type`, `service.port` | ClusterIP, 8080 | |
| `web.enabled` | false | The standalone web UI (`clearance web`, [web.md](web.md)): a Deployment of one replica (sessions are in memory; the chart refuses more), a Service, a ServiceAccount with no token. |
| `web.publicURL`, `web.issuer`, `web.clientID` | none, none, `clearance-web` | `CLEARANCE_WEB_PUBLIC_URL`, `_ISSUER`, `_CLIENT_ID`. `publicURL` and `issuer` are required when enabled. |
| `web.clientSecret.existingSecret`, `web.clientSecret.key` | none, `client-secret` | The Secret holding the confidential client's secret, mounted read-only at `/etc/clearance/web/client-secret` (`CLEARANCE_WEB_CLIENT_SECRET_FILE`). Required; never a value. |
| `web.upstreamAudience` | none | `CLEARANCE_WEB_UPSTREAM_AUDIENCE`: the audience the core and api require (`oidc.audience`, e.g. `clearance`). Set it with Dex: the login then asks for `audience:server:client_id:<audience>`. See [web.md](web.md#the-token-the-core-accepts-dex-cross-client-trust). |
| `web.tls.caConfigMap`, `web.tls.caKey` | none, `ca.crt` | `CLEARANCE_CA_FILE`: the CA that signed the core's and the api's certificates, for the web UI's calls to them. Required with `tls.plainHttp: false` ([tls.md](tls.md)). |
| `web.apiURL`, `web.coreURL`, `web.gatewayURL` | this release's api and core Services, none | `CLEARANCE_WEB_API_URL`, `_CORE_URL`, `_GATEWAY_URL` (the gateway's person controls; unset, `/api/gateway/*` does not exist). |
| `web.sessionTTL`, `idleTimeout`, `freshMaxAge`, `requestTimeout`, `maxSessions`, `maxBodyBytes`, `maxResponseBytes` | server defaults | The matching `CLEARANCE_WEB_*` limits, set only when non-empty. |
| `web.resources`, `web.serviceAccount.*`, `web.podLabels`, `web.nodeSelector`, ... | | The same pod settings as the api. |
| `networkPolicy.web.from` | | NetworkPolicyPeers that may call the web UI on 8080 (your Gateway). |
| `networkPolicy.web.idp.{to,ports}`, `.gateway.{to,ports}`, `.extraEgress` | none, `[443]`; none, `[8080]` | The web pod's egress to the people IdP and the gateway (peers, not host names), and extra rules. DNS, the api and the core are always allowed. |
| `httpRoutes.web.{enabled,parentRefs,hostnames,matches}` | | An HTTPRoute to the web UI, every path. |
| `rbac.authDelegator` | unset | Binds `system:auth-delegator` (TokenReview) to the core's and the api's service accounts: unset is bound with `auth.workload.mode: tokenreview`, not bound with `jwks`; `true` with `jwks` is refused. |
| `auth.workload.mode`, `auth.workload.issuer`, `auth.workload.maxTokenAge`, `auth.workload.keyRefresh`, `auth.workload.keyMaxStale` | `tokenreview`, none, `1h`, `5m`, `1h` | `jwks` verifies callers' tokens locally against the cluster's own issuer keys, so the chart renders **no cluster-scoped object** and a namespace-scoped install authenticates callers. It needs `issuer` (this cluster's service-account issuer, exactly as in its tokens). The cost: a deleted pod's token is not refused until it expires, so tokens longer-lived than `maxTokenAge` are refused; an install that needs instant revocation stays on `tokenreview` ([core.md](core/decisions-and-auth.md#workload-authentication)). The cluster's signing keys are fetched again every `keyRefresh` by a timer (no traffic needed) and trusted at most `keyMaxStale` after the last successful fetch, then no workload token is accepted until a fetch succeeds ([core.md](core/decisions-and-auth.md#signing-key-refresh)). |

The api is also given `CLEARANCE_CORE_URL` (the core's Service, where writes go) and the shared identity, Backstage,
pack and definition variables above.

### Evidence ledger

Off by default. The ledger needs a signing key, at least one witness and a volume; see [Install a witness](#install-a-witness)
for the steps and [The evidence ledger](core/ledger.md#the-evidence-ledger-c-3) for what it does.

| Value | Default | Meaning |
|---|---|---|
| `ledger.enabled` | `false` | Turns the ledger on. Every other `ledger.*` setting with it off is refused. |
| `ledger.key.source` | `file` | `file`: an existing Secret holds the log's signing key. `minted`: the core makes the key, keeps the private half as a Secret in its own namespace and the chart renders a namespaced Role for it (needs etcd encryption at rest). |
| `ledger.key.existingSecret`, `ledger.key.item` | empty, `ledger-key` | With `source: file`: the Secret and the file name in it. The chart never creates the Secret. The deprecated `ledger.existingSecret` and string `ledger.key` still work until the next MAJOR chart version. |
| `ledger.key.{store,origin,generations,denyTokenSecrets,rotationLead,maxAge}` | | `source: minted` only (refused with `file`): where the private half lives, the log's name, how many key generations the core reads back (16), a ValidatingAdmissionPolicy that denies the core creating service-account-token Secrets (off), the rotation lead (10m) and a rotation schedule (never). |
| `ledger.witnessPolicy` | empty | Public text in a ConfigMap: a `witness <name> <vkey> <url>` line per witness, a `group` line per quorum and a `quorum` line. At least one witness. |
| `ledger.retiredKeys` | empty | The vkeys of retired signing keys, one per line, so checkpoints an old key signed stay verifiable. |
| `ledger.checkpointInterval` | empty: `1m` | A Go duration, 1s to 1h. |
| `ledger.tier3Wait` | `true` | A tier 3 change waits while evidence cannot be checkpointed. Off, it clears by policy without a checkpoint: the outage knob, not a fix. |
| `ledger.stallAfter` | empty: three intervals and the witness timeout | How long records may wait for a witnessed checkpoint before the ledger counts as stalled. |
| `ledger.persistence.{size,storageClass,accessMode}` | `1Gi`, empty, `ReadWriteOnce` | The log's tile volume, a rebuildable copy of the chain's hashes. One writer. |
| `ledger.egress` | `[]` | NetworkPolicy egress rules to the witnesses, added to the core's when `networkPolicy.enabled`. |

### NetworkPolicy

| Value | Meaning |
|---|---|
| `networkPolicy.enabled` | true: default-deny for the release, then the allows below. |
| `networkPolicy.core.metricsFrom`, `networkPolicy.api.metricsFrom` | `[]`: NetworkPolicyPeers allowed to scrape `/metrics` on the port of `core.metricsListen` / `api.metricsListen` (your Prometheus's pods or namespace). Empty: no rule is added, so a listener that is set stays unreachable under the default-deny policy. The numbers are unauthenticated; name only your scraper. |
| `networkPolicy.core.from`, `networkPolicy.api.from` | NetworkPolicyPeers allowed to call each on 8080: providers, verifiers, your Gateway's namespace (for the webhook), a portal. |
| `networkPolicy.dns.{namespace,podSelector}` | `kube-system`, `k8s-app: kube-dns`. |
| `networkPolicy.kubeAPIServer.{cidrs,ports}` | The API server for TokenReview (or, with `auth.workload.mode: jwks`, its issuer discovery endpoints). Default `0.0.0.0/0` on 443 and 6443: narrow it to `kubectl get endpoints kubernetes`. |
| `networkPolicy.kubeAPIServer.ciliumEntity` | Default false. **On Cilium set it true**: an ipBlock never matches the API server there (it is the `kube-apiserver` entity unless the agent runs with `policy-cidr-match-mode: nodes`), so TokenReview times out and every caller answers 401. true also renders a `CiliumNetworkPolicy` (`<fullname>-kube-apiserver`, cilium.io/v2) letting the core and the api reach `toEntities: [kube-apiserver]`, nothing else. Leave it false on any other CNI (the CRD would not exist). |
| `networkPolicy.postgres.{to,port}` | Your Postgres; the chart's CNPG instances are added automatically. With `cnpg.enabled`, a policy on the instances admits only the core, the api, the test pod, each other and the operator. |
| `networkPolicy.extraEgress` | NetworkPolicyEgressRules: the OIDC JWKS, Backstage, the GitHub API. |

### The other charts' egress to the core

The agent chart (`clearance-argocd-agent`), `clearance-observe-k8s` and `clearance-observe-aws` each have an optional
NetworkPolicy (`networkPolicy.enabled`, off by default) whose last egress rule lets the pod reach the core and the api. Three
values build that rule:

| Value | Meaning |
|---|---|
| `networkPolicy.clearanceCIDRs` | `ipBlock` peers. With the core in the same cluster they must cover the core's and the api's **pod** addresses (the cluster's pod CIDR, or a narrower range), not a Service ClusterIP. With the core reached from outside the cluster, its addresses (the ingress or load balancer). |
| `networkPolicy.clearancePorts` | Default `[80, 443]`. With the core in the same cluster, the core's and the api's **container** ports (8080 with the `clearance` chart, or its `tls.port` with TLS on), not the Service ports. From outside, the ingress or Service ports. |
| `networkPolicy.clearancePeers` | Default `[]`. NetworkPolicy peers added to the same rule, each a `namespaceSelector`, a `podSelector` or both (an `ipBlock` is refused by the schema: addresses go in `clearanceCIDRs`). They select the core and api pods by label, so no address has to be known. Empty, the policy renders as before. |

`clearance-observe-k8s` also has an opt-in metrics listener ([observe-k8s.md](observe-k8s.md#metrics)):

| Value | Meaning |
|---|---|
| `metricsListen` | Default `""` (off). `CLEARANCE_OBSERVE_METRICS_LISTEN`: `host:port` of a separate listener for `/metrics`. **Unauthenticated, and the numbers name the actors that cause exceptions**: set it to `:PORT` only together with `networkPolicy.metricsFrom`. Set, the container declares a `metrics` port. The port must be a number, and not 8080 or `webhook.port`. |
| `alerts.enabled`, `alerts.labels`, `alerts.exceptionSurge.enabled`, `.factor`, `.minPerHour` | Defaults `false`, `{}`, `false`, `10` and `50`. Opt-in (Beta; needs the Prometheus Operator's CRDs, and the chart refuses `alerts.enabled` without `metricsListen`): `alerts.enabled` renders a `PodMonitor` for the collector's metrics port, `alerts.exceptionSurge.enabled` adds a `PrometheusRule` with the warning `ClearanceObserveExceptionSurge`: one actor's exceptions of the last hour above `factor` times its hourly average of the last 7 days and above `minPerHour`, for 30 minutes. [Exception surge](observe-k8s.md#exception-surge). |
| `alerts.auditDetail.enabled` | Default `false` (Beta; needs `alerts.enabled`). Adds the warning `ClearanceObserveAuditDetailMissing` to the `PrometheusRule`: the API server's audit policy has for 15 minutes not recorded the content of writes in a protected namespace or the Argo CD namespace. [Audit detail](observe-k8s.md#audit-detail). |
| `metrics.labelLimit` | Default `20` (1 to 100). How many object kinds, and how many actors, get their own series in `clearance_observe_exceptions_total`; later ones count as `other`. |
| `networkPolicy.metricsFrom` | Default `[]`. NetworkPolicyPeers allowed to scrape that port. Empty: no rule is added, so with `networkPolicy.enabled` nothing can reach it. |

**A Service ClusterIP never matches a NetworkPolicy.** A policy is checked after the Service address is translated to a pod
address, so an `ipBlock` with the core Service's ClusterIP (a /32) admits nothing and the agent's connections to the core time out.
This is how OVN-Kubernetes (OpenShift), Calico and Cilium enforce policy; a plugin that does not enforce NetworkPolicy (kind's
default) lets the traffic through, which hides the mistake. For the same reason the ports the policy sees are the pods' container
ports.

For a core in the same cluster, select its pods (labels from the `clearance` chart; adjust the namespace and release):

```yaml
networkPolicy:
  enabled: true
  apiServerCIDRs: [<the API server's addresses>]   # the agent and observe-k8s only
  clearancePeers:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: clearance}}
      podSelector: {matchLabels: {app.kubernetes.io/instance: clearance}}
  clearancePorts: [8080]
```

The alternative is the pod CIDR in `clearanceCIDRs` (wider: every pod in the cluster on those ports). The core's own policy must
also admit the caller (`networkPolicy.core.from` and `networkPolicy.api.from` above).

### Routes and tests

| Value | Meaning |
|---|---|
| `httpRoutes.core.{enabled,parentRefs,hostnames,matches}` | An HTTPRoute to the core. To expose only the GitHub App webhook: `matches: [{path: {type: Exact, value: /v1/github/webhook}}]`. |
| `httpRoutes.api.{enabled,parentRefs,hostnames,matches}` | An HTTPRoute to the api. |
| `tests.chainVerify` | The `helm test` pod (true). |

## The clearance token signing key

The core signs a clearance token for every cleared change (C-1, [core.md](core/tokens.md#the-clearance-token)) with an
ECDSA P-256 key you hold. The chart never creates the Secret and never renders a key; you make the key and the
Secret yourself, outside the chart:

```shell
# On a machine you trust; the key never goes in git, values, a log or a chat.
openssl ecparam -name prime256v1 -genkey -noout -out signing-key.pem   # SEC 1 "EC PRIVATE KEY"
kubectl -n <namespace> create secret generic clearance-signing-key --from-file=signing-key.pem=signing-key.pem
rm signing-key.pem   # once it is in the Secret (or only in your secret store)
```

or put the PEM in your secret store and sync it with an ExternalSecret you manage (the Secret's key must be the
chart's `signing.key`). Then set `signing.existingSecret: clearance-signing-key`. The core logs the key's `kid` at
start and publishes the public half at `GET /v1/keys` (the core and clearance-api).

- **Rotation**: replace the key in the Secret and restart the core. The live tokens are re-signed with the new key at
  once; the old public key stays in `GET /v1/keys` for 24 hours. If the old key leaked, revoke it after the rotation
  (`clearance keys revoke <kid> --reason R`): it leaves `GET /v1/keys` at once.
- **KMS**: `signing.kms` is reserved for a KMS-held key (the core refuses it until the KMS signer is built).

## The hosted-recorder mode

`mode` (default `standard`: nothing is rendered and the install is as before) set to `hosted-recorder` makes the core a
recorder: it keeps the evidence chain and ledger and takes records at the entries receiver, and issues no clearance token (its
token routes answer `501 not-in-this-mode`). It needs `ledger.enabled` with `ledger.key.source: minted`, `sync.receive.enabled`
(with a provider that lists `sync.entries`, or `admins`), and no `signing.existingSecret`, `signing.kms`, `githubApp.enabled` or `hcpRunTask.enabled`; the chart refuses a
render that lacks any of them, naming the key, as the core refuses to start. Chart checks (at render): the ledger, the minted key, `sync.receive.enabled`, and no signing key, GitHub App or run task; the receiver's own way-in rule (a provider that lists `sync.entries`, or `admins`) is a chart check of the receiver too, but `admins` alone only bootstraps: submitting entries needs a provider matching the caller's principal, with `routes` including `sync.entries` and `kinds` including `audit.event`. Core-only checks (at start): `--insecure-dev-auth`, which the chart never sets, and anything set through `core.extraEnv`. `database.auth` may be either value. See
[core.md](core/ledger-keys.md#the-hosted-recorder-mode-c-21) and `ci/recorder-values.yaml`.

## Sizing: start time grows with the chain

The core listens first and then verifies the evidence chain before it is ready: from the newest signed checkpoint, so only the
records written since then, or from genesis when there is no usable checkpoint (the first start after an upgrade, or no signing
key). The time from process start to ready grows with the number of records it has to verify. The core also re-verifies the whole
chain in the background, waiting `core.verifyInterval` (24h by default) after each pass ends, on the read pool and without blocking
writes: the cost is one sequential read of the chain per pass, at the rates below. Until then `/readyz` answers 503 with its progress
(`{"state":"verifying","verified":N,"of":M}`). Measured on one core:

| Records | `verifyStream` (one pass) | `Open` (full start of the store) | Peak RSS |
|---|---|---|---|
| 100,000 | about 50,000 records/s, 2.0 s (43,000 to 64,000) | about 64,000 records/s, 1.6 s (57,000 to 67,000) | 23 to 40 MB |
| 1,000,000 | about 51,000 records/s, 19.6 s (49,000 to 62,000) | about 64,000 records/s, 15.6 s (57,000 to 66,000) | 29 to 50 MB |

Each cell is the median of three to four runs on the same chain, with the range in brackets. Roughly: plan for 40,000
records per second per core (the low end of the range) for a verify pass, so about 25 seconds of start per million
records. `Open` was as fast as a single verify pass in these runs: the time is the chain read, not the other work `Open` does.
Memory stays flat, because the chain is streamed in batches. No probe allowance needs raising for this: the startup
probe (`/healthz`) passes once the process listens, and the readiness probe (`/readyz`) keeps traffic away until
verification ends. Expect a new core pod to take that long before it serves, and a rolling update to wait that long for it.

**Method.** `tools/startbench.sh N` builds an N-record chain in a local PostgreSQL through the normal append path
(`internal/store/pg/chaingen`: 60% decisions, 15% outcomes and 25% observations, each a few hundred bytes to about 1 KB),
then runs `BenchmarkVerifyStream` and `BenchmarkOpen` with `GOMAXPROCS=1`, one iteration each, and prints records/s,
seconds and peak RSS from `/usr/bin/time`. The figures above are from one Apple M4 Pro (48 GiB, arm64, macOS), PostgreSQL
17.12 on the same machine over loopback, the machine shared with other work (load average 9 to 13), which is why the runs spread. A network hop to the database, slower disks or a
cold cache will make them worse; run the script against your own database to size yours.

## Sizing: writes and the ledger's catch-up

`tools/recordload` measures what one core takes in through `POST /v1/records`, and how fast the
[evidence ledger](core/ledger.md#the-evidence-ledger-c-3) is `current` again after its witness was away. It runs a core with the
ledger on, a `clearance-witness` and PostgreSQL on one machine. The `record-load` workflow runs it weekly. The targets it is held to:

| Target | Evaluated |
|---|---|
| 50 records/s for 20 minutes with a p99 write latency under 250 ms and no error | in a full-size run |
| With the witness back, a backlog of 1,000,000 records not yet under a witnessed checkpoint is `current` in under 15 minutes | in a full-size run |
| 100 records/s for 20 minutes without an error | in a full-size run; its latency is reported, without a target |
| Table and index growth per million records | reported, without a target |

In every rate the witness is stopped for the middle third. A full-size run is 20 minutes per rate and a backlog of
1,000,000 records; a missed target fails it. A smaller run reports its numbers and says that the targets were not evaluated.

**Measured at reduced sizes only**, on one GitHub-hosted runner (4 logical cores, 16 GiB, shared by the load, the core, the witness and
PostgreSQL 17) on one day, 2026-12-16: 2 minutes per rate. The targets were not evaluated, and no full-size run has been made yet.

| Records/s | Written | Errors | p50 | p99 |
|---|---|---|---|---|
| 1 | 120 of 120 | none | 3.6 ms | 78.3 ms |
| 10 | 1,200 of 1,200 | none | 3.0 ms | 4.5 ms |
| 50 | 6,000 of 6,000 | none | 2.5 ms | 4.2 ms |
| 100 | 12,000 of 12,000 | none | 2.3 ms | 4.6 ms |

The evidence table and its indexes grew by 435 MiB for 100,000 records of about 1 KB, about 4.3 GiB per million if growth stays linear.
That was measured right after the records were marked checkpointed and before any VACUUM, so it includes dead rows. At 1 record/s the p99
is the second slowest of 120 writes. Extrapolated from this reduced run, a steady 50 records/s is about 18 GiB a day.

The drain time includes up to one checkpoint interval (`CLEARANCE_LEDGER_CHECKPOINT_INTERVAL`, 1 minute by default), because the log
asks its witnesses once per interval. At 100,000 records it is nearly all interval: 61 s with the default, 11 s with a 10 s interval
(two reduced runs on 2026-12-16, on different runners). The drain time of a large backlog is left for the full-size run.

## Upgrade

```shell
helm upgrade clearance oci://ghcr.io/jfillman/charts/clearance --version <new> -n clearance -f values.yaml
helm test clearance -n clearance --logs
```

- **The core restarts, never overlaps.** `Recreate` stops the old core before the new one starts: decisions are
  refused for the seconds in between (callers fail closed; the Go and Python clients report the core unavailable).
  The new core listens at once but answers only `/healthz` and `/readyz` while it verifies the chain from genesis
  (`/readyz` is 503 with `verified` and `of`); it serves nothing else until that ends, and a chain that does not
  verify stops it from starting rather than being extended. Read the progress from
  `/readyz` through a port-forward.
- **The api rolls.** One new pod at a time, never below `minAvailable`.
- **Schema.** The schema is versioned with forward-only migrations. The new core applies the ones the database lacks at
  start, under the writer lock, each in one transaction, and a core older than the schema's `min_core` refuses to start.
  There is no migration step to run; the release notes say which releases cannot be rolled back
  ([upgrade.md](upgrade.md#the-schema)).
- **Read the notes first.** A minor version may change a value's meaning; the CHANGELOG says so under the release. From
  0.75.0 the chart refuses to render without `productDomain`: an upgrade with it unset fails in `helm upgrade` and changes
  nothing. Add the line and run it again ([upgrade.md](upgrade.md#0750-name-the-product-domain-on-every-install)).

## Detecting tampering

The core re-verifies the whole evidence chain in the background; a record that fails puts it in **chain-suspect**: it refuses
every write, `/readyz` answers 503 `{"state":"chain-suspect","seq":N,"reason":"..."}`, and the finding is written to the table
`clearance_chain_suspect`, so a restart starts in chain-suspect again until an operator runs `clearance chain clear-suspect`
([Recovering from chain-suspect](upgrade.md#recovering-from-chain-suspect)). That holds only if the marker was written: when
the insert fails (it is logged at error level) the core refuses writes until it stops, and a restart can then start writable.
A core rolled back to a release before this one ignores the marker too. Two settings make that worth something:

- **Turn on the evidence ledger** (`ledger.enabled`, [The evidence ledger](core/ledger.md#the-evidence-ledger-c-3)). Its witness
  countersigns the chain's root, so a rewrite of the chain that keeps every hash link valid (a consistent rewrite) is refused at a
  start from genesis, and found by the first background pass after a start from a verified checkpoint, whenever it falls within the size the witnesses countersigned. Without the ledger nothing outside the database sees such a
  rewrite.
- **Alert on chain-suspect**, so a person looks before anyone restarts or rolls back the core. The gauge is
  `clearance_chain_suspect` (1 in chain-suspect, else 0). For example, as a Prometheus rule:

  ```yaml
  groups:
    - name: clearance-chain
      rules:
        - alert: ClearanceChainSuspect
          expr: clearance_chain_suspect == 1
          for: 0m
          labels:
            severity: critical
          annotations:
            summary: "The Clearance evidence chain failed a full verification: the core refuses every write"
            description: "Do not restart or roll back the core. Read /readyz (port-forward) for the bad seq, then follow the chain-suspect recovery in upgrade.md."
  ```

  The core serves that gauge on its opt-in metrics listener (`CLEARANCE_METRICS_LISTEN`, chart `core.metricsListen`; scrape it
  only from the peers `networkPolicy.core.metricsFrom` names). With the listener off, alert on what the core does serve: `/readyz`
  answering 503 with `"state":"chain-suspect"` (a blackbox probe that matches the body), or the core pod not ready for longer
  than its start takes, for example `kube_pod_status_ready{namespace="clearance", pod=~"clearance-core-.*", condition="false"} == 1`
  for 10 minutes, with kube-state-metrics.

**The limit.** Someone who can write to the database can also delete or clear the marker, as they can edit the chain. The marker
guards against a careless or automated restart of a suspect core; the ledger and its witnesses guard against a database-level
attacker.

## The one-writer rule

The evidence chain is a hash chain: every record names the hash of the one before. Two writers would each extend
the head they saw and fork it. So:

- Only the core writes. It takes Postgres's advisory writer lock (`pg.LockKey`) on a dedicated connection when it
  opens the store, holds it until it exits, and runs every write on that connection. A second core, Go or Python,
  fails to open the store and exits.
- The chart runs exactly one core, upgraded with `Recreate`. Do not run a second release against the same database,
  and do not scale the core Deployment by hand (the second pod crash-loops on the lock; it does no harm, but it is
  not a standby).
- The api and `clearance chain verify` open the store read-only (`pg.OpenReader`): no lock, no migration, every
  session read-only. Give them a read-only role.
- High availability is the database's (CNPG instances) and the api's (replicas), not the core's: the core restarts
  in seconds, and callers fail closed meanwhile.
