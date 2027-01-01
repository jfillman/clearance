---
summary: "The Clearance chart values for workloads, the evidence ledger, NetworkPolicy, the other charts' egress to the core, and routes."
brief: >-
  This page has the chart values for the workloads (the core, the API, Slack, GRC and the web UI), the evidence
  ledger (off by default), the NetworkPolicy rules, the egress rule by which the agent and observer charts reach
  the core, and HTTP routes and the helm test pod.
audience: [operate]
depth: 3
component: install
---

# Chart values: workloads, the ledger, network and routes

This page explains the values at length. Start with [which settings matter, and when](settings.md); it also links to a short
list of every setting.

## Workloads

| Value | Default | Meaning |
|---|---|---|
| `core.resources` | requests 500m / 128Mi, limit 512Mi | Sized for the start from genesis and the background verification: the core re-hashes the chain in one sequential pass, so only one core is ever busy and more CPU does not speed it up. Measured on one CPU (`GOMAXPROCS=1`; Apple M4 Pro, PostgreSQL 17.12 over loopback, a loaded machine, medians of 3 to 4 runs; method in [PR 313](https://github.com/jfillman/clearance/pull/313)): 1,000,000 records verify (`verifyStream`) at about 51,000 records/s (19.6 s) and a full store open at about 64,000 records/s (15.6 s), with 29 to 50 MB peak RSS; 100,000 records open in 1.6 s. The planning figure is the low end, 40,000 records/s per core, about 25 s of start per million records; at the half-core request a 1M-record chain verifies in about 50 s, inside two minutes. The store pass is only part of the start: with the evidence ledger on, the ledger check adds more. A slower CPU or a remote database takes longer in proportion: `/readyz` governs that wait, not `core.startupSeconds`: it holds traffic until the verification ends, so watch it (the startup probe only needs the process up). There is no CPU limit on purpose: a limit would throttle that pass. Memory is the measured peak plus headroom for serving; `GOMEMLIMIT` follows the limit. |
| `goMemLimit.{enabled,percent}` | true, 85 | Sets `GOMEMLIMIT` on every Go container (core, api, web, slack, extauthz, grc) to `percent` of that container's own `resources.limits.memory`, computed in the chart (a whole number with a `Ki/Mi/Gi/Ti` or `K/M/G/T` suffix, or bytes); nothing is set for a container with no memory limit. Without it the Go runtime lets the heap reach about twice the live heap and returns freed memory to the OS lazily, so a pod's memory swings well above what it holds and can meet the OOM-killer; with it the collector works harder as the heap nears the limit. The limit also has to cover goroutine stacks and runtime overhead that `GOMEMLIMIT` does not count toward the heap goal, hence under 100%. |
| `{core,api,web,slack,extauthz,grc}.goMemLimit` | `""` | Overrides one container: a Go size such as `200MiB`, or `off` for no soft limit. A `GOMEMLIMIT` in the container's `extraEnv` wins over both: the chart then adds none of its own, so the container names it once. Prefer this field to `extraEnv`. The chart refuses a render in which any container's env names a variable twice (for example an `extraEnv` entry that repeats one the chart sets), because Kubernetes and Argo CD patch a container's env by name and a repeated name fails that patch. |
| `core.metricsListen` | `""` (off) | `CLEARANCE_METRICS_LISTEN`: `host:port` of a separate listener for `/metrics` (Go runtime memory and goroutines, and the verify gauges `clearance_core_verify_records` and `clearance_core_verify_total_records`, which a scrape can follow while the chain is verified at start). **Unauthenticated numbers**: set it to `:PORT` only together with `networkPolicy.core.metricsFrom`. Set, the container declares a `metrics` port; with the default-deny policy on and no `metricsFrom`, nothing can reach it. The port must be a number (a named port such as `:http` fails the render). Details in [core.md](../core.md). |
| `core.alerts.enabled`, `core.alerts.labels`, `core.alerts.verifiedStaleAfter` | `false`, `{}`, `50h` | Opt-in alerts on the evidence chain's health (Beta): a `PodMonitor` for the core pods and a `PrometheusRule` with `ClearanceChainSuspect` (critical) and `ClearanceChainVerificationStale` (warning: no clean background pass within `verifiedStaleAfter`; `for: 2h`, so a fresh core's first pass does not fire it), and, for the evidence ledger, `ClearanceLedgerStalled` (critical while tier 3 changes wait, else warning) and `ClearanceLedgerCheckpointFailing` (warning) ([Ledger alerts](../core/ledger.md#ledger-alerts)), and `ClearanceGrantFeedNearLimit` (warning, [Grant feed limit](../core/configuration.md#grant-feed-limit)). Needs the Prometheus Operator's CRDs; `labels` go on both objects (the operator's selectors). The chart refuses to render when `enabled` and `core.metricsListen` is empty, or when `verifiedStaleAfter` (one unit: `50h`, `3000m`) is not longer than `core.verifyInterval`. With alerts on, `core.verifyInterval` must be written in whole hours, minutes and seconds (`90m` or `1h30m`, not `1.5h`), which the chart can compare; the core itself accepts any Go duration. Details in [core.md](../core.md). |
| `core.alerts.exceptionSurge.enabled`, `.factor`, `.minPerHour` | `false`, `10`, `50` | Opt-in inside the opt-in (Beta; it needs `core.alerts.enabled`, the chart refuses otherwise): the warning `ClearanceExceptionSurge`, when the `deploy.exception` records of the last hour are above `factor` (above 0, at most 100) times the hourly average of the last 7 days and above `minPerHour`, for 30 minutes. It needs 7 days of Prometheus retention to mean anything. [Exception surge](../core/configuration.md#exception-surge). |
| `core.startupSeconds` | 300 | The startup probe's budget on `/healthz`; it does not bound the chain verification, which `/readyz` governs. The core listens first and answers `/healthz` (200) and `/readyz` (503, `{"state":"verifying","verified":N,"of":M}`) while it verifies the whole chain, so the probe passes once the process is up and a long chain no longer needs a long budget; readiness (`/readyz`) holds traffic until the verification ends. Raise it only for a slow start before the listener opens. |
| `core.serviceAccount.{create,name,annotations}` | create | |
| `core.{podAnnotations,podLabels,nodeSelector,tolerations,affinity,priorityClassName,hostAliases,extraEnv,extraVolumes,extraVolumeMounts}` | | |
| `api.enabled` | true | |
| `api.replicas` | 2 | |
| `api.pdb.{enabled,minAvailable}` | true, 1 | |
| `api.auditors`, `api.notifiers` | | `CLEARANCE_API_AUDITORS`, `CLEARANCE_API_NOTIFIERS`. |
| `api.observationReaders` | | `CLEARANCE_API_OBSERVATION_READERS`: principal globs of machine pollers that read coverage, observations, observation health and exceptions, nothing else (O-5). |
| `api.feedReaders` | | `CLEARANCE_API_FEED_READERS`: `[{principal, cluster}]`, who reads a cluster's grant feed (a grant-sync agent). |
| `api.pool`, `api.definitionsSeconds` | 5, 30 | `CLEARANCE_API_POOL`, `CLEARANCE_API_DEFINITIONS_INTERVAL`. |
| `api.coverageConcurrency`, `api.coverageWaitSeconds`, `api.coverageCacheSeconds` | 2, 3, 0 (off) | `CLEARANCE_API_COVERAGE_CONCURRENCY`, `CLEARANCE_API_COVERAGE_WAIT_SECONDS`, `CLEARANCE_API_COVERAGE_CACHE_SECONDS`: how many coverage reads compute at once (the rest get 503 with `Retry-After`), and how long an answer is reused (it carries `Age`). |
| `api.resources`, `api.serviceAccount.*`, `api.topologySpreadConstraints` and the same pod settings as the core | | |
| `api.sessionReaders` | | `CLEARANCE_API_SESSION_READERS`: principal globs of gateways that read the evidence of the tasks they opened, nothing else (GW-6); `*` is refused. |
| `api.recordReaders` | | `CLEARANCE_API_RECORD_READERS` (beta): principal globs of service accounts that read every evidence record by `GET /v1/stream?types=records`, nothing else; `*` is refused ([record readers](../clearance-api/record-reader.md)). |
| `slack.enabled` | false | clearance-slack ([slack.md](../slack.md)): a separate Deployment and image; adds its service account to `delegates`, `api.notifiers` and `api.observationReaders` and opens the core's and api's ingress to it. |
| `slack.existingSecret`, `slack.publicURL`, `slack.slackClientId`, `slack.idpClientId` | | Required with it on: the Secret (keys `bot-token`, `app-token`, `signing-secret`, `client-secret`, `idp-client-secret`, `dsn`), the https URL of the link pages, Sign in with Slack's client id, the IdP client id. The issuer, claim and allowlist are `oidc.*`. |
| `slack.transport`, `slack.webURL`, `slack.clearMaxTier`, `slack.forwardAuthTime`, `slack.routes.*` | socket, "", 2, true | See slack.md. |
| `slack.ledgerReminderEvery` | "" (6h) | `CLEARANCE_SLACK_LEDGER_REMINDER`: how often the `ops` channel is told again that the evidence ledger is still unhealthy, a Go duration (`0s`: no reminders). See [slack.md](../slack.md). |
| `otelExport.enabled`, `otelExport.{endpoint,headersSecret,caConfigMap,image,persistence,resources}` | false | clearance-otel ([core/otel.md](../core/otel.md), beta): a span for each runtime decision over OTLP/HTTP. **Its service account is added to `CLEARANCE_API_RECORD_READERS`, so it can read every evidence record, which names people and what they did, and nothing else.** `endpoint` is required with it on; needs `api.enabled`. |
| `grc.enabled` | false | clearance-grc ([grc-push.md](../grc-push.md)): a separate Deployment and image; adds its service account to `api.notifiers` and registers it in the core as the provider of `grc.push` and `grc.report` alone. Needs `api.enabled`. |
| `grc.existingSecret`, `grc.linkBase`, `grc.vanta.{clientId,evidenceResourceId,reportResourceId,baseUrl}` | | Required with it on (the report id and the base URL are optional): the Secret (key `client-secret`), the https URL of the Clearance UI the items link back to, and the Vanta application's ids. |
| `grc.envs`, `grc.mappings`, `grc.interval`, `grc.reportInterval`, `grc.window`, `grc.maxItems`, `grc.maxAttempts`, `grc.backoffBase`, `grc.backoffMax`, `grc.minSetRatio`, `grc.resendEvery`, `grc.unreadyAfter` | prod, soc2/2017, 5m, 24h, 90 days, 5000, 5, 2s, 2m, 0.8, 6h, 30m | See grc-push.md. `grc.allowShrink` (false: leave it) and `grc.useProxy`. `networkPolicy.grc.{internet,cidrs,extraEgress}`: the hub's egress (public 443 by default; `cidrs` pins it). |
| `networkPolicy.slack.{from,internet,extraEgress}`, `httpRoutes.slack.*` | | Who reaches the link pages; whether Slack's 443 is open to the internet; the IdP's egress. |
| `service.type`, `service.port` | ClusterIP, 8080 | |
| `web.enabled` | false | The standalone web UI (`clearance web`, [web.md](../web.md)): a Deployment of one replica (sessions are in memory; the chart refuses more), a Service, a ServiceAccount with no token. |
| `web.publicURL`, `web.issuer`, `web.clientId` | none, none, `clearance-web` | `CLEARANCE_WEB_PUBLIC_URL`, `_ISSUER`, `_CLIENT_ID`. `publicURL` and `issuer` are required when enabled. |
| `web.clientSecret.existingSecret`, `web.clientSecret.key` | none, `client-secret` | The Secret holding the confidential client's secret, mounted read-only at `/etc/clearance/web/client-secret` (`CLEARANCE_WEB_CLIENT_SECRET_FILE`). Required; never a value. |
| `web.upstreamAudience` | none | `CLEARANCE_WEB_UPSTREAM_AUDIENCE`: the audience the core and api require (`oidc.audience`, e.g. `clearance`). Set it with Dex: the login then asks for `audience:server:client_id:<audience>`. See [web.md](../web.md#the-token-the-core-accepts-dex-cross-client-trust). |
| `web.tls.caConfigMap`, `web.tls.caKey` | none, `ca.crt` | `CLEARANCE_CA_FILE`: the CA that signed the core's and the api's certificates, for the web UI's calls to them. Required with `tls.plainHttp: false` ([tls.md](../tls.md)). |
| `web.apiURL`, `web.coreURL`, `web.gatewayURL` | this release's api and core Services, none | `CLEARANCE_WEB_API_URL`, `_CORE_URL`, `_GATEWAY_URL` (the gateway's person controls; unset, `/api/gateway/*` does not exist). |
| `web.sessionTTL`, `idleTimeout`, `freshMaxAge`, `requestTimeout`, `maxSessions`, `maxBodyBytes`, `maxResponseBytes` | server defaults | The matching `CLEARANCE_WEB_*` limits, set only when non-empty. |
| `web.resources`, `web.serviceAccount.*`, `web.podLabels`, `web.nodeSelector`, ... | | The same pod settings as the api. |
| `networkPolicy.web.from` | | NetworkPolicyPeers that may call the web UI on 8080 (your Gateway). |
| `networkPolicy.web.idp.{to,ports}`, `.gateway.{to,ports}`, `.extraEgress` | none, `[443]`; none, `[8080]` | The web pod's egress to the people IdP and the gateway (peers, not host names), and extra rules. DNS, the api and the core are always allowed. |
| `httpRoutes.web.{enabled,parentRefs,hostnames,matches}` | | An HTTPRoute to the web UI, every path. |
| `auth.workload.authDelegator` | unset | Binds `system:auth-delegator` (TokenReview) to the core's and the api's service accounts: unset is bound with `auth.workload.mode: tokenreview`, not bound with `jwks`; `true` with `jwks` is refused. |
| `auth.workload.mode`, `auth.workload.issuer`, `auth.workload.maxTokenAge`, `auth.workload.keyRefresh`, `auth.workload.keyMaxStale` | `tokenreview`, none, `1h`, `5m`, `1h` | `jwks` verifies callers' tokens locally against the cluster's own issuer keys, so the chart renders **no cluster-scoped object** and a namespace-scoped install authenticates callers. It needs `issuer` (this cluster's service-account issuer, exactly as in its tokens). The cost: a deleted pod's token is not refused until it expires, so tokens longer-lived than `maxTokenAge` are refused; an install that needs instant revocation stays on `tokenreview` ([core.md](../core/decisions-and-auth.md#workload-authentication)). The cluster's signing keys are fetched again every `keyRefresh` by a timer (no traffic needed) and trusted at most `keyMaxStale` after the last successful fetch, then no workload token is accepted until a fetch succeeds ([core.md](../core/decisions-and-auth.md#signing-key-refresh)). |

The api is also given `CLEARANCE_CORE_URL` (the core's Service, where writes go) and the shared identity, Backstage,
pack and definition variables on [the values page](values.md).

## Evidence ledger

Off by default. The ledger needs a signing key, at least one witness and a volume; see [Install a witness](chart.md#install-a-witness)
for the steps and [The evidence ledger](../core/ledger.md#the-evidence-ledger-c-3) for what it does.

| Value | Default | Meaning |
|---|---|---|
| `ledger.enabled` | `false` | Turns the ledger on. With it off, `ledger.requireWitnessAtStart` and the `ledger.key.*` settings for `minted` are refused; the others do nothing. |
| `ledger.key.source` | `file` | `file`: an existing Secret holds the log's signing key. `minted`: the core makes the key, keeps the private half as a Secret in its own namespace and the chart renders a namespaced Role for it (needs etcd encryption at rest). |
| `ledger.key.existingSecret`, `ledger.key.item` | empty, `ledger-key` | With `source: file`: the Secret and the file name in it. The chart never creates the Secret. The deprecated `ledger.existingSecret` and string `ledger.key` still work until the next major version of the chart, and at least until the date in [deprecations.md](../deprecations.md). |
| `ledger.key.{store,origin,generations,denyTokenSecrets,rotationLead,maxAge}` | | `source: minted` only (refused with `file`): where the private half lives, the log's name, how many key generations the core reads back (16), a ValidatingAdmissionPolicy that denies the core creating service-account-token Secrets (off), the rotation lead (10m) and a rotation schedule (never). |
| `ledger.witnessPolicy` | empty | Public text in a ConfigMap: a `witness <name> <vkey> <url>` line per witness, a `group` line per quorum and a `quorum` line. At least one witness. |
| `ledger.retiredKeys` | empty | The vkeys of retired signing keys, one per line, so checkpoints an old key signed stay verifiable. |
| `ledger.checkpointInterval` | empty: `1m` | A Go duration, 1s to 1h. |
| `ledger.tier3Wait` | `true` | A tier 3 change waits while evidence cannot be checkpointed. Off, it clears by policy without a checkpoint: the outage knob, not a fix. |
| `ledger.stallAfter` | empty: three intervals and the witness timeout | How long records may wait for a witnessed checkpoint before the ledger counts as stalled. |
| `ledger.requireWitnessAtStart` | `false` | After a start, the core refuses every write until each witness has answered that no record is missing. A restored backup without a witnessed checkpoint starts and writes all the same: nobody can be asked. Off, a witness that is down holds nothing up ([what the core asks](../core/ledger.md#the-witnesses-are-asked-at-every-start)). |
| `ledger.persistence.{size,storageClass,accessMode}` | `1Gi`, empty, `ReadWriteOnce` | The log's tile volume, a rebuildable copy of the chain's hashes. One writer. |
| `ledger.egress` | `[]` | NetworkPolicy egress rules to the witnesses, added to the core's when `networkPolicy.enabled`. |

## NetworkPolicy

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

## The other charts' egress to the core

The agent chart (`clearance-argocd-agent`), `clearance-observe-k8s` and `clearance-observe-aws` each have an optional
NetworkPolicy (`networkPolicy.enabled`, off by default) whose last egress rule lets the pod reach the core and the api. Three
values build that rule.

With the policy on, the chart refuses an empty address or port list, because a NetworkPolicy rule without addresses allows every
address, and one without ports every port. If you want every address, `[0.0.0.0/0]` is every IPv4 address, and IPv6 needs `::/0`
beside it. On Cilium that does not include the cluster's own nodes and pods ([below](#on-cilium)).

| Value | Meaning |
|---|---|
| `networkPolicy.apiServerCIDRs` | The agent and `clearance-observe-k8s` only: the API server's addresses, which the pod reads the cluster through. They are the addresses behind the `kubernetes` Service, not its ClusterIP: `kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes`. |
| `networkPolicy.kubeAPIServer.ciliumEntity` | The agent and `clearance-observe-k8s` only, default `false`. Set it to true on Cilium: the API server is then allowed without its addresses, and `apiServerCIDRs` and `controlPlaneCIDRs` may be empty ([On Cilium](#on-cilium)). |
| `networkPolicy.controlPlaneCIDRs` | `clearance-observe-k8s` only: the addresses that may call the audit webhook and the probe port, so the control plane nodes (`kubectl get nodes -o wide`). With a managed control plane your provider names them. |
| `networkPolicy.clearanceCIDRs` | `ipBlock` peers. With the core in the same cluster they must cover the core's and the api's **pod** addresses (the cluster's pod CIDR, or a narrower range), not a Service ClusterIP. With the core reached from outside the cluster, its addresses (the ingress or load balancer). |
| `networkPolicy.clearancePorts` | Default `[80, 443]`. With the core in the same cluster, the core's and the api's **container** ports (8080 with the `clearance` chart, or its `tls.port` with TLS on), not the Service ports. From outside, the ingress or Service ports. |
| `networkPolicy.clearancePeers` | Default `[]`. NetworkPolicy peers added to the same rule, each a `namespaceSelector`, a `podSelector` or both (an `ipBlock` is refused by the schema: addresses go in `clearanceCIDRs`). They select the core and api pods by label, so no address has to be known. One of `clearanceCIDRs` and `clearancePeers` is needed. |

`clearance-observe-k8s` also has an opt-in metrics listener ([observe-k8s.md](../observe-k8s/collector.md#metrics)):

| Value | Meaning |
|---|---|
| `metricsListen` | Default `""` (off). `CLEARANCE_OBSERVE_METRICS_LISTEN`: `host:port` of a separate listener for `/metrics`. **Unauthenticated, and the numbers name the actors that cause exceptions**: set it to `:PORT` only together with `networkPolicy.metricsFrom`. Set, the container declares a `metrics` port. The port must be a number, and not 8080 or `webhook.port`. |
| `alerts.enabled`, `alerts.labels`, `alerts.exceptionSurge.enabled`, `.factor`, `.minPerHour` | Defaults `false`, `{}`, `false`, `10` and `50`. Opt-in (Beta; needs the Prometheus Operator's CRDs, and the chart refuses `alerts.enabled` without `metricsListen`): `alerts.enabled` renders a `PodMonitor` for the collector's metrics port, `alerts.exceptionSurge.enabled` adds a `PrometheusRule` with the warning `ClearanceObserveExceptionSurge`: one actor's exceptions of the last hour above `factor` times its hourly average of the last 7 days and above `minPerHour`, for 30 minutes. [Exception surge](../observe-k8s/collector.md#exception-surge). |
| `alerts.auditDetail.enabled` | Default `false` (Beta; needs `alerts.enabled`). Adds the warning `ClearanceObserveAuditDetailMissing` to the `PrometheusRule`: the API server's audit policy has for 15 minutes not recorded the content of writes in a protected namespace or the Argo CD namespace. [Audit detail](../observe-k8s/collector.md#audit-detail). |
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
  controlPlaneCIDRs: [<the control plane nodes' addresses>]   # observe-k8s only
  clearancePeers:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: clearance}}
      podSelector: {matchLabels: {app.kubernetes.io/instance: clearance}}
  clearancePorts: [8080]
```

### On Cilium

By default, Cilium matches an address with neither a node nor a pod of the cluster. Its agent's setting `policy-cidr-match-mode`
changes that: `nodes` for nodes and, only in releases after 1.19, `pods` for pods
([Cilium's documentation](https://docs.cilium.io/en/stable/security/policy/layer3/#cidr-select-nodes)). So with
`networkPolicy.enabled` in these charts, and without that setting:

- For a core in the cluster use `clearancePeers`, not `clearanceCIDRs`.
- For an API server that runs on the cluster's nodes set `kubeAPIServer.ciliumEntity: true`. `apiServerCIDRs` and `controlPlaneCIDRs`
  have no effect there, and may then be empty:

  ```yaml
  networkPolicy:
    enabled: true
    kubeAPIServer: {ciliumEntity: true}
    clearancePeers:
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: clearance}}
        podSelector: {matchLabels: {app.kubernetes.io/instance: clearance}}
    clearancePorts: [8080]
  ```

The chart then also renders a `CiliumNetworkPolicy` for each pod: the agent, its grant-expiry webhook and the collector of
`clearance-observe-k8s`. It allows calls to the entity `kube-apiserver` on ports 443 and 6443, and for the collector calls from it to
`webhook.port`. Cilium allows what either policy allows, so addresses that you give stay in force. Before you turn it on:

- The cluster needs Cilium's resource types (`cilium.io/v2`), and an Argo CD project with an allow list must permit `CiliumNetworkPolicy`.
- An API server that listens on another port is not reached. Add a `CiliumNetworkPolicy` of your own with that port.
- **The collector's audit events** need more than this setting in Cilium's tunnel mode, which is its default, and may on AKS and GKE:
  see [Audit events on Cilium](#audit-events-on-cilium).
- **A log forwarder in the cluster** (`webhook.format: forwarder`) is a pod, not the API server, so the setting does not let its events in.
  Without Cilium, `controlPlaneCIDRs` with the pod network does. On Cilium, add a policy of your own that selects the forwarder's pods
  (names to adapt; the port is `webhook.port`):

  ```yaml
  apiVersion: cilium.io/v2
  kind: CiliumNetworkPolicy
  metadata: {name: clearance-observe-k8s-forwarder, namespace: clearance-system}
  spec:
    endpointSelector: {matchLabels: {app.kubernetes.io/name: clearance-observe-k8s}}
    ingress:
      - fromEndpoints:
          - matchLabels: {k8s:io.kubernetes.pod.namespace: <the forwarder's namespace>, <a label of its pods>: <its value>}
        toPorts: [{ports: [{port: "8443", protocol: TCP}]}]
  ```
- The kubelet's probes need no rule, because Cilium lets a node reach its own pods. Only if Cilium runs with
  `--allow-localhost=policy`, allow the entity `host` on port 8080 of the collector yourself.

With `networkPolicy.enabled: false` the setting does nothing.

### Audit events on Cilium

The API server sends its audit events to the collector of `clearance-observe-k8s`. That is a call into the pod, and there the entity
`kube-apiserver` does not always match. We tested Cilium 1.19.12 and 1.20.6 on a kind cluster:

| Cilium's routing | With `ciliumEntity: true` alone |
|---|---|
| Native (`routingMode: native`) | The events arrive. |
| Tunnel (Cilium's default) | **No event arrives.** Cilium sees the call as coming from a node, not from the API server, and drops it. |

The collector starts and gets Ready in both cases, so check that events arrive.

**In tunnel mode** add a policy of your own that lets the control-plane nodes in (names to adapt; the port is `webhook.port`).
`fromNodes` needs Cilium's Helm value `nodeSelectorLabels: true`, which is off by default
([Cilium's documentation](https://docs.cilium.io/en/stable/security/policy/layer3/#node-based)):

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: clearance-observe-k8s-control-plane, namespace: clearance-system}
spec:
  endpointSelector: {matchLabels: {app.kubernetes.io/name: clearance-observe-k8s}}
  ingress:
    - fromNodes:
        - matchLabels: {node-role.kubernetes.io/control-plane: ""}
      toPorts: [{ports: [{port: "8443", protocol: TCP}]}]
```

With it the events arrived on both versions. It lets every process on a control-plane node connect to port 8443 of the collector. The
collector still accepts events only from a client with a certificate that it trusts.

- **The second way** is Cilium's `policyCIDRMatchMode: nodes`, which Cilium marks as beta. `controlPlaneCIDRs` then works too. Give two
  addresses for each control-plane node: its own, and its `CiliumInternalIP`, which `kubectl get ciliumnode <node> -o yaml` shows. A new
  node has new addresses.
- **`fromEntities: [remote-node]`** in place of `fromNodes` also worked and needs no setting of Cilium, but it lets in every other node of
  the cluster.
- **Through a NodePort of another node** no event arrived, with native routing either. Use the Service's `clusterIP`.
- **Not tested:** AKS, GKE, and a collector on a control-plane node. For AKS and GKE Cilium's documentation says: "The kube-apiserver entity
  may not work for *ingress traffic* in some Kubernetes distributions, such as Azure AKS and GCP GKE"
  ([source](https://docs.cilium.io/en/stable/security/policy/layer3/#access-to-from-kube-apiserver)). It names `fromEntities: cluster` as a
  way out. Do not use that for the collector: it lets in every pod of the cluster.

### The pod CIDR instead

The alternative is the pod CIDR in `clearanceCIDRs` (wider: every pod in the cluster on those ports). The core's own policy must
also admit the caller (`networkPolicy.core.from` and `networkPolicy.api.from` above).

## Routes and tests

| Value | Meaning |
|---|---|
| `httpRoutes.core.{enabled,parentRefs,hostnames,matches}` | An HTTPRoute to the core. To expose only the GitHub App webhook: `matches: [{path: {type: Exact, value: /v1/github/webhook}}]`. |
| `httpRoutes.api.{enabled,parentRefs,hostnames,matches}` | An HTTPRoute to the api. |
| `tests.chainVerify` | The `helm test` pod (true). |
