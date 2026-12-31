---
summary: "Running the Argo CD plugin: metrics and alerts, gating an Application, turning it off, verifying, upgrade and rollback, and limits."
brief: >-
  This page covers the optional metrics and alerts, gating one Application by hand or from an ApplicationSet,
  turning the plugin off again, checking that it works, upgrading and rolling it back, and what it does not do: it
  is not a control by itself, and refusing an unstamped or ungranted object is the admission policy's job.
audience: [operate]
depth: 3
component: gate
---

# The Argo CD plugin: metrics, gating, turning off and upgrades

## Metrics and alerts (optional, off by default)

The plugin is not a server: the cmp-server starts `clearance-cmp` once per render and the process ends when it answers,
so no render can hold a counter for the next. The counts live in a **file-backed store** instead, and a small
long-lived process serves it:

- each run, as it ends, adds itself to `cmp-metrics.json` in `CLEARANCE_CMP_METRICS_DIR`: its outcome, its error's class
  and code, its wall time, and the results of its calls to the core;
- `clearance-cmp metrics`, in a container of its own in the repo-server pod (the same image, the same directory mounted
  **read-only**), serves the store on `CLEARANCE_CMP_METRICS_ADDR`, reading it on every scrape.

**Why this design.**

- *Correctness with concurrent renders.* The read-modify-write is serialised by an exclusive `flock` on
  `cmp-metrics.lock` beside it. Renders are separate processes on one kernel (`CLEARANCE_CMP_MAX_RENDERS` of them, and
  the canary sidecar's too when it mounts the same volume), so no run's count is lost; a test runs several processes at
  once and checks the total.
- *Crash safety.* A run writes a temporary file and renames it over the store, so a reader and the next writer always
  see a whole file. A run killed mid-write leaves only a stray temporary file, which the next writer removes while it
  holds the lock, and the kernel releases a dead process's lock. A store that does not parse (it should not happen) is
  started again and counted in `clearance_cmp_metrics_store_resets_total`: a counter reset, never a broken scrape.
- *A render never depends on its metrics.* Recording needs nothing running: no server to reach, so none can slow a
  render or lose a count by being down. A run waits at most 1 s for the lock; past that, or on any write error, it
  prints a `WARNING` and drops its own count, and its answer to Argo CD is unchanged. The server is stateless, so it
  can restart or crash without losing or double-counting anything; the store lives as long as the emptyDir (the pod's
  life), and a new pod is a counter reset that `rate()` already handles.
- *Nothing secret.* The store holds a closed set of labels: the plugin's build version, the outcome, the error class and
  its stable code, the core call's result. Never the token, a URL, an Application, a repository or an error message.
  The metrics container mounts no token and reads no other setting, and it writes only label values that are plain
  identifiers even though the store is the plugin's own.
- *Bounded.* At most 8 plugin versions are kept (the one updated longest ago is dropped for a ninth); every other label is
  a fixed set, so the store stays a few KiB.

**The series.** Every one carries `version`, the image's build version, so the default and canary sidecars (different
releases) are told apart even when they share the store.

| Series | Type | Labels | What it counts |
|---|---|---|---|
| `clearance_cmp_renders_total` | counter | `version`, `outcome` | Runs (`generate`), by `cleared`, `held` or `error`. A run answered from the plugin's caches counts too. |
| `clearance_cmp_render_errors_total` | counter | `version`, `class`, `code` | Failed runs, by [class](troubleshooting.md#error-codes) (`fault`, `dependency`, `render`, `refusal`) and stable code. A sidecar setting that stops the plugin at start is a `fault` too, and so is a panic. |
| `clearance_cmp_render_duration_seconds` | histogram | `version` | A run's wall time, start to answer. Buckets 0.05 s to 80 s (the plugin's whole run). |
| `clearance_cmp_core_calls_total` | counter | `version`, `result` | Calls to the core: `ok` (a decision), `unavailable` (unreachable or no answer in time: the outage policy decides), `error` (a refusal of the request, an answer the plugin cannot read). |
| `clearance_cmp_last_run_timestamp_seconds` | gauge | `version` | When a run of that version was last recorded. |
| `clearance_cmp_metrics_store_up` | gauge | | 1 when the store reads (or has no run yet). |
| `clearance_cmp_metrics_store_resets_total` | counter | | Times the store did not parse and was started again. |

**Turning it on.** Add one emptyDir, the setting and mount on the plugin sidecar, and the metrics container. With the
`argo-cd` Helm chart, beside the `clearance-cmp` container of [The sidecar](sidecar.md#the-sidecar):

```yaml
repoServer:
  extraContainers:
    - name: clearance-cmp
      # ... as above, plus:
      env:
        - {name: CLEARANCE_CMP_METRICS_DIR, value: /var/run/clearance-cmp-metrics}
      volumeMounts:
        - {name: cmp-metrics, mountPath: /var/run/clearance-cmp-metrics}
    - name: clearance-cmp-metrics
      image: ghcr.io/jfillman/clearance-cmp@sha256:<the same digest>
      command: [/usr/local/bin/clearance-cmp, metrics]
      securityContext:
        runAsNonRoot: true
        runAsUser: 999
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: [ALL]}
        seccompProfile: {type: RuntimeDefault}
      env:
        - {name: CLEARANCE_CMP_METRICS_DIR, value: /var/run/clearance-cmp-metrics}
        - {name: CLEARANCE_CMP_METRICS_ADDR, value: ":9464"}
      ports:
        - {name: cmp-metrics, containerPort: 9464}
      readinessProbe:
        httpGet: {path: /healthz, port: cmp-metrics}
      resources:
        requests: {cpu: 5m, memory: 16Mi}
        limits: {memory: 64Mi}
      volumeMounts:
        - {name: cmp-metrics, mountPath: /var/run/clearance-cmp-metrics, readOnly: true}
  volumes:
    - {name: cmp-metrics, emptyDir: {sizeLimit: 16Mi}}
```

For plain manifests, add the same container, env, mount and volume to the patch. A canary sidecar
([gate.md](../gate/plugin.md#rolling-out-a-plugin-release)) mounts the same `cmp-metrics` volume with the same setting: the store
is the one thing the two sidecars share, and it is safe to (the lock and the `version` label), unlike `/tmp`. A canary
of a release before this one records nothing. Run `doctor` in the plugin sidecar to check the directory (`metrics`).
The port is any free one in the pod; the repo-server's own are 8081 and 8084.

**Scraping.** With the Prometheus Operator, a PodMonitor in the Argo CD namespace (the label is the stock repo-server's):

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata:
  name: clearance-cmp
  namespace: argocd
spec:
  selector:
    matchLabels: {app.kubernetes.io/name: argocd-repo-server}
  podMetricsEndpoints:
    - {port: cmp-metrics, path: /metrics, interval: 30s}
```

Without the operator, a scrape job on the pod's `cmp-metrics` port does the same. With more than one repo-server replica
each pod has its own store; the rules below sum across them.

**Alerts.** An example PrometheusRule; tune the thresholds to your volume (a ratio over a handful of renders is noisy,
so each alert also asks for a minimum render rate):

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: clearance-cmp
  namespace: argocd
spec:
  groups:
    - name: clearance-cmp.rules
      rules:
        - record: clearance_cmp:renders:rate10m
          expr: sum by (version) (rate(clearance_cmp_renders_total[10m]))
        - record: clearance_cmp:fault_ratio:rate10m
          expr: |
            sum by (version) (rate(clearance_cmp_render_errors_total{class="fault"}[10m]))
              / clearance_cmp:renders:rate10m
        - record: clearance_cmp:render_error_ratio:rate10m
          expr: |
            sum by (version) (rate(clearance_cmp_render_errors_total{class="render"}[10m]))
              / clearance_cmp:renders:rate10m
        - record: clearance_cmp:duration_seconds:p95_10m
          expr: histogram_quantile(0.95, sum by (version, le) (rate(clearance_cmp_render_duration_seconds_bucket[10m])))
    - name: clearance-cmp
      rules:
        - alert: ClearanceCmpPluginFaultRate
          # CMP-FAULT-*: the plugin itself failed (a panic, a tool, a timeout, a sidecar setting).
          expr: (clearance_cmp:fault_ratio:rate10m > 0.05) and (clearance_cmp:renders:rate10m > 0.01)
          for: 10m
          labels: {severity: critical}
          annotations:
            summary: "clearance-cmp {{ $labels.version }}: {{ $value | humanizePercentage }} of renders fail with a plugin fault"
            description: "Read the codes: sum by (code) (rate(clearance_cmp_render_errors_total{class=\"fault\"}[10m])). Error codes: docs/install-argocd-plugin.md."
        - alert: ClearanceCmpRenderErrorRate
          # CMP-RENDER-*: the Application's inputs do not render. One app is its owner's; many at once is usually a
          # plugin release or a sidecar setting (0.52.0 refused every value file).
          expr: (clearance_cmp:render_error_ratio:rate10m > 0.25) and (clearance_cmp:renders:rate10m > 0.01)
          for: 30m
          labels: {severity: warning}
          annotations:
            summary: "clearance-cmp {{ $labels.version }}: {{ $value | humanizePercentage }} of renders fail as render errors"
        - alert: ClearanceCmpCoreUnreachable
          # The outage policy decides while this fires: allow-and-record trees are served from the cache, the rest hold.
          expr: |
            (sum by (version) (rate(clearance_cmp_core_calls_total{result="unavailable"}[5m]))
              / sum by (version) (rate(clearance_cmp_core_calls_total[5m])) > 0.5)
            and (sum by (version) (rate(clearance_cmp_core_calls_total[5m])) > 0.01)
          for: 5m
          labels: {severity: critical}
          annotations:
            summary: "clearance-cmp {{ $labels.version }}: the Clearance core is unreachable for most calls"
        - alert: ClearanceCmpRenderLatencyP95
          # The whole run has 80 s and Argo CD kills a plugin at 90 s.
          expr: (clearance_cmp:duration_seconds:p95_10m > 30) and (clearance_cmp:renders:rate10m > 0.01)
          for: 15m
          labels: {severity: warning}
          annotations:
            summary: "clearance-cmp {{ $labels.version }}: p95 render time is {{ $value | humanizeDuration }}"
        - alert: ClearanceCmpMetricsStoreDown
          # Per pod: one replica's healthy store must not hide another's broken one.
          expr: clearance_cmp_metrics_store_up == 0
          for: 15m
          labels: {severity: warning}
          annotations:
            summary: "clearance-cmp metrics store on {{ $labels.pod }} does not read"
        - alert: ClearanceCmpMetricsNotScraped
          # The PodMonitor's job is "<namespace>/<name>" by default; per target, and absent when no target is found.
          expr: up{job="argocd/clearance-cmp"} == 0 or absent(up{job="argocd/clearance-cmp"})
          for: 15m
          labels: {severity: warning}
          annotations:
            summary: "clearance-cmp metrics are not being scraped (a metrics container is down, or none is found)"
```

**Gating a canary on the alerts.** A release goes to the canary sidecar first (`clearance-canary`,
[gate.md](../gate/plugin.md#rolling-out-a-plugin-release)); its runs carry its own `version`, so the same series judge it beside
the default sidecar's. Before **Promote**, after the canary app was hard-refreshed on the new image, take a soak window
(an hour, or long enough for the canary to render a few dozen times; a pre-render cache hit counts as a render, so
hard-refresh it more than once if it is quiet) and promote only when every one of these holds for `V`, the canary's
version, and `D`, the default's:

1. it rendered: `sum(clearance_cmp_renders_total{version="V"}) >= 20` (a canary with no renders has not passed);
2. no plugin fault: `sum(clearance_cmp_render_errors_total{version="V",class="fault"})` is 0 or has no series;
3. no render error the canary's apps did not already have: `sum by (code) (clearance_cmp_render_errors_total{version="V",class="render"})`
   is 0 or has no series, or every such error is one the same Application showed on `D` before it moved (its
   ComparisonError in Argo CD). The series carry no Application, so the store cannot compare the same apps itself;
4. no slower, as a fleet-level heuristic: `clearance_cmp:duration_seconds:p95_10m{version="V"}` at most 1.5 times
   `{version="D"}` (the two sidecars render different apps, so read a gap here against what those apps are);
5. none of the alerts above firing with `version="V"`, and `ClearanceCmpMetricsNotScraped` not firing: its `up`
   series carry no `version` label, so the check above does not cover it, and a replica that is not scraped drops its
   canary counts (its faults among them) out of steps 1 to 3 while the other replicas can still meet step 1. And
   every replica is scraped: `count(up{job="argocd/clearance-cmp"} == 1)` equals the repo-server's ready replicas
   (`kubectl -n argocd get deploy argocd-repo-server -o jsonpath='{.status.readyReplicas}'`, or
   `kube_deployment_status_replicas_ready` from kube-state-metrics). A replica that target discovery misses has no
   `up` series at all, so the alert cannot see it.

Steps 1 to 3 read the **cumulative** counters, not `increase()`: a fresh version's series appear only with its first
run (and an error series only with its first error), so `increase()` over the window would miss that first count. A
version is fresh in the store when its canary starts. The counters are per pod and a restarted pod's store starts
empty, so **if any repo-server pod restarts during the soak, the soak starts again from fresh stores on every pod**:
roll every repo-server pod (each gets a new emptyDir), hard-refresh the canary app, and start the window. Otherwise
step 1 could pass on renders the other pods recorded before the restart, with none after it. **Before** rolling the
pods, check what the canary did so far: run steps 2 and 3 with a range from the canary's start to now, for example
`sum(max_over_time(clearance_cmp_render_errors_total{version="V",class="fault"}[<time since the canary started>]))`
(and the same for `class="render"`). A non-zero fault there fails the canary: roll back instead of restarting the soak.
That result does not carry into the new soak's queries, so record it when you take it. A series that does not exist
means zero, not a failure.

Any failure is the **Roll back** step: remove the app from the canary and hard-refresh it. The gate is these queries
read by the person promoting; nothing here blocks the promotion by itself. To automate it, run the five queries from
the job that pins the new image and stop when one fails.

## Gating one Application

An Application opts in with `spec.source.plugin.name: clearance`. There is no `discover`: nothing is picked up by file
name, and the plugin has no `version`, so the name is exactly `clearance`.

With the agent's [annotation opt-in or gate rule](../gate/annotation-opt-in.md) you do not write the plugin source: the agent switches the
Application. Argo CD can apply the first version of a new Application before the switch, without a clearance. There are two ways to prevent that.

**Create it in the adoption form** (Beta, new in 0.81.0): the plugin source with `adopt: "true"` and the real sources, and without the app, the
environment and the cluster. It renders nothing until the agent has switched it, so automated sync can be on from the start. See
[A new application held from its first version](../gate/annotation-opt-in.md#a-new-application-held-from-its-first-version), and
[A new child](../gate/annotation-parent.md#a-new-child-in-the-adoption-form) for an app-of-apps or an ApplicationSet.

**Or create it with automated sync off**, which also works with an agent before 0.81.0:

1. Create it with no `automated` under `spec.syncPolicy`.
2. Wait until the agent's status for it starts with `switched`.
3. Turn automated sync on. For an Application that an ApplicationSet creates, do this in
   [its template](../gate/annotation-parent.md#a-new-child-keep-automated-sync-off-until-it-is-switched).

[A new Application](../gate/annotation-opt-in.md#a-new-application-keep-automated-sync-off-until-it-is-switched) has the command for step 2, and
says when the steps are not needed: in a namespace that is already protected, on a cluster whose binding denies.

### By hand

The plugin's source is the gitops repository (it holds the value files); the chart is the plugin's to fetch.

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: shop-prod
  namespace: argocd
spec:
  project: shop                        # its sourceRepos list the gitops repository
  destination: {server: https://kubernetes.default.svc, namespace: shop-prod}
  source:
    repoURL: https://git.example.test/shop/gitops.git
    targetRevision: main
    path: .
    plugin:
      name: clearance
      parameters:
        - {name: app, string: shop}
        - {name: env, string: prod}
        - {name: cluster, string: cluster-a}
        - {name: chartRepo, string: "https://git.example.test/platform/charts.git"}   # on CLEARANCE_CHART_REPOS
        - {name: chartRevision, string: v1.4.2}
        - {name: chartPath, string: charts/app}
        - {name: valueFiles, string: "cluster-a/base.yaml,cluster-a/prod/values.yaml"}
```

The release name is the Application's name and the namespace is the destination, as under Argo CD's own Helm. The
plugin is the Application's **only** generating source: a plugin source is handed only its own repository, so a
`ref:` source means nothing to it, and an object from any other source carries no stamp and is refused at admission.

To render what an Application already uses (Helm from a repository or a path, kustomize, a directory, several
sources) instead of one chart, pass the original sources as one JSON string:

```yaml
    plugin:
      name: clearance
      parameters:
        - {name: app, string: shop}
        - {name: env, string: prod}
        - {name: cluster, string: cluster-a}
        - name: sources
          string: '[{"repoURL":"https://git.example.test/platform/charts.git","path":"charts/app","targetRevision":"v1.4.2","helm":{"valueFiles":["$vals/cluster-a/prod/values.yaml"]}},{"repoURL":"https://git.example.test/shop/gitops.git","targetRevision":"main","ref":"vals"}]'
```

Every repository named there must be on `CLEARANCE_CHART_REPOS` (or be the Application's own source). Run
`clearance-cmp parity` ([gate.md](../gate/render-any-source.md#the-parity-suite)) on your Applications first; it says which ones render
identically to Argo CD's own repo-server.

### From an ApplicationSet

A plugin source replaces the Helm source, so a `templatePatch` swaps `spec.sources` for the gated environments only.
`templatePatch` renders as one document and is merged onto the generated Application; `sources` is replaced as a whole.
A generic pattern, where each generator element carries `appName`, `env`, `chartRepo` and so on, and an optional
`gate: true`:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata: {name: apps, namespace: argocd}
spec:
  goTemplate: true
  goTemplateOptions: ["missingkey=error"]
  generators:
    - git:
        repoURL: https://git.example.test/platform/tenants.git
        revision: main
        files: [{path: "tenants/*/*/identity.yaml"}]
  template:
    metadata: {name: "{{.appName}}-{{.env}}"}
    spec:
      project: "{{.appName}}"
      destination: {server: https://kubernetes.default.svc, namespace: "{{.appName}}-{{.env}}"}
      sources:                                   # what an ungated environment renders
        - repoURL: "{{.chartRepo}}"
          targetRevision: "{{.chartRevision}}"
          path: "{{.chartPath}}"
          helm: {valueFiles: ["$vals/{{.env}}/values.yaml"]}
        - {repoURL: "{{.gitopsRepoUrl}}", targetRevision: main, ref: vals}
  templatePatch: |
    {{- if and (hasKey . "gate") .gate }}
    spec:
      sources:
        - repoURL: "{{.gitopsRepoUrl}}"
          targetRevision: main
          path: .
          plugin:
            name: clearance
            parameters:
              - {name: app, string: "{{.appName}}"}
              - {name: env, string: "{{.env}}"}
              - {name: cluster, string: "cluster-a"}
              # Written by tenants, inside single quotes: a quote is doubled so it cannot end the string and add a parameter.
              - {name: chartRepo, string: '{{ .chartRepo | replace "'" "''" }}'}
              - {name: chartRevision, string: '{{ .chartRevision | replace "'" "''" }}'}
              - {name: chartPath, string: '{{ .chartPath | replace "'" "''" }}'}
              - {name: valueFiles, string: "{{.env}}/values.yaml"}
    {{- else }}
    {}
    {{- end }}
```

The `{}` on the else branch matters: it is the unambiguous no-op patch (a bare `spec:` parses to `spec: null`). Because the
chart parameters are built from values the tenant writes, `CLEARANCE_CHART_REPOS` (which no parameter can set) is what
stops a tenant naming an arbitrary repository.

## Turning it off again

Per Application: put back its original `source` or `sources` (the chart repository, path and value files it had before; for an
ApplicationSet, make that one environment stop matching the `templatePatch` condition, for example by setting the field
the condition reads to false in that environment's generator entry; deleting the `templatePatch` itself turns the plugin
off for every environment the ApplicationSet generates). Removing `plugin.name` alone does not do it: the source would
still point at the gitops repository with plugin parameters. The Application is then an ordinary Argo CD Application
again and the plugin is never called for it. **If the admission policy is enforcing, remove the Application's protection
first** ([gate.md](../gate/annotation-opt-in.md#annotation-opt-in-g-argo-10c-built)), or objects without a stamp are refused.

For the whole cluster: no Application may name `clearance`; then delete the `clearance-cmp` container, the `copy-argocd-tools` init
container, and the `cmp-tmp`, `argocd-tools` and `clearance-token` volumes from the repo-server (reverse the [sidecar's values](sidecar.md#the-sidecar)) and let it roll. The core keeps its records;
a verifier entry for the repo-server's account can be removed from `CLEARANCE_VERIFIERS` afterwards. Removing the
sidecar while an Application still names `clearance` leaves it with a `ComparisonError` (Argo CD cannot find the
plugin), never an un-gated sync.

## Verifying it works

1. `clearance-cmp doctor` in the sidecar: no `fail`.
2. Gate one low-risk Application and hard-refresh it. In Argo CD it has a normal diff. The sidecar's log
   (`kubectl -n argocd logs deploy/argocd-repo-server -c clearance-cmp`) has one summary line per render:

   ```text
   clearance: shop/prod rendered 14 objects, tree 3f9a1c0b27de, chart https://git.example.test/platform/charts.git@v1.4.2 (c7e846a91b0d), chart-cache=miss, netns=unavailable, fs-sandbox=on
   ```

   `chart-cache=` is `hit` (the chart came from the cache), `miss` (fetched, and kept) or `off`. `netns=` is `on`
   (renders are isolated), `unavailable` (`try` fell back: the kernel or seccomp profile refused) or `off`. `fs-sandbox=` is the
   same for the filesystem sandbox: `on` means no render step could read the token. An unchanged
   Application inside the pre-render cache's lifetime instead logs `... is unchanged ...: serving the cleared render <id>
   from the cache without a clone, helm or kustomize`; that is the cache working, not a skipped gate (the core is still
   asked once the tree cache's `CLEARANCE_CMP_CACHE_TTL` has passed).
3. The rendered objects carry `clearance.hangar.io/rendered`, `clearance.hangar.io/tree` and, once cleared,
   `clearance.hangar.io/grant` annotations: `argocd app manifests shop-prod | grep clearance.hangar.io`.
4. On the core, the change is registered (`proposer: system:argocd-cmp`, `pr: 0`). A tree nobody cleared **holds** for people:
   the sync waits at `PreSync: clearance awaiting approval`; clear it and the next render carries the grant.
5. Point a test Application's `chartRepo` at a repository that is **not** on `CLEARANCE_CHART_REPOS` and is not the Application's own source repository (that one counts as listed once a list is set): it must show a
   `ComparisonError` naming `CLEARANCE_CHART_REPOS`. That is the allow list refusing, working. (A tag that does not exist
   in a listed repository is a different failure, `fetch the chart at <tag>`, and does not test the allow list.)

## Upgrade and rollback

Read [CHANGELOG.md](https://github.com/jfillman/clearance/blob/main/CHANGELOG.md) from your running version to the new one, and every **"Upgrading from ..."**
bullet in it, before you roll out. Examples from 0.50 onward: 0.52.0 made `CLEARANCE_CHART_REPOS` required, refused helm
network dependencies and kustomize remote bases, and refused symlinks that leave the source; 0.52.1 fixed value files
being refused (skip 0.52.0); 0.52.2 refused kustomize build options outside an allow list; the release after it adds
`CLEARANCE_CMP_NETNS` and the `doctor` command. A release that adds a setting names it in its upgrade note.

The order is **settings before image**:

1. Run the new image's `doctor` with the settings you intend to use. The easiest way is a canary sidecar of the new image
   (below), which has the token and volumes already, then `kubectl exec` into it. A separate one-off pod must be given
   what the sidecar has: the **repo-server's own service account** (not another account: `core-auth` proves only that the
   core accepts the token, not that the account is in `CLEARANCE_VERIFIERS`, so a different account can pass the preflight
   while the real sidecar is then refused when it registers a change), the projected `clearance` token mounted at
   `CLEARANCE_TOKEN_FILE`, a writable `/tmp`, user 999 and the same environment. Fix every `fail`.
2. Change the sidecar's **environment** first when the notes say a setting is required: the old image ignores a setting it
   does not know, so settings added ahead of the image are harmless.
3. Then pin the new image (by digest), and let the repo-server roll. Coming from an image before 0.69.0 on OpenShift GitOps, also
   remove the init container you may have added for `argocd-cmp-server`: a new sidecar does not remove it
   ([how](sidecar.md#on-openshift-gitops)).
4. **Hard-refresh every gated Application once the new sidecar is ready.** Argo CD's manifest cache is keyed by the
   source and its parameters, not by the sidecar's image, so an Application keeps the previous image's render until the
   cache expires or it is refreshed ([gate.md](../gate/plugin.md#rolling-out-a-plugin-release)).
5. To try a release on one Application before the rest, run it as a second sidecar under the canary plugin name
   ([gate.md](../gate/plugin.md#rolling-out-a-plugin-release)): the image ships `config-canary/plugin.yaml` for it.

**The agent chart first, in every mode.** When a release changes the wait Jobs, upgrade the `clearance-argocd-agent` chart before the
plugin, and roll back in the opposite order. An agent chart that does not know a wait Job reports it as an exception, and its policy in
Deny refuses it, so an approved change does not sync.

**Rollback** is the reverse: re-pin the previous image digest, wait for the repo-server, hard-refresh the Applications.
The plugin keeps no database and a schema is not involved; the core is not changed by a sidecar rollback. A setting the
old image does not know is ignored. If you rolled the **settings** forward (a new required one), keeping them is harmless.

**The adoption form** (new in 0.81.0) needs the agent first, then the plugin image, then the templates that use it. With an older agent an
Application in that form applies nothing until the agent is upgraded. Adopted Applications are not affected by a rollback of the agent.

### Before you upgrade Argo CD

With [helm and kustomize from Argo CD](settings.md#helm-and-kustomize-from-argo-cd-optional), an upgrade of Argo CD also changes
the programs that the plugin renders with. A chart can then render to something else. For a gated Application that is a new
change: it is held for a clearance, or cleared by your policy, like any other. What runs stays as it is until then.

You can see it before the upgrade. `clearance-cmp parity` renders each Application with the programs of the **new** Argo CD
and compares the result with what the Argo CD that runs now has for it. It changes nothing in the cluster. With the programs of
the Argo CD that runs now it would show no difference. To answer, Argo CD runs the plugin for each gated Application, so a
commit that Clearance has not seen yet is registered as a change, as at Argo CD's next refresh.

You need a Linux machine with `docker`, `kubectl` and `jq`, that can reach the cluster and the repositories. The current
namespace of your kubeconfig must be Argo CD's, and you must be an administrator of that namespace: `argocd --core` reads
Argo CD's own Secrets with your kubeconfig. Work in an empty directory. First name the versions:

```shell
export RUNS=v3.5.13               # the Argo CD that runs now
export NEW=v3.6.7                 # the Argo CD you want to upgrade to
export PLUGIN='ghcr.io/jfillman/clearance-cmp@sha256:<digest>'   # the image of your sidecar
export NAMESPACE=argocd           # Argo CD's namespace
export DOMAIN=clearancehq.dev     # the sidecar's CLEARANCE_PRODUCT_DOMAIN
```

Then take the programs out of the images, ask Argo CD for what it has now, and compare:

```shell
mkdir new argo
runs=$(docker create "quay.io/argoproj/argocd:$RUNS")
next=$(docker create "quay.io/argoproj/argocd:$NEW")
plugin=$(docker create "$PLUGIN" none)
docker cp "$runs:/usr/local/bin/argocd" argocd
docker cp "$next:/usr/local/bin/helm" new/helm
docker cp "$next:/usr/local/bin/kustomize" new/kustomize
docker cp "$plugin:/usr/local/bin/clearance-cmp" clearance-cmp
docker rm "$runs" "$next" "$plugin"

# The gated Applications, each with its original sources in place of the plugin.
kubectl -n "$NAMESPACE" get applications.argoproj.io -o json | jq '.items |= [.[]
  | select(.spec.source.plugin.name | IN("clearance", "clearance-canary"))
  | (.spec.source.plugin.parameters // [] | map(select(.name == "sources"))) as $sources
  | select($sources != [])
  | .revision = .spec.source.targetRevision
  | .spec.sources = ($sources[0].string | fromjson) | del(.spec.source)]' > apps.json

# What Argo CD has for each of them now, without the plugin's stamps.
jq -r '.items[] | "\(.metadata.name) \(.revision)"' apps.json | while read -r app revision; do
  if ./argocd --core app manifests "$app" --source git --revision "$revision" < /dev/null > manifests.tmp; then
    sed -E "/^    $DOMAIN\/(rendered|tree|grant|release): /d" manifests.tmp > "argo/$app.yaml"
  else
    echo "$app: Argo CD has no manifests"
  fi
done
./argocd --core cluster get https://kubernetes.default.svc -o json > cluster.json

CLEARANCE_CMP_TOOLS_DIR="$PWD/new" ./clearance-cmp parity --apps apps.json --argo-dir argo --cluster-info cluster.json
```

The last command prints the versions it used and a line for each Application that is not identical. `differs` names the first
objects that change, so you can plan the clearance:

```text
8 Applications: identical 7, differs 1, unsupported 0, not-comparable 0, error 0; 8 objects hash-identical
tools: helm v4.3.3+gcd79a89; kustomize v5.8.3; git git version 2.49.1
differs /shop-prod: ConfigMap/shop-prod-config differs at /data/text
```

- An Application with a **held** change also differs by its wait Job. Clear the change first, or leave that line aside.
- Not covered: an Application that uses the chart parameters (`chartRepo`) and not `sources`; one whose destination is another
  cluster than Argo CD's own is rendered for this cluster's Kubernetes version; and Argo CD's resource tracking must be by
  annotation, which is its default. Private repositories are read with your own git credentials.
- If `argocd-cm` sets `kustomize.buildOptions`, add `--kustomize-build-options` with the same text.
- An Application that is **not gated yet** is compared with Argo CD's own render by the command of
  [the parity suite](../gate/render-any-source.md#the-parity-suite), with the same `CLEARANCE_CMP_TOOLS_DIR`.

**The upgrade itself.** With the official chart and with the kustomization of this guide, the programs follow the Argo CD image, so
there is nothing to change. With the Argo CD Operator, change the image of `copy-argocd-tools` in the same edit as the version of
Argo CD. Afterwards:

1. Run `doctor` in the sidecar. `tools-dir` is `ok` when the programs are those of the Argo CD that runs, patch version included.
2. **Hard-refresh every gated Application.** Argo CD keeps rendered manifests for 24 hours by default, and that cache knows
   neither the setting nor the programs. Until the refresh an Application can show the old render, and the change comes later, at
   a time you did not choose.

## What the plugin does not do

From [gate.md](../gate/plugin.md#the-argo-cd-plugin-and-the-presync-wait-g-argo-4-and-g-argo-5-built) and "Rendering any source":

- **It is not a control by itself.** It renders, hashes, registers and stamps. Refusal of an unstamped or ungranted object
  is the admission policy's; the wait Jobs are not a control ([what does not wait](../gate/second-wait-job.md#what-still-does-not-wait)).
- **No private chart repository and no credentials.** The sidecar holds no git or registry credential
  (`helm.passCredentials` is accepted and ignored). A private chart repository, or a registry that needs
  `helm registry login`, is not supported: the fetch fails and the error says so.
- **OCI charts** are rendered only in generic mode (`sources`), listed as `oci://host/path`. The chart-parameter mode
  fetches a git repository.
- **No network after the fetch.** Helm network dependencies and kustomize remote bases are refused: vendor them under
  `charts/` (generic mode alone also accepts a `file://` dependency inside the source).
- **No version ranges.** A chart version or git revision must be exact (no `1.*`, `^1.2`, `tagPrefix`).
- Not built: `.argocd-source.yaml`, kustomize `patches`, jsonnet, git submodules, a `plugin:` source (another plugin),
  Applications with no destination namespace, and a remote value-file URL.
- **A chart that is not deterministic** (a clock or random value in its output) renders a new tree on every refresh and so
  holds every time; a chart that renders `annotations:` with no value (`null`) cannot be enforced reliably yet.
- **Argo CD's manifest cache does not see the sidecar image or the original chart repository.** Hard-refresh after an upgrade
  (above), and expect a change in a chart repository's branch to wait for a refresh.
- **The token is hidden from render steps only where the kernel has Landlock** (`fs-sandbox=on`); elsewhere the default
  renders without the sandbox, and says so.
- Loopback in the pod is closed to renders only where the kernel allows the namespace; `git` and `helm pull` stay outside
  it, and the plugin's own fetch is as wide as the repository you listed. See [gate.md](../gate/plugin-settings.md#parameters-and-settings).
