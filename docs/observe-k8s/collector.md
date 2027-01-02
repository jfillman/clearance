---
summary: "The Kubernetes audit collector takes the API server's audit webhook and reports who changed what to the evidence chain."
brief: >-
  The collector watches what is written to a cluster, whoever wrote it, and tells the evidence chain who did it
  and the diff. This page covers what it does, its guardrails, the health check, gaps and the watch cache, metrics
  and alerts, managed clusters (fixture-tested only), the audit policy, what a deployment has to give it, and
  limits. Built, and run on one lab cluster.
audience: [operate]
depth: 3
component: observe
ids: [O-3]
---

# The Kubernetes audit collector: what it does and how to run it


Status: **Built, and run on one lab cluster** with its own API server (2026-11-11): a change by hand was recorded with its diff, a write to a Secret
without its value, and a collector that was stopped was reported as blind. The readers for managed clusters are tested with fixtures only. Code, image,
chart and the audit-policy template are in this repository (`providers/observe-k8s`, `charts/clearance-observe-k8s`). [observe-k8s-runbook.md](../observe-k8s-runbook.md) is what the operator does to the API server.

The collector watches what is written to a Kubernetes cluster, whoever wrote it, and tells the evidence chain. The
Argo CD agent ([gate.md](../gate/argo-agent.md#the-argo-cd-agent-g-argo-3-built)) sees what is *there*; the collector sees *who did it, and the diff*.
It is an observed provider ([provider-protocol.md](../provider-protocol/protocol.md#the-observed-role)): it posts `observation`,
`assessment`, `resolution` and `observation.health` records, and everything it sees is `observed-not-attributed` until
[the pipeline](../observe-pipeline.md) says otherwise.

## What it does

- **Takes the API server's audit webhook** in batches and acknowledges a batch only after it is on a volume
  (an fsynced append-only log). A collector crash, restart or core outage loses nothing the API server was told arrived.
- **Normalizes and attributes** each write through the observation pipeline: cleared (grant annotation and a matching rendered
  hash), out-of-band (hash differs; a person; impersonation; `kubectl`; an unknown service account; Argo CD with no
  grant), break-glass, attempted-refused (a security refusal: a 401, a 403 or an admission denial; not a controller's 409, 404 or 422),
  observed-not-attributed (a federated
  identity with no `task_id`). The orders are the pipeline's; this package supplies the events and the lookups.
- **Keeps the object as it stood before** each change in a watch cache (an audit event carries only the new state), so an
  exception has a diff.
- **Finds what the audit feed missed.** A change to desired state on the watch stream with no audit event within a grace
  period becomes an observation with an `audit-gap` assessment and degrades the feed.
- **Says what it can vouch for.** A health record every minute: the heartbeat, the live policy, Secrets at Metadata, the
  queue, the watches, the gaps, the lookups. A collector that stops is `blind`, not clean.
- **Reads managed clusters** (EKS, GKE, AKS) through the same normalizer. Fixture-tested only; see below.

## The guardrails

- **No Secret body ever leaves the API server's wire into a record, a queue file or a log.** Four layers, any one of
  which is enough:
  1. The shipped audit policy records Secrets at `Metadata` at most, first in the policy so no later rule can widen it
     (`internal/providers/observe-k8s/auditpolicy`). A **build-failing test** (`TestShippedPolicyNeverRecordsASecretBody`) probes
     every verb, namespace, user and group the policy names, and `observe-k8s policy check` runs the same probe on any
     policy file. `Render` refuses to emit a policy that fails it.
  2. The receiver cuts `requestObject` and `responseObject` from any event about a Secret (or a service-account token, or
     whose body is a Secret) **before the queue write**, marks the event, and the health record says the live policy is
     wrong (`secrets-metadata-only`).
  3. The pipeline never reads a Secret into its event, hashes or diffs it (`TestSecretBodiesNeverLeaveNormalize`), and the
     observation says `source.level: Metadata` with no `state_change`, which the core enforces
     ([evidence.md](../evidence.md)).
  4. The collector's service account has **no `get`, `list` or `watch` on Secrets** (a metadata-only read still needs
     `get`, which returns the values, so none is used). The chart's render test fails if any rule grants one; the single
     rule on Secrets is a `patch` of one named, empty canary.
- **"With the key named" is not possible, and the records do not pretend.** A `Metadata` event carries the Secret's
  namespace and name, not its data keys, and keys cannot be read without reading values. A Secret change appears with its
  **namespace and Secret name**, the actor, the verb and the time. No key names are invented.
- **Only the API server may post.** Mutual TLS: a client certificate that chains to the configured CA *and* names an
  allowed identity (`--allowed-client`; the receiver does not start without one). A handler reached without a verified
  certificate answers 401.
- **Never acknowledged and lost.** A batch the queue cannot hold (full disk, the size cap) is answered 503 and the API
  server retries; it is never dropped to make room.
- **The collector writes nothing but its own heartbeat.** One ConfigMap and one empty Secret, by name, `patch` only.
- **A blind collector is never a clean one.** Health is a record with an interval; the core, not the collector, marks a
  window blind when the next record is overdue.

## The health check, and what a pod cannot read

The API server's flags and policy file and its webhook kubeconfig are files on the control-plane node. A pod cannot read
them. The collector does the strongest check it can:

| Check | What it shows | How |
|---|---|---|
| `webhook-delivering` | the audit path works end to end | it **patches a heartbeat ConfigMap** every 30 s and the write must come back through the webhook, newer than any operation on monitoring |
| `audit-policy-live` | the live policy records writes | the heartbeat's own audit event: it exists and says which level it was recorded at |
| `secrets-metadata-only` | the live policy's Secret rule | no Secret event arrived above Metadata (the receiver cut and marked it), and a **canary Secret** the collector patches (and cannot read) comes back at Metadata with no body |
| `audit-policy-mirror` | the policy the operator keeps in `kube-system/audit-policy` is sound | read by name and held to the Secret rule. It is a **mirror**: it says nothing about the file on the node, and changing it is itself an operation on monitoring |
| `queue-draining`, `records-posting`, `lookups-fresh` | the collector's own work | queue age, core errors, grant and break-glass snapshot age (with `grants.enabled: false`, break-glass only: "no gate on this cluster") |
| `argo-applications-synced` | platform GitOps writes can be attributed | every Application watch has listed once; present only when `rules.platformGitops` names an instance |
| `watch-current`, `audit-gap` | the watch cache is current; the audit feed missed nothing | list/watch loops, and the gap tracker. `audit-gap` also fails while a gap could not be recorded; it is tried again each health interval |

**The gap, named:** the live policy is not read. A policy that is wrong *only* for something the heartbeat and canary do
not exercise (say, ConfigMaps in one namespace dropped) cannot be seen this way; the `audit-gap` check catches the
watched kinds, and the mirror is only as good as the operator's discipline. Without a heartbeat object (`--heartbeat-configmap`
empty) the check falls back to "a batch arrived recently", names itself that, and a quiet cluster looks like a dead webhook.

A healthy record also clears the flip the pipeline makes after an operation on monitoring (`Pipeline.Healthy`); the
heartbeat must have come back *after* the operation, or the feed stays blind.

## Gaps and the watch cache

The collector lists and watches the configured kinds (never Secrets): namespaced kinds in the protected namespaces and the
Argo CD namespace, cluster-scoped ones (RBAC, admission configuration) once. **CustomResourceDefinitions are not
watched by default**: the cache keeps whole objects, and a cluster with hundreds of CRDs is tens of MB of JSON (a rehearsal
on a cluster with about 470 CRDs, was OOMKilled at the 256Mi limit). `CustomResourceDefinition` stays in `rules.governedKinds`, so a CRD
write is still observed through its audit event; it just has no before-object (no diff) and no watch-based audit-gap
detection. A deployment that wants them back adds the resource to `watch.resources` and raises the memory limit. The cache keeps the last four versions
of each object: with the `resourceVersion` of the audit event's response object the object before is exact; without one
(a Metadata event) it is the second newest if the newest was seen at about the event's time. A watch change to *desired
state* (canonical hash differs; a status write does not count) waits for an audit event for the same object (by
`resourceVersion`, else within 30 s), in either order. A **finalized delete** (the `DELETED` object carries
`deletionTimestamp`: a write removed the last finalizer of an object already marked for deletion, as the garbage collector
does to end a foreground deletion, and the API server then removed it) is matched within 30 s by time alone: its
`resourceVersion` is the deletion's, and the audit event of the write that ended it carries the version that write left.
Matched by version, every foreground deletion (an Argo CD hook's delete policy, for one) was an audit gap. Only an
update or patch matches it, whose response object (when the event has one) still carries `deletionTimestamp`, from at
most 30 s before the deletion to 2 s after it, and not from after a create of the same name; a create, or a later write
to an object recreated under the same name (even a Metadata one inside the 2 s), is left for its own watch change. An exact `resourceVersion` match is tried before a time match. A `dryRun=All` write (in
the query, or in a DELETE's `DeleteOptions` body) persisted nothing and accounts for no watch change. Past `--gap-grace` (3 min) plus the age of the oldest event still in
the queue it is an **audit gap**: an observation (source level `watch`, actor `unknown (no audit event)`, before and after)
and a not-attributed `audit-gap` assessment, and the feed is degraded for 15 minutes (the core writes the
`observation.audit-gap` record when a health record goes from healthy to degraded). A change while the collector was
restarting is not seen on the stream; the reconciler is the backstop for that.

## Metrics

With `--metrics-listen` (`CLEARANCE_OBSERVE_METRICS_LISTEN`, chart `metricsListen`) set to a `host:port`, the collector serves
`/metrics` in the Prometheus text format on its own plain HTTP listener, and nothing else there. **Unset (the default): no
listener.** A value that is not `host:port`, or a port in use, stops the collector at start.

**The listener is unauthenticated, and the `actor` label names service accounts and people**, so the network is the control:
set it to `:PORT` only together with a NetworkPolicy that names who may scrape (chart `networkPolicy.enabled` and
`networkPolicy.metricsFrom`; with no `metricsFrom` the policy blocks the port). The chart declares the container port as
`metrics`; point your Prometheus at the pod.

The names and label names are a contract (Beta, [consumers.md](../consumers.md)). Counters start at 0 with the process.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `clearance_observe_events_received_total` | counter | | Audit events taken in: written to the durable queue, from the webhook or a managed cluster's export. The collector's own heartbeat writes are among them. |
| `clearance_observe_events_filtered_total` | counter | `rule`: the noise rule's name in the rule set, or `monitoring-exempt:<name>` for a named monitoring exemption | Events dropped as noise, counted when their batch is committed. A rule appears with its first event. The same counts are in the health record's `noise-filtered` check, which is durable; these restart with the process. |
| `clearance_observe_exceptions_total` | counter | `exception`: `out-of-band`, `attempted-refused`, `monitoring-protection`, `drift` or `break-glass`. `kind`: the object's kind. `actor`: who wrote it, as the API server names them | Exceptions, counted when the pipeline closes them (every 20 minutes, and at shutdown), so one change of many events, or an apply and its revert, counts once. An exception over several kinds counts under its most severe event's. A change with no audit event (an audit gap) has no actor and is not counted here. |
| `clearance_observe_undetailed_writes_total` | counter | `object_namespace`: the namespace written to, each name in `--detail-namespaces` (the protected namespaces and the Argo CD namespace) and no other; there from the start at 0. It is not called `namespace` because a PodMonitor or ServiceMonitor adds that label for the collector's own pod, and Prometheus would rename this one to `exported_namespace` | Writes the audit policy recorded without their content (below `Request`), so [the policy](#the-audit-policy) misses the namespace. Counted when their batch is committed, noise included. Not counted: a subresource write (status, scale), a Secret, a kind the shipped policy drops (core `events` and `endpoints`, everything in `events.k8s.io`, `endpointslices` in `discovery.k8s.io`, `leases` in `coordination.k8s.io`), a refused or dry-run write, and a write the pipeline counts as out of scope. The event's own `level` decides. A GKE log entry has none, so it is judged by whether it has a body, and a delete there is not counted. No series without `--detail-namespaces`. |
| `clearance_observe_audit_detail_missing` | gauge | `object_namespace`, as above | 1 while the policy mirror (`--policy-configmap`, chart `auditPolicyMirror`) misses the namespace, or a write counted by the row above arrived in the last hour; else 0. After the policy is fixed it stays 1 for up to an hour after the last such write. The mirror is read at start and every health interval (1 minute), and a read that fails keeps its last answer. **A 0 does not always mean the policy is right:** with no mirror configured, and until the mirror has been read once since the start (the log says so), the gauge follows only the writes that arrive. No series without `--detail-namespaces`. |
| `clearance_observe_records_shortened_total` | counter | | Records the core refused (400 or 413) and took in [a shorter form](design.md#refused-record). The log has the core's answer for each. |
| `clearance_observe_shared_audit_ids_total` | counter | | Writes whose audit id was on another event among the last 10000 audit ids: a client chose the id, or an aggregated API server reported the same request. Each is observed. |
| `clearance_observe_queue_bytes` | gauge | | The durable queue's size on disk. It includes handled events until their segment (16 MiB) is full, so up to 16 MiB with nothing waiting is normal. |
| `clearance_observe_queue_oldest_seconds` | gauge | | The age of the oldest event not yet handled, 0 when there is none. It grows while the core cannot be reached. |

**`kind` and `actor` are capped.** The first `metrics.labelLimit` (default 20, `--metrics-label-limit`) distinct values of each
since the start get their own series; later ones count under `other`. A restart starts the choice again.

[The runbook](../observe-k8s-runbook.md#8-which-actor-is-noisy-and-the-rule-to-write) uses them to find a noisy actor.

### Exception surge

Chart `alerts.enabled` (default `false`) renders a `PodMonitor` (Beta) that scrapes the collector's own pods: port `metrics`,
every 30 seconds, with the pod's `app.kubernetes.io/instance` as a target label. It needs the Prometheus Operator's CRDs and
`metricsListen` (`alerts.enabled` without it fails the render). **If you already have a monitor for the collector, remove it
when you turn this on, or each sample is counted twice.** With `networkPolicy.enabled` and no `networkPolicy.metricsFrom` the
policy blocks the scrape (the render does not fail; the chart's NOTES say so): name your Prometheus in `metricsFrom`.
`alerts.labels` go on the `PodMonitor` and the rule (the operator's selectors).

**`ClearanceObserveExceptionSurge`** (warning, Beta) is a `PrometheusRule` the chart adds with `alerts.exceptionSurge.enabled`
(default `false`; it needs `alerts.enabled`, and the chart refuses otherwise). For one actor and exception type (`clearance_observe_exceptions_total`
summed over pods and kinds), it fires when the last hour has for 30 minutes been above
`alerts.exceptionSurge.factor` (default 10, above 0 and at most 100) times that series' hourly average of the last 7 days and
above `alerts.exceptionSurge.minPerHour` (default 50). The summary names the actor; the description has the query for what else
it writes and points to [the runbook](../observe-k8s-runbook.md#8-which-actor-is-noisy-and-the-rule-to-write). The rule selects the series of
this release (its namespace and `app_kubernetes_io_instance`), and the alert carries those two labels, so two collectors stay apart.

- **A new actor has no history**, so its average is low and at first only `minPerHour` holds it back: an actor that starts writing
  more than that an hour fires, which is the point for a controller nobody has seen. Its own writes then raise the average: at a
  steady rate the alert ends after 168 / `factor` hours (about 17 at the default 10). The same holds for any series with less than
  7 days of metrics or Prometheus retention.
- **Restarts do not reset the history of a name.** The sum is over pods and `increase()` takes a counter reset into account, so
  replicas and a restarted pod count together. The collector's counters start with the process and the first
  `metrics.labelLimit` actors seen get their own series: after a restart a different actor can be the one under `other`, and an
  actor that was named can count there until the next restart, so a surge by `other` is every actor past the limit.
- **It clears by itself if the surge goes on**: the surge is part of the 7 days it is compared with.
- Exceptions are counted every 20 minutes, so a rise shows in steps of that size.

### Audit detail

**`ClearanceObserveAuditDetailMissing`** (warning, Beta) is added to the same `PrometheusRule` with `alerts.auditDetail.enabled`
(default `false`; it needs `alerts.enabled`, not the surge alert). It fires when `clearance_observe_audit_detail_missing` has been 1
for a namespace for 15 minutes: the API server's audit policy records who writes there and when, and not what changed
([The audit policy](#the-audit-policy)). The summary names the namespace. A replaced collector pod neither resolves it nor starts
the 15 minutes again, if the new pod is scraped within 5 minutes. Like the surge it reads only this release's series.

- **What to do.** Render the policy with the namespace in it and replace it on the API server and in the mirror
  ([runbook](../observe-k8s-runbook.md#7-changing-the-policy-later)). It can stay for up to an hour after the last such write.
- **Set `auditPolicyMirror`** and a missing namespace is found before anyone writes there. Without it the alert needs a write.
- **If the mirror cannot be read at a restart**, a gap known only from the mirror shows 0 until the next good read, so a firing alert
  can clear and come back. The log says that the mirror has not answered.
- **The log says it too**, with no metrics at all: one warning per namespace when the gap opens (why, and the command to render the
  policy), again after a restart if it is still open, and one line when it is over.
- The health record does not change: the writes were seen, so the feed is neither degraded nor blind.

## Managed clusters (fixture-tested only)

`internal/providers/observe-k8s/readers`: EKS (CloudWatch Logs, the `kube-apiserver-audit` stream, the message is the audit event),
GKE (Cloud Logging `k8s.io` entries, mapped to the audit event shape: principal, verb from the method, object from
`resourceName`, gRPC status to HTTP code, request and response bodies) and AKS (the `kube-audit` or `kube-audit-admin`
diagnostic category, `properties.log`). Each declares its latency (EKS and GKE 2 min, AKS 5 min; measure your own) and the
gap detector waits for it. They run through the **same** sanitizer, queue, pipeline and records (a managed cluster's own
policy is not ours to set, so the body cut is the only guard), with their own `source.name` and health.

**Not built, not verified:** no managed cluster is live, and the package has no cloud SDK. The parsers, the poll loop
(cursor moves only after the append) and a **file transport** are tested against recorded fixtures
(`readers/testdata`); `observe-k8s run --reader eks --reader-file export.jsonl` reads a JSON-lines export a log shipper
appends to. The CloudWatch `FilterLogEvents`, Logging `entries.list` and Event Hub or Log Analytics fetches are the
`Fetcher` each deployment supplies. `observe-k8s normalize --source gke export.jsonl | clearance observe replay -` shows
what a source's recorded entries become.

## The audit policy

`observe-k8s policy render --namespaces shop,payments,argocd` writes it (the template, `internal/providers/observe-k8s/auditpolicy/audit-policy.yaml.tmpl`,
is the documentation). First match wins:

1. Secrets and `serviceaccounts/token` at `Metadata` (reads of Secrets dropped); token and access reviews dropped.
2. **Dropped:** every read; the control-plane loops (scheduler, `system:apiserver`, kube-proxy, the endpoint
   controllers, the `system:nodes` group); events, endpoints, endpoint slices, leases; health and discovery URLs.
3. Status writes at `Metadata`.
4. **With bodies (`RequestResponse`):** writes (create, update, patch, delete, deletecollection) in the
   namespaces it was rendered with (`--namespaces`), and to cluster-scoped governed kinds: RBAC (cluster roles and bindings), admission configuration, CRDs,
   Argo CD applications, namespaces.
5. Every other write at `Metadata`; everything else dropped.

**Render it with the protected namespaces and the Argo CD namespace**, and any other namespace that holds Argo CD Applications.

A namespace the policy leaves out is recorded at `Metadata`: who wrote, when and to which object is known, and what changed
is not. The observation has no after-state, and a rule that reads the object (a label, an annotation such as the grant's, an
owner reference) may have nothing to read, so a routine controller can be reported as out-of-band. That is how the other
governed namespaces, `rules.extraGovernedNamespaces` (default `kube-system`), are recorded unless you render them too.
Rendering them is your choice: it gives their writes a before and after, and it costs audit volume (`kube-system` is busy).

The collector counts what arrives without its content in the protected namespaces and the Argo CD namespace
(`--detail-namespaces`, `CLEARANCE_OBSERVE_DETAIL_NAMESPACES`, set by the chart; empty: nothing is judged) as
`clearance_observe_undetailed_writes_total` ([Metrics](#metrics)). The list holds exact names: an entry with a glob character is
skipped, and the collector logs that at start. `clearance_observe_audit_detail_missing` is 1 for a namespace with such a gap, and an
optional alert reads it ([Audit detail](#audit-detail)).

So **adding a protected namespace is two steps**: the chart's values, and the API server's audit policy (render it again with
the whole list, and replace the file on every control-plane node and the mirror,
[runbook](../observe-k8s-runbook.md#7-changing-the-policy-later)). Forget the second and the gauge goes to 1, at once with a mirror and
at the first write without one, and the alert, if it is on, fires after 15 minutes. To hold a policy file to the list, in CI for example:

```sh
observe-k8s policy check --namespaces shop,payments,argocd audit-policy.yaml
```

It exits non-zero and prints each namespace whose writes are not recorded at `Request` or `RequestResponse`. It tries a
create, an update and a patch of a Deployment and of a custom resource, by a service account; a policy that drops only some
other kind, or one user, passes. It takes names, not patterns. Put the flag before the file.

## Defaults that left the chart (a behaviour change for upgraders) {#defaults-that-left-the-chart-os-10-a-behaviour-change-for-upgraders}

The chart's defaults are the product's, not any one platform's (the boundary test, `internal/boundary`, fails when a chart's
`values.yaml` or the embedded default rules name another platform). What used to be a default and is now a value:

| was a default | now |
|---|---|
| rule set name `observe-hangar`, version `2026.11.7` | `observe-default`, `2026.12.1`; set `rules.name` and `rules.version` to keep the old ones |
| `rules.argoControllerSubject` (`system:serviceaccount:argocd:argocd-application-controller`) and `argocd.namespace` (`argocd`) | `argocd.applicationControllerServiceAccount`, `<namespace>/<name>`, default `argocd/argocd-application-controller`; `argocd.namespace` is empty (the controller's namespace). `rules.argoControllerSubject` is deprecated and read until the next major version of the chart, and at least until the date in [deprecations.md](../deprecations.md) ([upgrade.md](../upgrade/settings-and-names.md#chart-value-renames)): still read, wins, and the install notes warn |
| the Crossplane service account, and `RolloutWatch` as a composite kind | `rules.crossplaneSubject: ""` and `rules.crossplaneCompositeKinds: []`: no Crossplane rule until set |
| the `prometheus-operator-kubelet-service` and `calico-cni-pod-status` noise rules | not rendered; add them under `rules.extraNoise` (a rule's text with `# after: <rule>` keeps its place, so the render is unchanged) |
| `grantAPI` and `rules.annotations` fixed to the legacy names | `grantAPI` is empty (0.75.0): the collector reads `productDomain`'s group at `v1`, at `grantAPI`'s version when that is set; `productDomain` is required unless `grantAPI` names a group of the install's own. `rules.annotations.*` default to empty and follow `productDomain` (with no `productDomain`, the group of a custom `grantAPI`, so set the three explicitly to keep other stamps). To keep the legacy annotation names, set `productDomain` to the legacy domain by name; an empty `grantAPI` no longer keeps them. A name set explicitly is used as written |

A deployment that relied on the old defaults sets them in its values; `internal/tools/charttest/testdata/observe-k8s-previous-defaults-values.yaml`
is that set (the CI example: replace its `calico-cni-pod-status` namespace list with your own `protectedNamespaces`, Applications namespace and `rules.extraGovernedNamespaces`), and a chart test renders the old chart's output from it byte for byte. An upgrader whose `rules.argoControllerSubject` names a controller outside `argocd`, with Applications in `argocd`, sets `argocd.namespace: argocd`.

## What the deployment has to give it

From `charts/clearance-observe-k8s` (the values are documented in the chart's `values.yaml`):

- `grants.enabled` (default true): **false on a cluster with no gate**, or `lookups-fresh` fails on the missing
  `ClearanceGrant` CRD.
- `cluster` (must equal the Argo CD agent's cluster name), `coreURL` (+ `hostAliases` where the core is reached through
  another cluster's ingress), `protectedNamespaces`, and `argocd.applicationControllerServiceAccount`
  (`<namespace>/<name>`, default upstream Argo CD's: its application controller; the Argo CD agent chart's admission policy reads the same value).
  `argocd.namespace` is only for Applications that live outside the controller's namespace.
- **Provider registration in the core** (`CLEARANCE_PROVIDERS`): `observe-k8s` with `kinds` `observation`, `assessment`,
  `resolution`, `observation.health`; the collector's service account (`<ns>/clearance-observe-k8s`) in
  `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS`. Its identity is the projected token, audience `clearance`; no secret.
- **A PersistentVolumeClaim** (5Gi default, ReadWriteOnce, `helm.sh/resource-policy: keep`); one replica, `Recreate`.
- **RBAC:** a ClusterRole (list on `clearancegrants` when `grants.enabled`; list and watch on the cluster-scoped watched kinds), a Role and
  RoleBinding per protected namespace and the Argo CD namespace (list and watch on the namespaced watched kinds), a Role
  on the heartbeat ConfigMap and the canary Secret (`patch` by name), and, if `auditPolicyMirror` is set, `get` on that one
  ConfigMap. **No `get`, `list` or `watch` on Secrets anywhere.**
- **NetworkPolicy:** ingress on 8443 and 8080 from the control-plane CIDRs only (and on the metrics port from
  `networkPolicy.metricsFrom`, when both are set); egress to DNS, the API server and the
  core. A core in the same cluster is reached by its pod addresses and container ports, never its Service ClusterIP: use
  `networkPolicy.clearancePeers` or the pod CIDR ([install.md](../install/values-workloads.md#the-other-charts-egress-to-the-core)).
- **A TLS Secret** (`webhook.tls.existingSecret`: `tls.crt`, `tls.key`, `ca.crt`) the owner creates; the chart creates no key. The
  server certificate needs the Service's IP as an IP SAN.
- **A Service** with a pinned `clusterIP` (the API server runs on the host network and cannot resolve cluster DNS) or a
  NodePort.
- **The API server's flags**: not rendered by the chart, applied by the owner on the control-plane node:
  [the runbook](../observe-k8s-runbook.md).

## Limits

- The collector sees what the API server audits, under the policy it is given: a write dropped by the policy is invisible
  to the webhook, and visible only as an audit gap if it changes watched desired state.
- Secrets are not watched, so a Secret write with no audit event has no backstop.
- Break-glass and grants are read as of the last refresh; an event delayed past a window's close, or past a grant's
  expiry, is attributed as of now.
- The revert window (`correlate.revert_window`, 1h by event time) bounds how far apart an apply and its revert may be and still
  fold into one exception. The pipeline remembers an unreverted change across flushes for that window, so the revert may be in a
  later flush (a restart in between loses the memory, and a revert is then its own exception).
