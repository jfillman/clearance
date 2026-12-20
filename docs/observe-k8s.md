---
summary: "The Kubernetes audit collector takes the API server's audit webhook, sees who changed what, and reports to the evidence chain. Built, not yet rolled out."
brief: >-
  The collector watches what is written to a Kubernetes cluster, whoever wrote it, and tells the evidence chain;
  it sees who did it and the diff, where the Argo CD agent sees what is there. It takes the API server's audit
  webhook in batches, acknowledging a batch only after it is on a volume, and posts observation, assessment,
  resolution and observation.health records. Everything it sees is observed-not-attributed until the pipeline
  says otherwise. The page covers guardrails, design choices, the health check, gaps and the watch cache,
  metrics, managed clusters, OpenShift through the log forwarder, the audit policy, deployment needs and limits.
  It is built but nothing runs on a cluster yet.
audience: [operate]
depth: 3
component: observe
ids: [O-3]
---

# The Kubernetes audit collector

Status: **Built, not yet rolled out.** Code, image, chart and the audit-policy template are in this repository
(`providers/observe-k8s`, `charts/clearance-observe-k8s`); nothing runs on a cluster yet, and no API server has an audit flag set for it. [observe-k8s-runbook.md](observe-k8s-runbook.md) is what the operator does to the API server.

The collector watches what is written to a Kubernetes cluster, whoever wrote it, and tells the evidence chain. The
Argo CD agent ([gate.md](gate/argo-agent.md#the-argo-cd-agent-g-argo-3-built)) sees what is *there*; the collector sees *who did it, and the diff*.
It is an observed provider ([provider-protocol.md](provider-protocol.md#the-observed-role)): it posts `observation`,
`assessment`, `resolution` and `observation.health` records, and everything it sees is `observed-not-attributed` until
[the pipeline](observe-pipeline.md) says otherwise.

## What it does

- **Takes the API server's audit webhook** in batches and acknowledges a batch only after it is on a volume
  (an fsynced append-only log). A collector crash, restart or core outage loses nothing the API server was told arrived.
- **Normalizes and attributes** each write through the O-2 pipeline: cleared (grant annotation and a matching rendered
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
     ([evidence.md](evidence.md)).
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

## Design choices

**The durable queue is an embedded append-only log on a PersistentVolume, not a broker** (`queue`). Frames carry a
length, a CRC-32C and the append time; a torn tail from a crash is cut off on open (the API server never got its 200 for
it, so it sends it again); segments roll at 16 MiB and are deleted once handled. `Append` fsyncs before it returns, and
the receiver answers after `Append`. The processor reads with `Next` and moves the cursor with `Commit`, which also
stores the processor's counters in the same atomic write, so a batch is counted once however many times it is retried.
Delivery is at least once; the core de-duplicates observations on `source.event_id` (the audit id). A broker would be
another thing to run, secure and back up for one writer and one reader.

**What is and is not durable.** From the 200 on, it is durable. Before it, the API server's own buffer
(`--audit-webhook-batch-buffer-size`, default 10000 events) is the cushion for a collector that is down; a longer outage
drops events *at the API server*. That is not hidden: the heartbeat stops coming back, the feed goes `blind` and the core
writes an audit gap, so the window is reported blind and never clean. Raise the buffer, and keep the API server's local
audit log on as a second sink if a longer outage matters ([the runbook](observe-k8s-runbook.md)).

**The API server is authenticated by mutual TLS**, with its own client CA and a name allowlist; it needs a certificate
from a CA that is not the cluster's. The kubeconfig it needs is in the runbook.

**A cluster with no gate (`grants.enabled: false`, since 0.41.1).** A cluster that runs the collector and no Argo CD agent, so it has no
`ClearanceGrant` CRD and listing the grants answers 404; `lookups-fresh` failed on it for that, and the collector's health was `degraded`
for no reason it could fix. With `grants.enabled: false` (chart; `--grants-enabled=false`) no grant is listed, the collector's ClusterRole no
longer asks for `clearancegrants`, only the core's break-glass windows are read, and `lookups-fresh` is ok and says *no gate on this
cluster*. **It is explicit, not detected.** Treating a 404 as "no grants" would make a gated cluster whose CRD was deleted, or whose role was
lost, look healthy, which is exactly the failure the check exists to show; so with grants enabled a 404 stays a failure, and its message
now says what to look at (*set grants.enabled=false if there is no gate, otherwise the CRD is missing*).

**Attribution lookups.** `Lookups` reads the cluster's `ClearanceGrant`s (the Argo CD agent keeps them) and the core's
open break-glass windows, refreshed each health interval; a failed refresh keeps the last snapshot (a stale answer
attributes less, never more) and the `lookups-fresh` check says how stale it is. **A Secret write arrives at Metadata with
no object, so no grant annotation:** the lookup finds the *active* grants (valid, unexpired, carried trees too) whose
object list names that namespace, kind and name (`pipeline.ObjectGrants`, optional on `Lookups`). Argo CD's controller
writing a Secret a grant lists, or pruning (deleting) an object a grant lists, reaches `grant-annotation.no-hash`
(observed-not-attributed), not `argo-controller.no-grant`. Anyone else writing that Secret, and Argo writing a Secret no
grant lists, is out-of-band. A break-glass window is matched as open *now*; an event that trailed a window's close is not
matched to it.

**Settle window for a grant not known yet.** The grants come from the cluster's `ClearanceGrant` objects (the Argo CD agent
creates one when a change is cleared, within its `--grant-interval`, 30 s by default, and Argo CD stamps and applies the
objects at about the same moment), and the snapshot is re-read at start, on a miss older than 5 s and every health interval. A
write that names a grant the snapshot does not know is therefore not decided at once: it is **held** (`--grant-settle`,
chart `grantSettle`, default 3 m, longer than the agent's interval plus the health interval; negative turns it off), the
grants are re-read when the window is over, and then it is decided: attributed normally if the grant is known now,
`grant-annotation.unknown` (out-of-band, high) if not. Held events are stored in the queue's cursor file with the counters
(a restart loses none; at most 1000, and the before-image is kept only when it is under 32 KiB). They are counted when they
are decided, so a held event shows as neither assessed nor filtered meanwhile. The cost is that a real forged stamp is
flagged one window later. A refused write and an operation on monitoring are never held.

**Derived objects.** A controller's write to an object that a granted object owns (a ReplicaSet of a granted Rollout, a Pod of
that ReplicaSet, a Job's Pod) is attributed to the owner's grant (`owner-grant`) instead of being out-of-band; so is a
controller's `status` write to an object a valid grant lists (`listed-grant`), and a controller's bookkeeping write to a
granted object that leaves it as it was before (`grant-annotation+unchanged`: the chart watches Rollouts for the
before-state; a deployment that overrides `watch.resources` adds it). The stamp comparison covers rendered fields only: no
status, and none of the annotations and labels in `rules.annotations.controllerOwned` and `controllerLabels` (Argo Rollouts'
`rollout.argoproj.io/*`, `deployment.kubernetes.io/*`, `notified.notifications.argoproj.io`). A controller is a service
account or system identity acting as itself; a person, a `kubectl` client, an impersonation or a federated agent editing the
same object is still out-of-band, and so is a rendered field changed by a controller. See
[observe-pipeline.md](observe-pipeline.md).

**Routine writers (noise rules the chart generates).** Each is one exact identity and the exact shape it writes, only a
succeeded write (a refused attempt is never noise), in the governed namespaces (`protectedNamespaces`, the Argo CD
namespace, `rules.extraGovernedNamespaces`). The audit policy records some of these at Metadata, so the event does not carry
the kind; a rule naming the real kind matches it anyway (see "Kinds in rules" below). Some rules also list the spelling
earlier releases derived from the resource name (`Clearancegrant`); it is harmless.

| rule | identity | shape |
|---|---|---|
| `clearance-argocd-agent-grants` | `rules.grantAgentSubject` | create, update, patch or delete of `ClearanceGrant`s |
| `crossplane-owned-crds` | `rules.crossplaneSubject` (empty: no rule) | update or patch of a `CustomResourceDefinition` owned by a `ProviderRevision` or `CompositeResourceDefinition` |
| `crossplane-composite-resources` | `rules.crossplaneSubject` (empty: no rule) | update or patch of `rules.crossplaneCompositeKinds` (default none) carrying the `crossplane.io/composite` label |
| `crossplane-composed-resources` | `rules.crossplaneSubject` (empty: no rule) | create, update or patch of `rules.crossplaneComposedKinds` (default `ServiceAccount`) owned by one of those composites |
| `disruption-controller-status` | `kube-system:disruption-controller` | update of the `status` subresource of PodDisruptionBudgets |
| `external-secrets-status` | `rules.externalSecretsSubject` | update of the `status` subresource of ExternalSecrets |
| `external-secrets-owned-secrets` (since 0.41.0) | `rules.externalSecretsSubject` | create, update or patch of `Secret`s in the governed namespaces (see below) |
| `job-controller-wait-job` | `kube-system:job-controller` | the PreSync wait Job `clearance-awaiting-approval-<10 hex>` and its pods (the hash is of the Application's app, environment and cluster, so two Applications in one namespace do not replace each other's wait Job; the rule also accepts the old fixed name `clearance-awaiting-approval`) |
| `applicationset-status` (since 0.39.1) | the ApplicationSet controller in `argocd.namespace` | update of the `status` subresource of ApplicationSets |

**Why the ExternalSecret rule is by identity and not by ownership.** The Secrets External Secrets refreshes carry an owner
reference to their `ExternalSecret`, but a Secret is recorded at Metadata (no object) and the collector never reads one, so the
owner reference is not visible to a rule (this is also why `cert-manager-secret-rotation`, which asks for a `Certificate` owner,
only matches when an event carries the Secret's metadata). The rule is therefore the identity, the kind, the verbs and the
governed namespaces. What stays visible: a person, `kubectl` or any other account writing a Secret, External Secrets deleting
one, and every change to an `ExternalSecret` itself (its spec is an object of the cluster repository: it is attributed through
`platform-gitops` when Argo CD applies it). The limit of the rule is that External Secrets writing a Secret it was *told* to write
by a hostile `ExternalSecret` is not seen as a Secret write; the `ExternalSecret` change is.

**Deployment-specific noise (`rules.extraNoise`, since 0.41.0).** A routine writer that only one cluster has (a CronJob that strips Argo Rollouts' `notified.notifications.argoproj.io` annotation from Rollouts, a CNI plugin patching pod status, a metrics operator keeping its kubelet Service) is
not a chart default: the deployment lists it in `rules.extraNoise`, each entry `{name, provider: kubernetes, why, identity:
{subject}, shape: {kinds, verbs, namespaces, subresources, when}}`. The loader holds it to the same validator as every rule
above (an exact subject, exact kinds and verbs, a `why`; anything wider fails the load).

**Kinds in rules (since 0.69.2).** Every rule that names `kinds` (a noise rule's `shape.kinds`, `rules.extraNoise`, the
Crossplane composite and composed kinds, `scope.controller_children`, a governed scope's `kinds`) matches the kind as Kubernetes
spells it, `RolloutWatch`, whether or not the audit event says it. An event carries the kind when it has the object (a
RequestResponse create or update, a response body); a Metadata-level event, a patch or a status update of a custom resource
often does not, and then the pipeline knows only the resource (`objectRef.resource`, the plural). Such an event matches a
rule kind when its resource is a plural of the kind in lower case: the kind plus `s` or `es`, or a final `y` as `ies`
(`rolloutwatches` is a `RolloutWatch`, `policies` a `Policy`, `ingresses` an `Ingress`). A kind the event did carry must equal
the rule's kind exactly, as before. A plural Kubernetes forms another way (a CRD's own `plural`) is not matched: name it in
the rule as the event shows it.

**How a guessed kind is shown.** When the event does not say the kind, the observation's `resource.kind` is the resource made
singular (`Rolloutwatch`: the capitals cannot be known), the observation also carries `resource.group`, and the assessment and
the exception name the resource and its group instead of the kind:
`rolloutwatches.widgets.example.com/<namespace>/<name>` (a core-group resource has no group part). The action's `api`
(`patch.rolloutwatches`) names the resource as before. To write a rule for it, use the kind from the CRD (`kubectl api-resources`
lists both).

**Not changes (since 0.41.0).** Two kinds of write are counted, not assessed, whoever the controller is: a controller's write to
the `status` subresource, and a service account's `create` on `serviceaccounts/token` (a TokenRequest). They are counted with the
scope's `out_of_scope` writes. They are never dropped when the actor is a person, a `kubectl` client, an impersonation or a
federated agent, when the write was refused, when the kind protects monitoring, or (for a node's token) when the actor is a
kubelet (`system:node:*`, an exact noise rule per named node); a `status` write to an object a grant lists or owns is still
attributed to the grant. `scale` and every other subresource are as before. A named noise rule is checked first, so the chart's
status rules above keep their own counts and `why`.

**Platform GitOps (G-ARGO-10a, since 0.41.0).** A cluster can run two Argo CD instances: the gated one (`argocd.applicationControllerServiceAccount`)
applies what Clearance cleared, and a platform one applies the cluster repository (RBAC, ExternalSecrets, the platform's own
Secrets), for which no grant exists. Name the platform instance's application controller in `rules.platformGitops.subjects` (one
exact service account; never the gated instance's) and its Applications' namespace in `rules.platformGitops.namespaces`, which the
collector watches (the chart adds the namespace to `--watch-namespaces` and to the watch Role; the Application kind is already
watched). Then a write by that controller to an object whose Argo CD tracking annotation (`argocd.argoproj.io/tracking-id`, the
`annotation` and `annotation+label` tracking methods; `rules.annotations.trackingID`) names an Application the collector sees is
attributed to that Application and to the revision it is synced to (`status.sync.revision`, a multi-source Application's
`revisions` joined): signal `platform-gitops`, coverage `observed-not-attributed` tier 1 (known source, not authorized), and the
assessment's detail names the Application and the revision. It is not out-of-band, and it is not cleared: the application is not protected (protect it with the Argo CD gate). See
[observe-pipeline.md](observe-pipeline.md#platform-gitops). An object with no tracking annotation, an annotation that names another
object, an Application the collector does not see or one with no revision yet stays out-of-band. **Secrets and deletes carry no
object**, so no annotation: for those the Application's own `status.resources` list stands in (exactly one Application in the
controller's namespace must list the object). The collector keeps the Applications' revision and resource list in memory from the
watch, so a restart re-reads them before it can attribute.

*The collector waits for that index (since 0.41.1).* During its own rollout the platform Argo CD is still patching the RBAC that lets the
collector watch the Applications' namespace; until it lands the list is forbidden, the index is empty, and a write decided then was recorded
out-of-band for a reason that is the collector's start, not the write's. A succeeded write by a `platformGitops` controller is now **held**
(in the cursor file, like the grants settle, so a restart loses none) until **every Application watch has listed at least once**, and for
at most `argoIndexTimeout` (default 5m, `--argo-index-timeout`; `-1s` never waits; at most `MaxHeld` events wait at once, past that a write is
decided at once). Past the timeout the write is decided as it stands (out-of-band, the cautious answer). The health check
**`argo-applications-synced`** (present only when a platform instance is named) is failing while the index has not synced, with the number of
writes waiting, and for `gapHold` after any write had to be decided at the timeout without it.

*Cluster-scoped objects and sync hooks (0.41.2).* A cluster-scoped object's tracking id carries the Application's destination namespace (Argo CD
v3.5.0), so for ClusterRole, ClusterRoleBinding and ValidatingAdmissionPolicy writes the id is matched on group, kind and name and its namespace part is
ignored. A sync hook (`argocd.argoproj.io/hook` or `helm.sh/hook`) has no tracking id: the platform controller's create or hook-delete-policy delete of it is
attributed when exactly one Application in the platform namespace lists it with a `hookType` in `status.operationState.syncResult.resources`; the collector's
Application index now keeps that list and the operation's revision. See [observe-pipeline.md](observe-pipeline.md#platform-gitops).

*Hook cleanup (0.41.4).* The TTL controller's delete of a finished hook Job, and the garbage collector's delete of it and of its ServiceAccount, Role and
RoleBinding, are attributed to the platform-gitops Application that ran the hook (rules and limits: [observe-pipeline.md](observe-pipeline.md#platform-gitops)).
That needs the before-state, so the chart now **watches `jobs`** (batch/v1, the same list-and-watch Role as the other watched kinds). The Application
index keeps the previous operation's hooks for one hour after a new operation replaces them, because a TTL delete can arrive after the next sync.

*A prune is attributed from the object as it stood.* A delete carries no body, and the Application's `status.resources` no longer lists what it
just pruned, so a delete by the platform controller of a tracked Role, RoleBinding or ServiceAccount used to be out-of-band. The collector's
watch cache holds the object before the delete, and its tracking annotation is read like any other (it must name this very object, a known
Application with a revision). That needs the kind **watched**: the chart now watches `roles` and `rolebindings` (ServiceAccounts already were)
in the protected, Argo CD and platform namespaces, and `watch.extraNamespaces` adds any other (kube-system, say), with the watch Role the
collector needs there.

Accepted: the grant agent's writes of its own `ClearanceGrant` objects are not watched here (the agent is the trusted source
of the grants; its create that finds the grant already there, AlreadyExists, is a conflict and is counted out of scope since
0.41.1, its 403 stays visible as attempted-refused).

**Refusals, and controllers' own children (0.41.1).** `attempted-refused` is a *security* refusal: a 401, a 403 or an admission denial
(webhook or policy; the audit annotation or the response status message says so, whatever code it carries). A controller's 409 Conflict, 404
NotFound or 422 Invalid is not (the deployment controller losing a status update race, a secret-init Job's AlreadyExists, a delete of what
is gone): it is counted under `out_of_scope` and not assessed. A refusal by a person, `kubectl`, an impersonation, of a monitoring kind, or
with any other code stays visible as before. And a **kube-system controller managing the objects it created** (`rules.controllerChildren`:
the ReplicaSet, Deployment, Job, CronJob, StatefulSet and DaemonSet controllers, the garbage collector (delete only, of Pod, ReplicaSet and Job, and a `PartialObjectMetadata` patch of those kinds), the TTL-after-finished controller;
exact service accounts and the kinds of their children) is not a change to desired state: counted out of scope when the object has a
controller `ownerReference` (shown by the body or the before-state), and, for a Metadata-level event that shows nothing of the object,
on the identity and the kind. A person or another service account creating the same Pod stays out-of-band. See
[observe-pipeline.md](observe-pipeline.md#the-stages).

**One exception, not two.** The Argo CD agent's `deploy.exception` (it names objects and the cluster) and the
collector's observation (it names who and the diff) of the same change are folded into one row of the packet's
exceptions section. The correlation key is `observe.KubeObjectKey(scope, kind, namespace, name)`: the cluster's name,
which is the collector's scope and the agent's cluster, and the object. The row is the observation's (actor and diff)
with the gate record's seq in `also_reported_seq` and its detail appended; the two are folded when they are within 15
minutes, for out-of-band rows only (a refusal, a monitoring operation and a break-glass window are never merged away),
and a gate exception naming several objects is folded only if every one was observed. The fold is made when the packet
reads the chain, so it does not depend on which arrived first (`TestReconcilerAndCollectorReportOneException`, both
orders). The reconciler stays the backstop: with the collector off, its exceptions stand alone.

**The filtered counts.** The pipeline's per-rule counters (events, assessed, filtered by noise rule, out of scope by scope,
not-writes) are held with the queue cursor, reported each health interval in the `noise-filtered` check of the health
record (`observe.FilteredSchema`: since, until, rule set, per-rule counts and their `why`) and cleared when the health record
is posted. They are in the chain, so the packet sums those whose time falls in its window and passes them as
`packet.Params.Filtered` (`packet.chainFiltered`; a caller's own counts win): *"filtered: N events under rule X
(observe-default@2026.12.1)"*.

**Blind window.** The collector posts a health record with `interval_seconds`; the core holds it for twice that, then the
feed is blind until the next. The coverage route and the packet read it the same way (`observe.Build`): a collector that is
stopped, or whose pod is gone, leaves a `blind` window with reason `stale`. `TestStoppedCollectorIsBlindNotClean` posts the
collector's real record and asks `observe.Build` ten minutes later.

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
| `watch-current`, `audit-gap` | the watch cache is current; the audit feed missed nothing | list/watch loops, and the gap tracker |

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

The names and label names are a contract (Beta, [consumers.md](consumers.md)). Counters start at 0 with the process.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `clearance_observe_events_received_total` | counter | | Audit events taken in: written to the durable queue, from the webhook or a managed cluster's export. The collector's own heartbeat writes are among them. |
| `clearance_observe_events_filtered_total` | counter | `rule`: the noise rule's name in the rule set, or `monitoring-exempt:<name>` for a named monitoring exemption | Events dropped as noise, counted when their batch is committed. A rule appears with its first event. The same counts are in the health record's `noise-filtered` check, which is durable; these restart with the process. |
| `clearance_observe_exceptions_total` | counter | `exception`: `out-of-band`, `attempted-refused`, `monitoring-protection`, `drift` or `break-glass`. `kind`: the object's kind. `actor`: who wrote it, as the API server names them | Exceptions, counted when the pipeline closes them (every 20 minutes, and at shutdown), so one change of many events, or an apply and its revert, counts once. An exception over several kinds counts under its most severe event's. A change with no audit event (an audit gap) has no actor and is not counted here. |
| `clearance_observe_undetailed_writes_total` | counter | `object_namespace`: the namespace written to, each name in `--detail-namespaces` (the protected namespaces and the Argo CD namespace) and no other; there from the start at 0. It is not called `namespace` because a PodMonitor or ServiceMonitor adds that label for the collector's own pod, and Prometheus would rename this one to `exported_namespace` | Writes the audit policy recorded without their content (below `Request`), so [the policy](#the-audit-policy) misses the namespace. Counted when their batch is committed, noise included. Not counted: a subresource write (status, scale), a Secret, a kind the shipped policy drops (core `events` and `endpoints`, everything in `events.k8s.io`, `endpointslices` in `discovery.k8s.io`, `leases` in `coordination.k8s.io`), a refused or dry-run write, and a write the pipeline counts as out of scope. The event's own `level` decides. A GKE log entry has none, so it is judged by whether it has a body, and a delete there is not counted. No series without `--detail-namespaces`. |
| `clearance_observe_audit_detail_missing` | gauge | `object_namespace`, as above | 1 while the policy mirror (`--policy-configmap`, chart `auditPolicyMirror`) misses the namespace, or a write counted by the row above arrived in the last hour; else 0. After the policy is fixed it stays 1 for up to an hour after the last such write. The mirror is read at start and every health interval (1 minute), and a read that fails keeps its last answer. **A 0 does not always mean the policy is right:** with no mirror configured, and until the mirror has been read once since the start (the log says so), the gauge follows only the writes that arrive. No series without `--detail-namespaces`. |
| `clearance_observe_queue_bytes` | gauge | | The durable queue's size on disk. It includes handled events until their segment (16 MiB) is full, so up to 16 MiB with nothing waiting is normal. |
| `clearance_observe_queue_oldest_seconds` | gauge | | The age of the oldest event not yet handled, 0 when there is none. It grows while the core cannot be reached. |

**`kind` and `actor` are capped.** The first `metrics.labelLimit` (default 20, `--metrics-label-limit`) distinct values of each
since the start get their own series; later ones count under `other`. A restart starts the choice again.

[The runbook](observe-k8s-runbook.md#8-which-actor-is-noisy-and-the-rule-to-write) uses them to find a noisy actor.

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
it writes and points to [the runbook](observe-k8s-runbook.md#8-which-actor-is-noisy-and-the-rule-to-write). The rule selects the series of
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
  ([runbook](observe-k8s-runbook.md#7-changing-the-policy-later)). It can stay for up to an hour after the last such write.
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

## OpenShift: audit through the cluster log forwarder (OS-8)

Status: **Built, not verified on a cluster.** The receiver, its tests and the chart render are in this repository. The research
below was done from Red Hat's and the collector's documentation, not on a running OpenShift; every claim in it that is not about
this code is marked **to confirm** and is listed in the PR as a live check owed.

OpenShift does not let an operator set kube-apiserver flags, so the audit webhook backend of the sections above cannot be
configured. The platform's own route to the same events is OpenShift Logging: a `ClusterLogForwarder` with an `audit` input reads the
kube-apiserver and openshift-apiserver audit logs on the control-plane nodes and sends them on. observe-k8s is the receiver at the
other end of an `http` output.

### Research record

| Question | Finding | Status |
| --- | --- | --- |
| Can the forwarder send the `audit` input's `kubeAPI` and `openshiftAPI` sources to an `http` output with only the collector installed, no log store? | Yes by design: a `ClusterLogForwarder` (`observability.openshift.io/v1`, Logging 6) needs only the Red Hat OpenShift Logging operator and a service account bound to the `collect-audit-logs` cluster role; the `http` output type is one of the supported sinks, and no `LokiStack` or other store is required. | **To confirm** on the test cluster's version |
| Payload | One JSON object per record; a batch is JSON lines, or an array, depending on the output's format setting. Each record is the audit event with fields the collector adds (a timestamp, hostname, `log_type: audit`, `log_source`, cluster id); some versions put the event under `message`. | **To confirm.** The receiver reads all of these: lines, an array, the event itself, or an envelope with the event in `message` as a string or an object. It does not read the envelope's fields |
| TLS and auth | The output takes a server CA and a client certificate and key from Secrets (`tls.ca`, `tls.certificate`, `tls.key`), and can send a bearer token. | **To confirm.** The receiver requires the client certificate (mutual TLS) and checks its name; a bearer token is not built. If the version cannot send a client certificate, a projected-token receiver is the fallback, and it is a separate change |
| Delivery | At least once with retries; the collector buffers in memory or on the node's disk (a `deliveryMode` of `AtLeastOnce` keeps a disk buffer). While the receiver is down the collector retries and buffers up to its limit; past the limit, and for the node-local log rotating away first, events are lost. | **To confirm** the limits. The receiver cannot see what never arrived: a stopped output shows as no heartbeat, which is a `blind` health state, not a clean window |
| Do request bodies reach the log? | The `WriteRequestBodies` audit profile on the `APIServer` resource records request bodies of write requests, and keeps Secrets, Routes and OAuth objects at `Metadata`. `AllRequestBodies` adds reads and is not needed. The `Default` profile is `Metadata` only, so no diff. | **To confirm** that a ConfigMap and a Deployment patch carry `requestObject` |

If the forwarder cannot do this on the test cluster's version, stop: a node-level reader of `/var/log/kube-apiserver/audit.log`
is the fallback, and it is the owner's decision.

### What the receiver does

`--receiver-format forwarder` (chart `webhook.format: forwarder`) changes the body that POST `/audit` takes and three behaviours; the
rest of the collector is unchanged.

- **The body.** JSON lines, a JSON array, or one record. A record that holds no audit event (no `auditID`) is refused with 400 for
  the whole batch, so a forwarder pointed at the wrong input is seen at once, not acknowledged and ignored.
- **Authentication.** Mutual TLS, as for the webhook: a client certificate that chains to the CA in `ca.crt` of `webhook.tlsSecret`
  and names an entry of `webhook.allowedClients` (its common name or a DNS SAN). A client with no certificate fails the handshake; one
  with a certificate that chains but names another identity gets 403.
- **Acknowledged after durable.** 200 only after the fsynced append, 503 and `Retry-After` otherwise, as for the webhook.
- **De-duplicated by `auditID`.** The last `webhook.dedupWindow` ids (100000) are remembered; an event already queued is
  acknowledged and not queued again. An id is remembered only after its append returned, so a failed batch is retried in full. The
  memory is lost on restart, and the core's de-duplication on `source.event_id` (the same id) is the backstop.
- **The Secret rule holds.** Secret bodies are cut before the queue, whatever the forwarder sent (`webhook`'s layers 2 to 4).
- **`sourceVerified` is `false`.** With the webhook the sender is the API server, authenticated by its own certificate. Here the
  sender is the log collector, which relays a file it read; the hop is authenticated but the API server does not vouch for the event,
  and whoever holds the forwarder's certificate could post one. Each observation says so, with `integrity.method` `openshift log
  forwarder (relayed kube-apiserver audit event)`, and `source.name` is `k8s-audit-openshift-forwarder`. A statement counts these as
  unverified, which is what they are.
- **Blind, not clean.** The collector's heartbeat (a ConfigMap patch) and canary (a Secret patch) come back through the forwarder
  like any other write. With the forwarder's output stopped, or its audit input removed, no heartbeat arrives and the health record is
  `blind`.

### Install

1. Set the audit profile (the policy of the API servers; one resource covers kube-apiserver and openshift-apiserver):

```yaml
apiVersion: config.openshift.io/v1
kind: APIServer
metadata:
  name: cluster
spec:
  audit:
    profile: WriteRequestBodies
```

2. Install observe-k8s with the forwarder values (a Secret `clearance-observe-k8s-tls` holds `tls.crt` and `tls.key` for the
   receiver's Service name, and `ca.crt` for the CA that signs the forwarder's client certificate):

```yaml
cluster: <the cluster's name>
coreURL: https://<the core>
protectedNamespaces: [<the protected namespaces>]
podSecurity: {ids: platform}
webhook:
  format: forwarder
  allowedClients: [clearance-log-forwarder]   # the common name of the forwarder's client certificate
networkPolicy:
  enabled: true
  controlPlaneCIDRs: [<the pod network CIDR: the forwarder runs in openshift-logging, on the pod network>]
```

3. Create the forwarder (names to adapt; the service account needs the `collect-audit-logs` cluster role, and the Secret
   `clearance-forwarder-tls` holds the client certificate, its key and the CA that signs the receiver's certificate):

```yaml
apiVersion: observability.openshift.io/v1
kind: ClusterLogForwarder
metadata:
  name: clearance-audit
  namespace: openshift-logging
spec:
  serviceAccount:
    name: clearance-log-forwarder
  inputs:
    - name: api-audit
      type: audit
      audit:
        sources: [kubeAPI, openshiftAPI]
  outputs:
    - name: clearance
      type: http
      http:
        url: https://clearance-observe-k8s.<namespace>.svc:8443/audit
      tls:
        ca:   {secretName: clearance-forwarder-tls, key: ca.crt}
        certificate: {secretName: clearance-forwarder-tls, key: tls.crt}
        key:  {secretName: clearance-forwarder-tls, key: tls.key}
  pipelines:
    - name: audit-to-clearance
      inputRefs: [api-audit]
      outputRefs: [clearance]
```

The audit input at `WriteRequestBodies` is every write on the cluster; the pipeline's noise rules, scopes and the policy filter
what is assessed, as for any source. The input's field names above are from the Logging 6 documentation and **to confirm**.

### Limits

- A write the audit profile drops is invisible here, as for any source; the watch cache and the audit-gap check still report a
  change to watched desired state with no audit event.
- Audit reaches the collector after the node's log is read and the forwarder batches it: seconds to a minute under load, within
  the two minutes the card allows, **to confirm**. `--gap-grace` (3 minutes) is longer.
- A forwarder certificate that is stolen can post forged events; they are `sourceVerified: false`, but they are recorded. Rotate it
  like any client certificate.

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
[runbook](observe-k8s-runbook.md#7-changing-the-policy-later)). Forget the second and the gauge goes to 1, at once with a mirror and
at the first write without one, and the alert, if it is on, fires after 15 minutes. To hold a policy file to the list, in CI for example:

```sh
observe-k8s policy check --namespaces shop,payments,argocd audit-policy.yaml
```

It exits non-zero and prints each namespace whose writes are not recorded at `Request` or `RequestResponse`. It tries a
create, an update and a patch of a Deployment and of a custom resource, by a service account; a policy that drops only some
other kind, or one user, passes. It takes names, not patterns. Put the flag before the file.

## Defaults that left the chart (OS-10, a behaviour change for upgraders)

The chart's defaults are the product's, not any one platform's (the boundary test, `internal/boundary`, fails when a chart's
`values.yaml` or the embedded default rules name another platform). What used to be a default and is now a value:

| was a default | now |
|---|---|
| rule set name `observe-hangar`, version `2026.11.7` | `observe-default`, `2026.12.1`; set `rules.name` and `rules.version` to keep the old ones |
| `rules.argoControllerSubject` (`system:serviceaccount:argocd:argocd-application-controller`) and `argocd.namespace` (`argocd`) | `argocd.applicationControllerServiceAccount`, `<namespace>/<name>`, default `argocd/argocd-application-controller`; `argocd.namespace` is empty (the controller's namespace). `rules.argoControllerSubject` is deprecated, read until the next major chart version ([upgrade.md](upgrade.md#chart-value-renames)): still read, wins, and the install notes warn |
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
  `networkPolicy.clearancePeers` or the pod CIDR ([install.md](install.md#the-other-charts-egress-to-the-core)).
- **A TLS Secret** (`webhook.tlsSecret`: `tls.crt`, `tls.key`, `ca.crt`) the owner creates; the chart creates no key. The
  server certificate needs the Service's IP as an IP SAN.
- **A Service** with a pinned `clusterIP` (the API server runs on the host network and cannot resolve cluster DNS) or a
  NodePort.
- **The API server's flags**: not rendered by the chart, applied by the owner on the control-plane node:
  [the runbook](observe-k8s-runbook.md).

## Limits

- The collector sees what the API server audits, under the policy it is given: a write dropped by the policy is invisible
  to the webhook, and visible only as an audit gap if it changes watched desired state.
- Secrets are not watched, so a Secret write with no audit event has no backstop.
- Break-glass and grants are read as of the last refresh; an event delayed past a window's close, or past a grant's
  expiry, is attributed as of now.
- The revert window (`correlate.revert_window`, 1h by event time) bounds how far apart an apply and its revert may be and still
  fold into one exception. The pipeline remembers an unreverted change across flushes for that window, so the revert may be in a
  later flush (a restart in between loses the memory, and a revert is then its own exception).
