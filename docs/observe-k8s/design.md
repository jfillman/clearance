---
summary: "The Kubernetes audit collector's design choices: the durable queue, authentication, attribution, noise rules and counting."
brief: >-
  Why the collector works as it does: a durable append-only queue on a volume instead of a broker, mutual TLS for
  the API server, how a write is attributed to a grant, derived objects and the noise rules for routine writers, a
  second Argo CD instance, refused writes and the health record's blind window.
audience: [operate]
depth: 3
component: observe
---

# The Kubernetes audit collector: design choices

## Design choices

**The durable queue is an embedded append-only log on a PersistentVolume, not a broker** (`queue`). Frames carry a
length, a CRC-32C and the append time; a torn tail from a crash is cut off on open (the API server never got its 200 for
it, so it sends it again); segments roll at 16 MiB and are deleted once handled. `Append` fsyncs before it returns, and
the receiver answers after `Append`. The processor reads with `Next` and moves the cursor with `Commit`, which also
stores the processor's counters in the same atomic write, so a batch is counted once however many times it is retried.
Delivery is at least once; the core de-duplicates observations on `source.event_id` ([the event's id](#event-id)). A broker would be
another thing to run, secure and back up for one writer and one reader.

**What is and is not durable.** From the 200 on, it is durable. Before it, the API server's own buffer
(`--audit-webhook-batch-buffer-size`, default 10000 events) is the cushion for a collector that is down; a longer outage
drops events *at the API server*. That is not hidden: the heartbeat stops coming back, the feed goes `blind` and the core
writes an audit gap, so the window is reported blind and never clean. Raise the buffer, and keep the API server's local
audit log on as a second sink if a longer outage matters ([the runbook](../observe-k8s-runbook.md)).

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
[observe-pipeline.md](../observe-pipeline.md).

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
[observe-pipeline.md](../observe-pipeline.md#platform-gitops). An object with no tracking annotation, an annotation that names another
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
Application index now keeps that list and the operation's revision. See [observe-pipeline.md](../observe-pipeline.md#platform-gitops).

*Hook cleanup (0.41.4).* The TTL controller's delete of a finished hook Job, and the garbage collector's delete of it and of its ServiceAccount, Role and
RoleBinding, are attributed to the platform-gitops Application that ran the hook (rules and limits: [observe-pipeline.md](../observe-pipeline.md#platform-gitops)).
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
[observe-pipeline.md](../observe-pipeline.md#the-stages).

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

## The event's id {#event-id}

`source.event_id` of an observation is the audit id and a hash: `<audit id>~<32 hex digits>`, at most 256 printable characters. The audit id alone
does not name one event: two requests can share it, each stage of a request is an event of its own, and an aggregated API server
reports the request it was passed under the same id. The hash covers the audit id,
the stage, both timestamps, the user and the one impersonated, the verb, the URI, the response code and the object reference. It
leaves the bodies out and reads values, not bytes, so every delivery of one event gives the same id, also when a relay
writes the JSON anew. Two writes that agree in all of this, the audit id and both timestamps to the microsecond included, have one id,
and only the first is recorded. The API server gives each request an audit id of its own, so this needs a client that sends one id twice.
An audit log that the API server writes itself, to a file (`--audit-log-path`), has both: the webhook alone does not keep one. Keep that log,
and compare with it where you have to account for every write. An audit id over 200
characters is cut, and a character that is not printable ASCII becomes `_`.
To find the record of an audit event, search `source.event_id` by its beginning: the audit id, or what this rule makes of it.

### Upgrading to 0.82.0 {#event-id-upgrade}

Up to 0.81.0 the id was the audit id alone, and records made then keep it. There is nothing to set.

- **If you look up an observation by its audit id**, in a query, a script or a dashboard, search for the ids that begin with it. An exact match finds
  only the records from before the upgrade.
- **The upgrade loses no event.** What the queue holds, and what waits for a grant, is recorded after it. A write that the old version had recorded
  just before it stopped, without noting so, can be recorded a second time, once.
- **Look at the checks `records-posting` and `audit-gap` once after the upgrade.** `records-posting` says when the core refuses the collector's own
  configuration, and `audit-gap` fails while a gap could not be recorded.
- **On OpenShift with the log forwarder**, read [what a request to an aggregated API looks like](openshift.md#aggregated-apis).

## A record the core refuses {#refused-record}

One refused record does not hold the events behind it. A text of an event that is longer than the core takes is cut and ends with its
length and SHA-256, so an object keeps its name. Of an object that the core cannot store as it is, the record has the hash and size, as of
one that is too large. When the core refuses the record all the same (400, or 413 for its size), the collector posts a shorter record
under the same event id, at most one for each step: first without the objects' content (their hashes stay), then a minimal one with the event's id, time, verb and outcome, resource kind `Unreported`. `integrity.method`
says what is left out. Each is logged with the core's answer and counted in `clearance_observe_records_shortened_total`. A refusal of the minimal
record is not about the event, because nothing in it is the event's text: the cluster name, the source name or the core's version is wrong. The
collector then waits, as it does for every other answer, and `records-posting` fails and says so.
