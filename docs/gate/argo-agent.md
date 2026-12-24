---
summary: "The Argo CD agent that applies grants and reports outcomes, its cluster-wide scope, and the grant-expiry webhook that enforces a grant's clock."
brief: >-
  The Argo CD agent reads the signed grant feed, makes a grant active in the cluster and reports exceptions and
  deploy outcomes back to the core. The page explains how it finds the running tree and the active grant, a gap
  seen in a live install, and the cluster-wide scope that replaces a list of protected namespaces. The grant-
  expiry webhook is the clock the admission policy lacks: a separate Deployment, off by default, with modes,
  tested against a replay of the admission cases. Live checks owed are named in each section.
audience: [operate, author]
depth: 3
component: gate
---

# The deployment gate: the Argo CD agent and the grant-expiry webhook

## The Argo CD agent (G-ARGO-3, Built)

Status: **Built**; tested against a fake Argo CD (`internal/providers/argocd/agent`, `go test`) and **passing the provider
conformance suite** as `argocd-agent` (G-ARGO-9, with the plugin: `TestArgoConformance` in `providers/argocd/cmp`; see
[the provider protocol](../provider-protocol.md#the-gates-adapters-g-tf-7-g-argo-9)). In **Warn mode** (the
admission binding's `validationActions`) admission warns about what a grant does not list and refuses nothing; only a
Deny binding enforces. The binding only warns: the grant-expiry webhook, once `grantExpiry.enforce` is on, can still refuse a write under an expired grant
while the binding is in Warn ([below](#the-grant-expiry-webhook-i-44-built)). The numbered proof below is **Unverified** by this repository (its steps were
not run for this change). One controller on the protected cluster, one replica by default (two behind a leader Lease with
`ha.enabled`, [below](#the-grant-expiry-webhook-i-44-built)), three loops. It holds no key and
decides nothing; its credential is the pod's projected service-account token (audience `clearance`), read fresh for
every request. Provider identity `argocd-agent/<version>` is in `source.provider` of every record it posts, and the core's verified
`provider` is `argocd-agent` with the registered version.

| Loop | Every | Does |
| --- | --- | --- |
| **Grant sync** | 30 s | `GET /v1/keys` (cached 5 min, refetched on an unknown key id), `GET /v1/grant-feeds/<cluster>`; verifies the feed (signature, issuer, cluster, freshness, seq within its epoch), that the tokens beside it are exactly its entries, and each token (signature, expiry, cluster); then writes one `ClearanceGrant` (`clearance.hangar.io/v1`) per cleared change and namespace its objects name, whether or not the namespace is labelled protected yet; `spec.objects` is every object of the tree keyed `<group>/<kind>/<name>` (an empty group for core kinds) to `{rendered, changed}`; labels exactly the newest cleared grant of a namespace `clearance.hangar.io/active=true` and lists on it, in `spec.carried`, the namespace's other live cleared trees (the running tree stays admissible, [below](#the-running-tree-and-the-active-grant)); sets `status.valid` (with `reason`, `checkedAt`); and deletes the grants no entry names |
| **Outcomes** | a watch | Lists and watches Applications in the Argo CD namespace whose project is protected; for each finished operation (`Succeeded`, `Failed`, `Error`) posts one `deploy.outcome` keyed by `<Application UID>@<operation startedAt>` (`source.operation`), carrying the sync phase, `observed_revision` and `revisions`, health and sync status, and the applied tree digest (`outcome.digests.sha256`, `change.tree`), `change.id` and `change.release.id` read from the `clearance.hangar.io/tree`, `/grant` stamps and the configured release annotation (`annotations.releaseId`) of the live objects Argo tracks to the Application (`mixed_stamps: true` and no digest when they disagree) |
| **Exceptions** | 60 s | For every object of the scanned kinds in a protected namespace, and with the opt-in on in every namespace an Application opts into before its first clear (below) (not those a controller owns, nor `kube-root-ca.crt` and the `default` service account, nor the gate's own PreSync wait Job when it is exactly what the plugin injects: the same field allowlist as admission's exemption, against the pinned image, core URL and host alias of the chart's `waitJob` values; with `waitJob.previousImage` set, the previous pinned image too, for the one release of a wait-image rollover; a Job that only copies its name is reported): no `clearance.hangar.io/rendered` stamp; a stamp no valid grant of the namespace lists for that object; or, when Argo CD's client-side apply left `last-applied-configuration`, content whose hash (without the tracking id and the gate's annotations) is not the stamp. Posts `deploy.exception` (`out-of-band`; `result` says which) once per finding, one record per namespace, reason and writer (the newest field manager); an object with no stamp whose newest write is by a field manager listed in `exceptions.ignoreManagers` (default none) is not an exception (a stamped object is still checked against its grant, whoever wrote it), and the scan's log line counts the objects it skipped for that reason; a finding that goes away is forgotten and reported again if it returns. A failed sync whose message is the admission policy's refusal (`ValidatingAdmissionPolicy` or `clearance.hangar.io` in the operation or a resource message) is reported once per operation with `result` "sync refused by the admission policy" |

**Fail closed.** With clearance-api unreachable, or a feed that fails any check (older seq in the same epoch, another
cluster, unknown key, stale, a token withheld or added, no epoch), the agent changes no grant, and keeps the epoch and
seq it had. Every pass it also expires, on its own clock, the grants whose `spec.expiresAt` has passed: `status.valid:
false` and the active label removed, the grant kept for the record. The agent never creates, updates or deletes a
workload, and its RBAC cannot (list on the scanned kinds, no Secret).

**Writes only on a difference, and never a refused one.** The agent lists its grants each pass and compares each with
what the feed wants (spec and labels); a grant that is equal gets no request at all, not a patch and not a create. A grant
that does not exist is created (`POST`); one that exists and differs is patched (`PATCH`, never a create first); a grant
no entry names is deleted; `status.valid` is written only when it is not already true; the state ConfigMap
(`clearance-argocd-agent-state`) is written only when the feed's epoch or seq moved, by a patch (a create only after a
404). The one create that can still meet a 409 is a race (something created the grant since the list): the agent reads
the grant and writes only if it differs. This matters to the audit trail: the Kubernetes collector records every refused
request as `attempted-refused`, and refused attempts are never noise, so an agent that created grants blindly (409, then
patch, every pass) filled the packet's refused section with its own writes. A grant whose spec really changes (a new
token for the change, a carried tree that came or went) is still one patch.

**Refusal starts at a namespace's first clear; reporting starts at the opt-in.** The agent labels a namespace protected only once its
merged grant is active, and the grant exists only after a first change has been cleared for it. Until the namespace carries that label,
the admission policy matches no write there: a direct apply is not refused. With the opt-in on, the exception scan does not wait for
the label: it scans the labelled namespaces and, beside them, the destination namespaces of every Application that asks for protection
(the annotation or the gate rule) and may have it, that are in-cluster and that the agent is configured for (`protectedNamespaces`).
In such a namespace with no label yet, the findings are attributed to the Application's app and environment (not the namespace's
labels), and no grant lists anything yet: an unowned object with no stamp (and no ignored field manager as its newest writer) is "no
grant annotation", one that carries a stamp is "hash listed by no grant", and the detail says the namespace is opted in and has no
clear yet. Such a namespace whose environment is unknown (its labels cannot be read, or the Application's environment label disputes
the namespace's) is not scanned that pass, never under the agent's `--environment` in its place, and what was found there is kept.
When the Applications cannot be read (or a configured gate rule is not loaded), that pass scans only the labelled namespaces, logs
it once and forgets nothing. (With `gate.enforce: false` the policy only warns and audits even after the label.)

**Namespace invariants** (G-ARGO-2: with a Deny binding the API server resolves `paramRef` before `matchConditions`, so a
protected namespace with no active, valid grant refuses every matched write; a second active grant is refused). The
agent keeps them, and the tests hold it to them (`TestGrantSync`, `TestARotationThatFailsKeepsTheActiveGrant`):

1. **The grant comes before the label.** The agent writes a namespace's grant whether or not the namespace is labelled
   `clearance.hangar.io/protected=true`. An operator labels a namespace protected only after
   `kubectl get clearancegrants -n <ns> -l clearance.hangar.io/active=true` shows one with `status.valid` true; the agent
   never labels namespaces.
2. **Exactly one active grant per namespace; rotation in a fixed order.** (The active grant also carries the other live
   trees, `spec.carried`; the grant held active until the flip keeps its carried list, so the running tree is admitted right
   up to the flip.) Write the new grant (not active), mark it
   valid, then per namespace deactivate the old and at once activate the new, two consecutive calls with nothing
   between. A namespace is under two active grants never, and under none only between those two calls (the policy
   refuses writes there and Argo CD retries). If the new grant cannot be written or validated, the old stays active.
3. **Only revocation and expiry leave a namespace with none.** A grant whose token left the feed (revoked, superseded) is
   deleted and one past `spec.expiresAt` is marked invalid and deactivated: that is the gate closing, by design, and the
   namespace refuses until the next clearance.

### The running tree and the active grant

**The gap (seen in a live install).** The agent makes a grant active as soon as its change clears on the pull
request, not when it merges or syncs, and the policy reads exactly one active grant. So between the clear and the merge
the tree prod still runs had no active grant: the Rollout was stamped with grant `ch-0a29f11f80f20359` while
`ch-212c050629a9d5d7` was active. If Argo CD re-applied the running tree in that gap (self-heal correcting drift), the
write failed the hash check. In Warn that is a warning; under Deny it is refused until the pull request merges, and a
change cleared and never merged would leave it blocked. A rollback or revert to a tree that was already cleared hit the
same refusal.

**The design: the active grant carries the other live trees.** `spec.carried` (on the active grant only; the CRD allows
16 entries) lists, for each other cleared change of the namespace, `{change, tree, expiresAt, objects}`, where `objects`
is the same `<group>/<kind>/<name>` map to `{rendered}` as `spec.objects`, trimmed to the objects whose hash differs from
the active grant's own. The policy's third check admits an object when its `rendered` stamp equals the hash in the
active grant's own `objects` **or** in any `carried[].objects` entry for that key. Everything else is as before: one
active grant (the policy still needs exactly one), the stamp required, `status.valid` required, each object bound to a
hash by its key, the injected wait Job's exemption unchanged. Warn behaves as before; a refusal is still a warning.

A carried entry lives only as long as its change's clearance:

- **Revoked, superseded, exception, or the horizon passed:** the change's token leaves the signed feed, and the next grant
  sync (30 s) writes the active grant without it. This is the same lag a revoked grant has today (its `ClearanceGrant` is
  deleted on the next pass).
- **Expired:** each entry has its own `expiresAt` (the token's), and the agent drops the entry on its own clock every
  pass, **whether or not the feed can be read**, so a carried tree cannot outlive its clearance because the active
  grant is still valid. The admission policy has no clock; it never reads `expiresAt` (the
  [grant-expiry webhook](#the-grant-expiry-webhook-i-44-built) does, on every write it sees).
- The agent carries at most 16 changes (the newest by decision time); another namespace's trees are never carried.

What this admits, and what it does not: the running tree, a tree that was cleared and has not merged, and a tree
rolled back to (any of them still within its clearance, up to the 7 day horizon for a change cleared and not
revoked). It is not "any tree cleared before": an old tree is admissible exactly while its clearance is live, and each
object is still bound to a cleared rendered hash by its key. Because the carried trees were each cleared by policy and
approvals on their own, the set of hashes a protected namespace accepts is the union of live clearances, which is what
"this change is cleared for this cluster" already means; carrying them adds no clearance, it stops the active grant
from hiding the ones that still hold.

**Alternatives weighed.**

- *Activate at sync, not at clear.* The agent would flip the active label only once Argo has synced the tree. It has the
  smallest grant but the largest moving part: the sync itself needs the new tree's grant active (Argo's write is what the
  policy checks), so the agent must flip before the sync starts and cannot tell a sync from a self-heal; it would need to
  learn the intent from the PreSync wait Job or the Application operation, a new path from cluster state to
  authorisation. It also leaves the rollback and cleared-but-unmerged cases open.
- *Several active grants.* Refused by the API server's own semantics: `paramRef` by selector evaluates every matching
  param and each must pass (`test_admission.py`, "two active grants, each must pass"), so a second grant can only deny.
- *Carry only the running tree.* The agent could read the live objects' `clearance.hangar.io/grant` stamps and carry only
  those. It would admit less, but gives the agent a second input to trust and misses the rollback to a cleared tree
  that is not running. Not done; the carry set is bounded by the clearances themselves.

**Grant-writer restriction unchanged.** Only the agent's service account writes a `ClearanceGrant` (`spec.carried`
included); the list comes from the same verified signed feed as the grant's own objects.

**When the path to the hub is down.** `spec.expiresAt` of a grant is its token's expiry. The core re-issues each token
about every 7.5 minutes, and a token lives 15 minutes (`CLEARANCE_TOKEN_TTL`), so `expiresAt` rolls forward while
the agent can read the feed. With clearance-api or the path to it down the agent changes no grant (fail closed, above),
and on its own clock:

1. a carried entry is dropped at its own `expiresAt`, and the active grant is marked `status.valid: false` with its label
   removed at its own: between 7.5 and 15 minutes after the last successful refresh, and in any case 15 minutes after the
   last feed it read;
2. a feed older than 5 minutes is refused anyway, so a late or replayed feed does not extend anything.

Under **Warn** that changes nothing (a missing or invalid grant warns; `parameterNotFoundAction: Allow`). Under **Deny**
the namespace then refuses every matched write, and, because the API server resolves the param before the match
conditions, **from any user**: Argo's self-heal, and also the ReplicaSet controller creating pods (see "Found while
testing"). Running pods are not touched. Recovery:

- *The path returns:* the next grant sync (30 s) reads a fresh feed, rewrites the grants with new `expiresAt`, marks them
  valid and flips the active label back (`TestTheActiveGrantCarriesTheRunningTree`, "recovery"). No operator action.
- *The path does not return and the namespace must move:* a cluster admin sets the first binding back to Warn
  (`validationActions: [Warn, Audit]` and `parameterNotFoundAction: Allow`, in the chart's `gate.enforce` values), or removes the
  `clearance.hangar.io/protected` label from the namespace. If the grant-expiry webhook enforces (`grantExpiry.enforce: true`), Warn alone is not enough, because the webhook
  still refuses writes under an expired grant: once the binding change has synced, set `grantExpiry.enforce: false` as a second
  change ([below](#the-grant-expiry-webhook-i-44-built)). Each of these is a break-glass act: undo it and confirm one active, valid grant
  (`kubectl get clearancegrants -n <ns> -l clearance.hangar.io/active=true`) before enforcing again.

The admission policy is `providers/argocd/crd/admission.yaml` and the CRD is
`clearancegrant-crd.yaml`; both changed here (the third validation and `spec.carried`), so a deployment that renders its
own copies must re-render them to match before the Deny flip, and the agent image must be at this version first (an older agent writes no
`carried`, so the policy behaves as before).

**Break-glass.** The agent reads `GET /v1/breakglass?cluster=<c>` (it is a registered provider). It reports exceptions
inside a window like any other, names the window in `exception.detail`, and the core tags the record with it
(`breakglass`, verified). Break-glass does not silence the scan: a change in the glass is still an exception.

**The outcome's key and the core.** The core answers a repeated outcome idempotently for a provider that names its own
event (`source.event_id`, [evidence.md](../evidence.md)), and the agent does: each `deploy.outcome` carries
`source.name: argocd-agent` and `source.event_id`, the operation key (`<app UID>@<operation startedAt>`) when that is
printable ASCII of 1 to 256 bytes, otherwise its SHA-256 hex. The same operation has the same id on every replica and
after every restart, so an outcome posted twice (a new leader that reloaded state the old one had not saved, or
`--repost-on-start`) is one record: the second answer is `duplicate: true` with the first record's reference, and the agent
treats it as done. A repeated `deploy.outcome` also tells the attestation signer again with the first record, so an
outcome whose first answer was lost is still attested (the signer skips a change it already attested). The agent also keeps what it posted in its state ConfigMap
(`clearance-argocd-agent-state`: the feed epoch and seq, the last operation posted per Application, the exceptions
reported), writes it only after the core answered, and a restart does not repost unless `--repost-on-start` is set.

**What the CMP and the CRD must agree with** (G-ARGO-2, G-ARGO-4; the agent holds them to nothing it cannot check):
the CRD G-ARGO-2 defines (`--grant-api`, default `clearance.hangar.io/v1`, `providers/argocd/crd`): `spec` as `subject`,
`expiresAt`, `clearance`, `objects` (a map); the active label; the stamps' names above; and that a stamp has the
value of the token's `objects[].rendered` for the object, which is the object's `render.ObjectDigest` (a `sha256:`
prefix is accepted when comparing, but the grant lists the token's value as it is, and admission compares it to the
stamp literally).

**Deploying it** (the values to set on the core and API deployments):

| Where | Value |
| --- | --- |
| `clearance-core` `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` | add `clearance-system/clearance-argocd-agent` (the service account G-ARGO-2 settled on; Argo's is `argocd-apps/argocd-application-controller`) |
| `clearance-api` `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` | add `clearance-system/clearance-argocd-agent` |
| `clearance-api` `api.feedReaders` | `{principal: workload/clearance-system/clearance-argocd-agent, cluster: workload}` |
| `CLEARANCE_PROVIDERS` | `argocd-agent`, principal `workload/clearance-system/clearance-argocd-agent`, `kinds: [deploy.outcome, deploy.exception]` |
| HTTPRoute | `Exact /v1/records`, `/v1/breakglass` on the core's host; `/v1/keys` and `/v1/grant-feeds/*` on clearance-api's |

The chart `charts/clearance-argocd-agent` (values: `cluster`, `apiURL`, `coreURL`, `argocd.namespace`,
`argocd.projects`, `scope`, `protectedNamespaces`, `hostAliases`, `networkPolicy`; and, all off by default, `gate.enforce`, `grantExpiry`,
`ha`, `statusHeartbeat` and `alerts`: [the grant-expiry webhook](#the-grant-expiry-webhook-i-44-built)), the image
`ghcr.io/my-org/clearance-argocd-agent` (the agent, and the webhook's `/grant-expiry`).

**Proof on a protected cluster** (Unverified until run; an operator runs it, with the agent deployed, the namespace
`app-<x>-prod` labelled `clearance.hangar.io/protected=true`, G-ARGO-2's CRD and policy installed):

1. `kubectl -n clearance-system logs deploy/clearance-argocd-agent` shows a feed accepted, no `refused`.
2. Clear a change for the app (a tier 0/1 PR merged, or `clearance register` then clear). Within 30 s
   (plus the feed's re-sign): `kubectl get clearancegrants -A -l app.kubernetes.io/managed-by=clearance-argocd-agent
   -L clearance.hangar.io/active` lists `<change id>` active, `status.valid` true. Record the time of the clear
   (`GET /v1/clearances/<id>`, `decided_at`) and of the grant (`creationTimestamp`).
3. Argo CD syncs the app (the CMP stamps); after the operation finishes, `GET /v1/evidence?tool=deploy.outcome` (as an
   auditor) shows a record whose `source.provider` is `argocd-agent/<version>`, `outcome.phase` `Succeeded`,
   `outcome.digests.sha256` equal to the change's `tree_digest`, and `change.id` the change.
4. `kubectl -n app-<x>-prod create configmap by-hand --from-literal=a=b` (a writer that is not Argo CD). Within the scan
   interval (60 s) `GET /v1/exceptions` shows a `deploy.exception`, `result` "no grant annotation", object
   `v1/ConfigMap/by-hand`, `coverage: out-of-band-detected`. `kubectl delete configmap by-hand` afterwards.
5. Fail closed: scale the core's route down or block the agent's egress; the agent logs `grants stay as they are`,
   no grant changes, no workload restarts; restore, and it recovers on the next tick.

### Cluster-wide scope (`scope: cluster`)

By default (`scope: namespaces`) the agent is granted access to the namespaces in `protectedNamespaces` and no others: one
Role and RoleBinding each, so each must exist when the chart is applied, and with the annotation opt-in get and patch on
exactly those Namespace objects. `scope: cluster` is for an install that does not want to keep that list current. Choose
it when the protected namespaces change often or are most of the cluster; keep `namespaces` when the list is short and
stable and you want the grant to name them. `protectedNamespaces` must then be empty (the chart refuses both together), and
the default render is unchanged by the option's existence.

| | `scope: namespaces` (default) | `scope: cluster` |
| --- | --- | --- |
| Workload reads (`list` on services, configmaps, serviceaccounts, deployments, statefulsets, daemonsets, cronjobs, jobs, networkpolicies, ingresses, rollouts) | a Role and RoleBinding per listed namespace | one ClusterRole and ClusterRoleBinding (`<name>-scan`), the same rules and verbs |
| Namespaces, no opt-in | `list` (cluster-wide, as always) | the same |
| Namespaces, opt-in | `get`, `patch` with `resourceNames` = the list | `get`, `patch` on any namespace (no `resourceNames`) |
| ClearanceGrants, the state ConfigMap, Applications, the CRD read | unchanged | unchanged |
| Agent flag `--optin-namespaces` | the list | `*` |

Nothing else is widened: still no Secret, no `create`, `update`, `delete` or `watch` on Namespaces, and no write to a workload.

What cluster scope still limits:

- **Only Applications in `argocd.projects`.** The agent switches and protects only Applications of those Argo CD projects
  that carry the opt-in annotation and are not in `optIn.denyApplications`. A namespace is labelled protected only as the
  destination of such an Application, once its merged grant is active.
- **The labels the agent writes.** It writes `clearance.hangar.io/protected` and `clearance.hangar.io/protected-by` only, and
  takes the label off only a namespace it labelled itself (`protected-by` says so). Kubernetes RBAC cannot restrict `patch`
  to labels, or to one label, so the service account could patch any field of any Namespace if the agent were
  compromised; the limit is the agent's code, not RBAC. In the listed mode the same patch right is bounded to the named
  namespaces, which is the reason to keep the list where it is short.
- **The consequence of cluster scope:** an Application of a listed project that targets any namespace, `kube-system`
  included, can be switched and the namespace labelled protected. Restrict what a project may deploy to in the Argo CD
  AppProject (`destinations`), which is the control point for this; do not rely on the agent's scope for it.
- **The observer's audit-policy list is separate** and is not affected by this option.

## The grant-expiry webhook (I-44, Built)

Status: **Built**, off by default; tested in Go (table-driven, a replay of every `test_admission.py` case against the handler) and against a
real kube-apiserver (`providers/argocd/grantexpiry/test_webhook.py`, envtest, CI `admission-policy`). **Not applied** to any cluster: an
installer turns it on (values below). Code: `internal/providers/argocd/grantexpiry`; chart:
`charts/clearance-argocd-agent`, `grantExpiry`.

**What you get.**

- **Expiry holds even when the agent stops, once the webhook enforces** (`grantExpiry.enabled` and `grantExpiry.enforce`;
  both off by default, and audit only warns). The admission policy has no clock: an expired grant stops admitting only once the agent marks
  it `status.valid: false`. If the agent crashes, is evicted, loses its RBAC or has its writes refused, an expired grant keeps admitting every
  write it lists. The webhook compares every matching entry's expiry with its own clock on every Argo CD write to a protected namespace,
  CREATE and UPDATE, so in enforce expiry no longer depends on any process having written anything.
- **It can only refuse.** The webhook never admits what the policy refuses: both must pass. It mirrors the policy's matching exactly and adds
  the clock. It allows a write only if an entry lists the object's key (`<group>/<kind>/<name>`) at exactly its stamped hash and that entry
  is unexpired: the grant's own `objects[key]` (`spec.expiresAt`, and `objects[key].expiresAt` when the entry has one, as a merged grant's
  do), or a `carried[]` entry that lists the key at the hash (its `expiresAt`, and the object's own when set). An expired matching entry is
  never rescued by an unexpired entry that does not match. A missing or unreadable expiry counts as expired. As in the policy, every active
  grant of the namespace must pass, and with none the write is refused. The gate's own PreSync wait Job is exempt exactly as in the policy
  (the same field allowlist, the pinned URL or the previous one, with or without the CA volume). It reads no `status`: `status.valid` stays
  the policy's check.
- **Audit first.** `grantExpiry.enforce: false` (the default once enabled) always allows. A write enforce would refuse gets a warning, and when
  the clock is the reason, the audit annotation `clearance.hangar.io/expired-grant` (`<namespace>/<grant>: <reason>`), so the API server's
  audit log lists exactly the writes enforce would refuse because of expiry (the writes the policy alone admits
  while an expired grant is still marked valid). The configuration is `failurePolicy: Ignore` in audit.
- **Option 0, hardening for the agent** (off by default): `ha.enabled` runs two agent replicas behind one `coordination.k8s.io` Lease (only the
  holder runs the loops; a holder that cannot renew within 10 s stops and exits; every grant, state, Application and namespace
  write goes through the lease's fence, refused once the lease is no longer surely held and given a deadline one retry period
  before the earliest takeover, so a replica that stalled past its lease and resumed cannot overwrite the new leader; the agent
  refuses a lease duration shorter than the renew deadline plus two retry periods), RollingUpdate, a PodDisruptionBudget (`minAvailable: 1`) and a
  topology spread. `statusHeartbeat` (for example `5m`) refreshes `status.checkedAt` of every valid grant once it is that old, so its age shows
  a stalled expiry pass. `alerts.enabled` renders a PrometheusRule and a PodMonitor: `ClearanceGrantStatusStale` (an active grant's
  `checkedAt` older than `alerts.checkedAtStaleAfter`), `ClearanceGrantExpiredButValid` (an active grant past `expiresAt` still valid: the
  I-44 state) and `ClearanceGrantExpiryNotSynced`. The grant times come from the webhook pods' `/metrics`, because a stalled agent cannot
  report its own stall.
- **An optional CREATE-only clock in the policy itself** (option 2'), off as shipped: the `createclock` variable of
  `providers/argocd/crd/admission.yaml` (the installer renders `true`). On a CREATE the API server stamps `metadata.creationTimestamp` with its
  own clock before admission runs, overwriting what the client sent, so the policy can refuse a CREATE after the grant's `spec.expiresAt`. It
  says nothing on an UPDATE, and every Argo CD re-sync is an UPDATE, so it is defence in depth, not the fix. It is stricter than the webhook:
  it reads only the grant's own expiry. Proven on envtest (`test_admission.py`, both modes); verify it live with a dry-run create
  under a grant whose `expiresAt` has passed before it is turned on.

**Guardrails.**

- **The chart refuses `gate.enforce: true` unless `grantExpiry.enabled` and `grantExpiry.enforce` are both true.** `gate.enforce` is the mode
  the policy's first binding runs in: the chart renders the policy and its bindings when `admission.enabled` is true
  (default false), and an installer that renders the policy itself runs the binding in this mode. The only override
  is `grantExpiry.acceptResidualRisk: true`, set knowingly. The same rule refuses the way back in the wrong order: the webhook cannot return
  to audit while the policy denies.
- **The narrowest scope the API allows.** `namespaceSelector: clearance.hangar.io/protected=true`, CREATE and UPDATE, `scope: Namespaced`,
  `resources: ["*"]` (no subresources), and `matchConditions`: Argo CD's application controller only (and any listed with `requireGrant: true`), no subresource, and not the resources
  the policy excludes (`clearancegrants`, core `events` and `endpoints`, `events.k8s.io` events, `endpointslices`, `leases`), so the agent can
  bootstrap and the control plane keeps writing. A ValidatingWebhookConfiguration has no `excludeResourceRules`, hence the conditions. Every
  expression is `has()`-guarded (a CEL error in a match condition refuses under `Fail`); each guard and each exclusion has a test, in CEL and
  on a real API server. Blast radius: Argo CD's controller, and any listed with `requireGrant: true`, writing to a protected namespace. Nobody else, no
  other namespace.
- **Fail closed, narrowly, at enforce.** `failurePolicy: Fail`, `timeoutSeconds: 3`, `sideEffects: None`, `matchPolicy: Equivalent`. A dead
  webhook closes the gate for protected namespaces, which is what "no active grant" already does under Deny: no new kind of outage. A pod
  whose grant cache has not synced, or has not heard from the API server for `maxCacheAge` (10 min), is not Ready, and refuses in enforce.
- **No credential, no writes.** The webhook is its own Deployment (`clearance-grant-expiry`, the agent's image with command
  `/grant-expiry`, never the agent's process) and its own service account, whose RBAC is `get`, `list`, `watch` on `clearancegrants`. It
  holds no Clearance token and calls no Clearance API. Two replicas, `maxUnavailable: 0`, a PDB (`minAvailable: 1`), spread across nodes and
  zones; the chart refuses enforce with fewer than two. On SIGTERM it reports not Ready and keeps answering for `--shutdown-delay` (5 s)
  while its endpoint is removed.
- **TLS is the core's scheme** ([tls.md](../tls.md)): a cert-manager Certificate, signed by the chart's own namespaced CA by default (a
  self-signed Issuer, a CA Certificate and a CA Issuer: nothing but cert-manager is needed, no trust-manager) or by a named Issuer or
  ClusterIssuer such as a shared cluster CA (`grantExpiry.tls.certManager.issuerRef`). cert-manager's CA injector writes the configuration's
  `caBundle` (`cert-manager.io/inject-ca-from`). Without cert-manager: `tls.certManager.enabled: false`, a `kubernetes.io/tls` Secret
  (`existingSecret`) and its CA (`caBundle`). The certificate is re-read when it changes, as the core's is.
- **Clock skew: none.** `grantExpiry.skew` (`--skew`, default `0s`) would let an entry live that long past its expiry; never negative. Entries
  expire on the webhook pod's clock, as they do on the agent's today.

**Rollout, and why the order matters.** `failurePolicy: Fail` refuses only an unreachable webhook, not an audit-mode allow, so a pod still in
audit would let an expired grant through after the policy went to Deny. The order:

1. `grantExpiry.enabled: true` (audit). Watch the warnings and the `clearance.hangar.io/expired-grant` annotations; nothing is refused.
2. `grantExpiry.enforce: true`. The Deployment rolls to `--mode=enforce`; its readiness probe asks for that mode (`/readyz?mode=enforce`), so
   a pod still in audit is not Ready. Sync waves order it: the certificate (`grantExpiry.syncWaves.certificate`, 0), the Deployment, its
   Service and PDB (1), then the configuration (2), so `Fail` takes effect only once every pod enforces. From here the webhook alone refuses
   what the policy would refuse on matching and expiry, so flip it only after audit was clean.
3. Only then `gate.enforce: true`: the policy's binding to Deny. It belongs in a later wave than the configuration (or a later sync).

**Leaving enforce runs in reverse, as two separate changes**: `gate.enforce: false` first (the policy stops denying); only after that has
synced, `grantExpiry.enforce: false` (the webhook returns to audit and `Ignore`). The chart refuses a render with the policy in Deny and the
webhook not enforcing. Sync waves are one fixed order and cannot reverse on the way down, hence two changes.

**Settings** (`charts/clearance-argocd-agent`):

| Value | Default | Meaning |
| --- | --- | --- |
| `gate.enforce` | `false` | The policy's mode: Warn when false, Deny when true. Rendered by the chart when `admission.enabled` is true, otherwise as the installer runs it; `true` needs the webhook enforcing (above) |
| `grantExpiry.enabled` | `false` | Render the webhook (nothing renders when false) |
| `grantExpiry.enforce` | `false` | Enforce and `Fail`; false is audit and `Ignore` |
| `grantExpiry.acceptResidualRisk` | `false` | The recorded override of the `gate.enforce` rule |
| `grantExpiry.replicas` | `2` | At least 2 to enforce |
| `grantExpiry.timeoutSeconds` | `3` | The API server's call timeout (1 to 30) |
| `grantExpiry.skew` | `0s` | Clock-skew allowance |
| `argocd.additionalApplicationControllers` | `[]` | The cluster's other Argo CD application controllers, each `{serviceAccount: <namespace>/<name>, requireGrant: false}` (from 0.77.0; below). Needs `admission.enabled` |
| `grantExpiry.argocdUser` | the controller `argocd.applicationControllerServiceAccount` names, or without it `system:serviceaccount:<argocd.namespace>:argocd-application-controller` | The gated controller, as the webhook is given it. One username; it does not replace the additional controllers |
| `grantExpiry.maxCacheAge` | `10m` | Not Ready (and refusing in enforce) after this long without word from the API server; one unit, above 330 s (a quiet watch's length) |
| `grantExpiry.syncWaves` | `{certificate: "0", deployment: "1", webhook: "2"}` | Must ascend |
| `grantExpiry.tls.*` | cert-manager, own CA | As the core's `tls.certManager.*`; or `existingSecret` and `caBundle` |
| `waitJob.previousImage` | empty | The previous wait image, also accepted by the policy's exemption, the webhook and the agent's exception scan for one release after `waitJob.image` changes; a held wait Job still on it is neither refused nor reported as out-of-band. Any other image still is. Empty: only `waitJob.image`. Ignored while `waitJob.image` is empty |
| `waitJob.previousURL` | empty | The previous core URL, also accepted by the policy's exemption, the webhook and the agent's exception scan for one release after `waitJob.url` changes; a held wait Job still carrying it is not reported as out-of-band. Any other URL still is. Empty: only `waitJob.url` |
| `exceptions.ignoreManagers` | empty | Field managers whose writes the exception scan does not report as out-of-band (the agent's `--ignore-manager`, repeated). An object with no stamp whose newest write is by one of them is skipped (a stamped object is still checked against its grant); the scan logs how many objects it skipped, so the skip is not silent. A field manager name is supplied by the writing client and is not authenticated: anyone who can write to an object in a protected namespace can use a listed name, and that write is then not reported. List a manager only when write access to the protected objects is limited to that controller. On OpenShift the example sets `openshift.io/image-registry-pull-secrets_service-account-controller` and `service-ca-operator` |
| `waitJob.statusURL` | empty | The base URL `clearance-wait` reads `/readyz` from: the core's `<core name>-status` Service, `http://<core name>-status.<namespace>.svc:<port>` when the wait runs in the core's cluster. When set, the wait Job may carry `CLEARANCE_STATUS_URL` with exactly this value, in the policy's exemption, the agent's exception scan and the webhook (`--wait-status-url`); a Job with any other status URL is refused. Set the plugin's `CLEARANCE_STATUS_URL` to the same value. Empty: no pin; the policy and the Job are as before |
| `ha.enabled` | `false` | Two agent replicas behind a leader Lease, a PDB, a spread |
| `statusHeartbeat` | empty | Refresh `status.checkedAt` this often (e.g. `5m`); with alerts, one unit, positive and below `alerts.checkedAtStaleAfter` |
| `alerts.enabled` | `false` | PrometheusRule and PodMonitor; needs `grantExpiry.enabled` and `statusHeartbeat` |

**Further Argo CD controllers (CF-46).** The policies and the webhook match the controllers the values name, and no other. A second
instance that is not listed can, with RBAC, delete a protected Namespace, take its label off, or write what no grant lists.
Every entry of `argocd.additionalApplicationControllers` is matched by `clearance-argocd-limits`: it may not delete a protected
Namespace or take the label off, nor write a subresource, Endpoints or EndpointSlices in a protected namespace. An entry with
`requireGrant: true` is also matched by `clearance-protected-writes` and by this webhook, so its creates and updates there need the
stamp and a live grant. A listed controller is limited, not gated: the agent does not switch, register or clear its Applications.
The policies do not cover a delete of an ordinary object by any controller, the gated one included.
`rules.platformGitops.subjects` in the observer chart is attribution only and is set separately. The render refuses a malformed
name, a duplicate, the gated controller, the agent's own service account, and any entry while `admission.enabled` is false; an
empty list renders exactly what it did before. How to list them:
[install-argocd-plugin.md](../install-argocd-plugin.md), "More than one Argo CD on the cluster".

The webhook's flags (`/grant-expiry --help`): `--mode`, `--argocd-user` (`CLEARANCE_ARGOCD_USER`; one username, or from 0.77.0 several separated by commas, where an empty element is a start error), `--skew`, `--grant-api`, `--listen` (`:8443`, POST `/validate`),
`--probe-listen` (`:8080`: `/healthz`, `/readyz`, `/metrics`), `--tls-cert-file`, `--tls-key-file`, `--max-cache-age`, `--wait-image`,
`--wait-url`, `--wait-previous-url`, `--wait-previous-image`, `--wait-host-alias`, `--wait-ca-configmap`, `--wait-pod-ids` (set from `podSecurity.ids`), `--shutdown-delay`. `--wait-previous-image`
(`CLEARANCE_WAIT_PREVIOUS_IMAGE`, empty by default; the agent has it too, from the same `waitJob.previousImage`) is the one image beyond `--wait-image` the webhook's exemption and the agent's exception scan accept; the policy's exemption is rendered with the same two images. `--wait-previous-url` (`CLEARANCE_WAIT_PREVIOUS_URL`, empty by default) is the same for the core URL, on the webhook and the agent, from `waitJob.previousURL`. The agent's new flags: `--leader-elect`,
`--leader-lease`, `--leader-lease-duration`, `--leader-renew-deadline`, `--leader-retry-period`, `--identity` (`POD_NAME`),
`--status-heartbeat`.

**Not verified:** none of this has run on a cluster. Unverified: the webhook's latency under Argo CD's sync bursts on a real cluster (the
decision is an in-memory lookup), cert-manager's CA injection timing on the first install (the configuration is applied in audit, `Ignore`,
long before it becomes `Fail`), and the CREATE-only clock on a production API server (proven on envtest 1.36.2 only).
