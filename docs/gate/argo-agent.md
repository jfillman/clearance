---
summary: "The Argo CD agent that applies grants and reports outcomes, how it finds the active grant, and its cluster-wide scope."
brief: >-
  The Argo CD agent reads the signed grant feed, makes a grant active in the cluster and reports exceptions and
  deploy outcomes back to the core. The page explains how it finds the running tree and the active grant, a gap
  seen in a live install, and the cluster-wide scope that replaces a list of protected namespaces. The
  grant-expiry webhook, the clock the admission policy lacks, has a page of its own. Live checks owed are named
  in each section.
audience: [operate, author]
depth: 3
component: gate
---

# The deployment gate: the Argo CD agent

*Following along? Go back to [step 7](../start/follow-along.md#step-7).*

The grant-expiry webhook has its own page: [the grant-expiry webhook](grant-expiry-webhook.md).

## The Argo CD agent (Built) {#the-argo-cd-agent-g-argo-3-built}

Status: **Built**; tested against a fake Argo CD (`internal/providers/argocd/agent`, `go test`) and **passing the provider
conformance suite** as `argocd-agent` (with the plugin: `TestArgoConformance` in `providers/argocd/cmp`; see
[the provider protocol](../provider-protocol/conformance.md#the-gates-adapters-g-tf-7-g-argo-9)). In **Warn mode** (the
admission binding's `validationActions`) admission warns about what a grant does not list and refuses nothing; only a
Deny binding enforces. The binding only warns: the grant-expiry webhook, once `grantExpiry.enforce` is on, can still refuse a write under an expired grant
while the binding is in Warn ([below](grant-expiry-webhook.md#the-grant-expiry-webhook-i-44-built)). The numbered proof below is **Unverified** by this repository (its steps were
not run for this change). One controller on the protected cluster, one replica by default (two behind a leader Lease with
`ha.enabled`, [below](grant-expiry-webhook.md#the-grant-expiry-webhook-i-44-built)), three loops. It holds no key and
decides nothing; its credential is the pod's projected service-account token (audience `clearance`), read fresh for
every request. Provider identity `argocd-agent/<version>` is in `source.provider` of every record it posts, and the core's verified
`provider` is `argocd-agent` with the registered version.

| Loop | Every | Does |
| --- | --- | --- |
| **Grant sync** | 30 s | `GET /v1/keys` (cached 5 min, refetched on an unknown key id), `GET /v1/grant-feeds/<cluster>`, and `GET /v1/clearances/<id>` once for a tier 0 clearance in a protected namespace; verifies the feed (signature, issuer, cluster, freshness, seq within its epoch), that the tokens beside it are exactly its entries, and each token (signature, expiry, cluster); then writes one `ClearanceGrant` (`clearance.hangar.io/v1`) per cleared change and namespace its objects name, whether or not the namespace is labelled protected yet (in a protected one only if the clearance [fits it](#a-clearance-must-fit-the-namespace)); `spec.objects` is every object of the tree keyed `<group>/<kind>/<name>` (an empty group for core kinds) to `{rendered, changed}`; labels exactly the newest cleared grant of a namespace `clearance.hangar.io/active=true` and lists on it, in `spec.carried`, the namespace's other live cleared trees (the running tree stays admissible, [below](#the-running-tree-and-the-active-grant)); sets `status.valid` (with `reason`, `checkedAt`); and deletes the grants no entry names |
| **Outcomes** | a watch | Lists and watches Applications in the Argo CD namespace whose project is protected; for each finished operation (`Succeeded`, `Failed`, `Error`) posts one `deploy.outcome` (`source.operation` is `<Application UID>@<operation startedAt>`; "The outcome's key and the core" below has its `source.event_id`), carrying the sync phase, `observed_revision` and `revisions`, health and sync status, and the applied tree digest (`outcome.digests.sha256`, `change.tree`), `change.id` and `change.release.id` read from the `clearance.hangar.io/tree`, `/grant` stamps and the configured release annotation (`applicationAnnotations.releaseId`) of the live objects Argo tracks to the Application, without the gate's own wait Job (`mixed_stamps: true` and no digest when they disagree). For an operation that did not succeed, only the objects that it wrote count (`Synced` in Argo CD's result). If they do not name exactly one change, the outcome has no change id, tree or release. It never has a digest, because a part of a tree is not the tree. When the applied objects carry a tree and no change id, because Argo CD applied the render it had kept from the hold, the agent takes the id from the signed clearance for the same cluster, environment, app and tree that lists these objects at their hashes and was decided before the operation ended. If more than one fits, it takes the one whose commit was synced, else the one decided last. If none fits, the outcome has no change id; when one fits but was decided later, the log has both times, since the clocks of the core and of Argo CD can differ. While the grant feed cannot be read, such an outcome waits, for 10 minutes after the operation at most |
| **Exceptions** | 60 s | For every object of the scanned kinds in a protected namespace, and with the opt-in on in every namespace an Application opts into before its first clear (below) (not those a controller owns, nor `kube-root-ca.crt` and the `default` service account, nor one of the gate's own two wait Jobs (the PreSync hook, and the one that is no hook) or the ConfigMap that the second one reads, when it is exactly what the plugin injects: the same field allowlist as admission's exemption, against the pinned image, core URL and host alias of the chart's `waitJob` values; with `waitJob.previousImage` set, the previous pinned image too, for the one release of a wait-image rollover; a Job that only copies its name is reported): no `clearance.hangar.io/rendered` stamp; a stamp no valid grant of the namespace lists for that object; or, when Argo CD's client-side apply left `last-applied-configuration`, content whose hash (without the tracking id and the gate's annotations) is not the stamp. Posts `deploy.exception` (`out-of-band`; `result` says which) once per finding, one record per namespace, reason and writer (the newest field manager); an object with no stamp whose newest write is by a field manager listed in `exceptions.ignoreManagers` (default none) is not an exception (a stamped object is still checked against its grant, whoever wrote it), and the scan's log line counts the objects it skipped for that reason; a finding that goes away is forgotten and reported again if it returns. A failed sync whose message is the admission policy's refusal (`ValidatingAdmissionPolicy` or `clearance.hangar.io` in the operation or a resource message) is reported once per operation with `result` "sync refused by the admission policy" |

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

**Namespace invariants** (with a Deny binding the API server resolves `paramRef` before `matchConditions`, so a
protected namespace with no active, valid grant refuses every matched write; a second active grant is refused). The
agent keeps them, and the tests hold it to them (`TestGrantSync`, `TestARotationThatFailsKeepsTheActiveGrant`):

1. **The grant comes before the label.** The agent writes a namespace's grant whether or not the namespace is labelled
   `clearance.hangar.io/protected=true`. With the [opt-in](annotation-opt-in.md) on, the agent itself labels the destination namespace of an
   Application it switched, once the merged grant there is active and valid, and takes off only a label it set. With the opt-in off, the agent
   never labels a namespace. An operator who labels one does so only after
   `kubectl get clearancegrants.<domain> -n <ns> -l '<domain>/active=true'` shows one with `true` under `VALID`.
   `<domain>` is the install's `productDomain`, or the group that a `grantAPI` of its own names. In
   steps 1 and 2 of [a move to a new domain](../product-domain.md#the-migration-of-a-running-install) there are grants under
   both domains, and a policy reads each: run the command once for each domain. An empty list means that no grant was found
   under that domain.
2. **Exactly one active grant per namespace; rotation in a fixed order.** (The active grant also carries the other live
   trees, `spec.carried`; the grant held active until the flip keeps its carried list, so the running tree is admitted right
   up to the flip.) Write the new grant (not active), mark it
   valid, then per namespace deactivate the old and at once activate the new, two consecutive calls with nothing
   between. A namespace is under two active grants never, and under none only between those two calls (the policy
   refuses writes there and Argo CD retries). If the new grant cannot be written or validated, the old stays active.
3. **Only revocation, expiry and a clearance that [does not fit](#a-clearance-must-fit-the-namespace) leave a namespace with none.** A grant whose token left the feed (revoked, superseded) is
   deleted and one past `spec.expiresAt` is marked invalid and deactivated: that is the gate closing, by design, and the
   namespace refuses until the next clearance. A replaced version that runs, or [may run](#is-a-replaced-version-in-use), is
   still in the feed and keeps its grant.

### A clearance must fit the namespace

The core decides over the environment that a change names. It does not know which namespaces belong to which environment, so the agent
compares the two. In a namespace labelled `<domain>/protected=true` it writes no grant from a clearance that is

- **for another environment than the namespace's `<domain>/environment` label says.** Upper and lower case do not matter;
- **for an environment that the core does not protect.** There the core clears every change at tier 0. So for a tier 0 clearance the
  agent reads what the core stored with the change, `protected` in `GET /v1/clearances/<id>` of clearance-api, once for each clearance.
  The answer is not signed, as the feed is, but it can only leave a grant that the signed feed allows, or take it away.

Such a clearance is in no grant of the namespace: not the active one, not as a carried tree, not in a merged grant, and not for the
Namespace object. A grant that is there already goes on the next pass. The change's objects in other namespaces keep their grants.

**The sync itself is not stopped here.** The change is cleared, so the plugin renders it, and the agent does not report it as granted:

- a change that was cleared at once has no wait Job. Its sync begins as always;
- a change that was held has one. After the approval it waits for the grant for `--granted-timeout` (2 minutes by default), then
  [ends with exit 0 and a warning](plugin.md#the-presync-wait), and the sync goes on.

With `gate.enforce: true` (`Deny`) admission then refuses the objects and the sync fails. Without it (`Warn` and `Audit`) the objects **are
applied**, with a warning and an entry in the audit log, and the exception scan reports them as `out-of-band`.

The agent logs the reason and posts one `deploy.exception` for the change: kind `attempted-refused`, `result` "no grant: the clearance
does not fit the protected namespace", and the reason in `detail`. The change stays cleared.

**When the agent gets no answer about a tier 0 clearance**, it writes no new grant from it in a protected namespace. A grant that the
change has there stays and is renewed, and the next passes ask again, in turn when there are many. An answer "not found" counts as none. The agent logs once for a
change `no new grant in a protected namespace from a change that was cleared at tier 0`, with the path and the error. An agent in
another cluster needs a route to that path: [test it](../upgrade/notes-by-release.md#grant-fits-namespace). The reads of one pass take 10
seconds at most, and the other grants do not depend on them.

**When the agent cannot list the protected namespaces**, it cannot say what fits. It then writes no new grant and renews none, and a grant
pass only takes away: a change that is no longer in the feed loses its grant, its carried entry, its Namespace entry and its part of
a merged grant. When that change had the active grant, nothing takes its place, and with `Deny` the namespace refuses every write until
the list works again. The other grants run out at their expiry, 15 minutes after the last renewal at most with the default token
lifetime. What you see and do:

- the agent logs once `no new grants until the protected namespaces can be listed, and the existing ones run out at their expiry`, with
  the API server's error. The exception scan needs the same list and logs `listing the protected namespaces` on each of its passes.
  The agent's [metrics](trust-model.md#the-agents-metrics) do not show it: the feed itself is read and verified;
- if the error is `403`, the service account has no right to `list` namespaces. The chart's ClusterRole has given it in every mode since the
  chart's first version, 0.33.0. Test it, and install the chart's role again or add the right to your own. This must say `yes`:
  `kubectl auth can-i list namespaces --as=system:serviceaccount:<agent namespace>:<service account>`;
- for any other error look at the API server, and at the way from the agent's pod to it;
- it logs once `the protected namespaces can be listed again`, and the same pass writes the grants.

**Label every protected namespace with its environment.** Without the label the agent compares no environment, because its own
`environment` setting is only a default. It then refuses only a clearance for an environment that the core does not protect, and one for
**another environment that the core protects** gets a grant. The agent logs one warning for each such namespace at its start, and again
when a label goes away.

**Not covered:** The app is not compared: limit with Argo CD projects which namespaces an application may write to. The project (`destinations`)
stops the sync, not the grant. A namespace without the protected label takes every clearance, since no policy reads its grants.

### Is a replaced version in use?

After each grant pass the agent sends the core the changes that its grants list (`PUT /v1/grant-reports/{cluster}`). A new head can
replace a version before the core knows whether that version was applied. The core then keeps the older version's token and names the
change in its answer, in `asked` ([the rules](exceptions.md#the-state-machine)). In the same pass the agent:

1. reads what the last sync of each Application wrote, and lists the live objects in each namespace of that change's token, of every
   kind that the exception scan reads,
2. looks for the change's tree in their `<domain>/tree` stamps. Objects that a controller made and the gate's own wait Job do not
   count: a ReplicaSet can carry the stamps of an earlier version. A Namespace that the change renders counts,
3. sends the report again with `in_use`: `true` or `false` for each change,
4. after a `false`, reads the feed again and removes the grant.

The answer is about what runs. It is given for a version whose clearance [does not fit](#a-clearance-must-fit-the-namespace) too, and a `true`
gives that version no grant.

Without a stamp the answer is `false`, except in three cases, where the agent gives no answer and tries again on the next pass:

- one kind in one of those namespaces, such a Namespace, or the Applications cannot be read. The agent logs the error;
- a sync wrote objects of that change, and all of them are of kinds that the agent does not look at, such as a Secret, a ClusterRole or
  a custom resource. That sync can be this version's, and it may have only begun;
- a sync of that Application still runs and names no object of the change that the agent looks at. It can be this version's, before its
  first write or in the middle of a step: Argo CD says what a step wrote only after the step. It can also be a later version's that
  waits for its own grant. A sync of another Application that deploys to a namespace of the change counts as well, so a long one
  delays the answer too.

The grant stays meanwhile, for at most 15 minutes of reports and not past the change's horizon. An agent that answers sends `in_use` in every report, empty when nothing is asked. A
core before 0.82.0 does not know the field and refuses the report; the agent then sends it without.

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

- **Revoked, superseded, exception, or the horizon passed** (the running version has no horizon,
  [tokens.md](../core/tokens.md#nonce-replay-and-a-new-head))**:** the change's token leaves the signed feed, and the next grant
  sync (30 s) writes the active grant without it. This is the same lag a revoked grant has today (its `ClearanceGrant` is
  deleted on the next pass).
- **Expired:** each entry has its own `expiresAt` (the token's), and the agent drops the entry on its own clock every
  pass, **whether or not the feed can be read**, so a carried tree cannot outlive its clearance because the active
  grant is still valid. The admission policy has no clock; it never reads `expiresAt` (the
  [grant-expiry webhook](grant-expiry-webhook.md#the-grant-expiry-webhook-i-44-built) does, on every write it sees).
- The agent carries at most 16 changes; another namespace's trees are never carried. When there are more and the namespace is protected, it
  reads the live objects there and carries the versions that their `<domain>/tree` stamps name first, for every Application there, and then the
  newest by decision time. It reads the kinds that the exception scan reads, so a version made only of other kinds, such as Secrets or
  custom resources, is not put first. When it cannot read them all, it logs the error. The versions that it did see still come first, then the trees
  that the active grant already lists, then the others. In a namespace that is not protected it takes the newest. A stamp only changes the order: a tree without a live clearance is never carried, and neither is one whose clearance
  [does not fit the namespace](#a-clearance-must-fit-the-namespace), also when it runs: it takes none of the 16 places. Up to 8 of the 16 can
  be changes that are there only for their Namespace, so a running version can still be left out when more than 8 run. The merged
  grant puts each application's newest tree into its own objects, so there the limit applies only to older trees.

What this admits, and what it does not: the running tree, a tree that was cleared and has not merged, and a tree
rolled back to (any of them still within its clearance: for the running tree until another one is applied, for the
others up to the 7 day horizon, and for none of them once it is revoked). It is not "any tree cleared before": an old tree is admissible exactly while its clearance is live, and each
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
  change ([below](grant-expiry-webhook.md#the-grant-expiry-webhook-i-44-built)). Each of these is a break-glass act: undo it and confirm one active, valid grant
  (`kubectl get clearancegrants.<domain> -n <ns> -l '<domain>/active=true'`, with `<domain>` as
  [above](#the-argo-cd-agent-g-argo-3-built)) before enforcing again.

The admission policy is `providers/argocd/crd/admission.yaml` and the CRD is
`clearancegrant-crd.yaml`; both changed here (the third validation and `spec.carried`), so a deployment that renders its
own copies must re-render them to match before the Deny flip, and the agent image must be at this version first (an older agent writes no
`carried`, so the policy behaves as before).

**Break-glass.** The agent reads `GET /v1/breakglass?cluster=<c>` (it is a registered provider). It reports exceptions
inside a window like any other, names the window in `exception.detail`, and the core tags the record with it
(`breakglass`, verified). Break-glass does not silence the scan: a change in the glass is still an exception.

**The outcome's key and the core.** The core answers a repeated outcome idempotently for a provider that names its own
event (`source.event_id`, [evidence.md](../evidence.md)), and the agent does: each `deploy.outcome` carries
`source.name: argocd-agent` and `source.event_id`, the operation's name when that is printable ASCII of 1 to 256 bytes, otherwise its
SHA-256 hex. The name is `<app UID>@<startedAt>@<finishedAt>@<hash of the revisions>`, because Argo CD's times are whole seconds and two
syncs can start in the same one. Before 0.82.0 it ended after `startedAt`, and the second of two such syncs had no outcome. In two rare
cases Argo CD writes the end of one sync again (its controller fails just after the first time, or two controllers work on the
Application at once): that is a second outcome. The later one counts, so after a failed one the change can read as not applied until its
next good sync; its grant stays. The same operation has the same id on every replica and
after every restart, so an outcome posted twice (a new leader that reloaded state the old one had not saved, or
`--repost-on-start`) is one record: the second answer is `duplicate: true` with the first record's reference, and the agent
treats it as done. An outcome reported before 0.82.0 is the exception: it has the shorter name, so `--repost-on-start` records it a second
time until its Application has synced again (the changelog of 0.82.0). A repeated `deploy.outcome` also tells the attestation signer again
with the first record, so an outcome whose first answer was lost is still attested (the signer skips a change it already attested). The
agent also keeps what it posted in its state ConfigMap
(`clearance-argocd-agent-state`: the feed epoch and seq, the last operation posted per Application, the exceptions
reported), writes it only after the core answered, and a restart does not repost unless `--repost-on-start` is set.

**What the CMP and the CRD must agree with** (the agent holds them to nothing it cannot check):
the CRD the admission policy ships with (`--grant-api`, default `clearance.hangar.io/v1`, `providers/argocd/crd`): `spec` as `subject`,
`expiresAt`, `clearance`, `objects` (a map); the active label; the stamps' names above; and that a stamp has the
value of the token's `objects[].rendered` for the object, which is the object's `render.ObjectDigest` (a `sha256:`
prefix is accepted when comparing, but the grant lists the token's value as it is, and admission compares it to the
stamp literally).

**Deploying it** (the values to set on the core and API deployments):

| Where | Value |
| --- | --- |
| `clearance-core` `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` | add `clearance-system/clearance-argocd-agent` (the service account the agent chart settled on; Argo's is `argocd-apps/argocd-application-controller`) |
| `clearance-api` `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` | add `clearance-system/clearance-argocd-agent` |
| `clearance-api` `api.feedReaders` | `{principal: workload/clearance-system/clearance-argocd-agent, cluster: workload}` |
| `CLEARANCE_PROVIDERS` | `argocd-agent`, principal `workload/clearance-system/clearance-argocd-agent`, `kinds: [deploy.outcome, deploy.exception]`, `protection: ["workload/clearance-system/clearance-argocd-agent=workload"]` (without the entry its reports [may not count](../upgrade/notes-0-80-to-0-81.md#reports-own-cluster)) |
| HTTPRoute | `Exact /v1/records`, `/v1/breakglass` on the core's host; `/v1/keys`, `/v1/grant-feeds/*` and, from 0.82.0, `/v1/clearances/*` on clearance-api's |

The chart `charts/clearance-argocd-agent` (values: `cluster`, `apiURL`, `coreURL`, `argocd.namespace`,
`argocd.projects`, `scope`, `protectedNamespaces`, `hostAliases`, `networkPolicy`; and, all off by default, `gate.enforce`, `grantExpiry`,
`ha`, `statusHeartbeat` and `alerts`: [the grant-expiry webhook](grant-expiry-webhook.md#the-grant-expiry-webhook-i-44-built)), the image
`ghcr.io/my-org/clearance-argocd-agent` (the agent, and the webhook's `/grant-expiry`).

**Proof on a protected cluster** (Unverified until run; an operator runs it, with the agent deployed, the namespace
`app-<x>-prod` labelled `clearance.hangar.io/protected=true`, the grant CRD and admission policy installed):

1. `kubectl -n clearance-system logs deploy/clearance-argocd-agent` shows a feed accepted, no `refused`.
2. Clear a change for the app (a tier 0/1 PR merged, or `clearance register` then clear). Within 30 s
   (plus the feed's re-sign): `kubectl get clearancegrants.<domain> -A -l app.kubernetes.io/managed-by=clearance-argocd-agent
   -L '<domain>/active'` lists `<change id>` active, `status.valid` true. Record the time of the clear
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
