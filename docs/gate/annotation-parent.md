---
summary: "How an opted-in Application behaves under an app-of-apps or ApplicationSet parent, the parent-source annotation, and the merged grant."
brief: >-
  An Application created by an app-of-apps or an ApplicationSet is reset to what git says, which Argo CD reads as
  drift. The page states what the parent must say so a switched Application is kept, how a switched Application
  follows its parent through the parent-source annotation, and how the agent builds the clearance-merged grant per
  namespace from the signed feed it has already verified. Examples of both parent shapes are given.
audience: [operate, author]
depth: 3
component: gate
---

# The Argo CD plugin: the parent, the merged grant and what a crash leaves

## What the parent must say

An Application created by an app-of-apps, or by an ApplicationSet, is reset to what git says. Argo CD reads that as drift and,
with self-heal, puts the original back; the agent would switch it again, and so on. The card's answer is an `ignoreDifferences`
entry, and it has to be on **the parent**:

```yaml
# the parent Application (the app-of-apps)
spec:
  syncPolicy:
    syncOptions: [RespectIgnoreDifferences=true]
  ignoreDifferences:
    - group: argoproj.io
      kind: Application
      jsonPointers: [/spec/source, /spec/sources]     # optionally with `name:` for one child
---
# or, when an ApplicationSet creates the Application
spec:
  ignoreApplicationDifferences:
    - jsonPointers: [/spec/source, /spec/sources]
  preservedFields:
    annotations: [<domain>/switched]   # the key the migration step writes (step 1: the legacy prefix's; step 2: either)
  template:
    metadata:
      annotations:
        <domain>/protect: "true"     # the opt-in itself lives in the template, not on the generated Application
```

`RespectIgnoreDifferences=true` matters: `ignoreDifferences` alone only hides the difference from the comparison, and any sync of
the parent would still write the original over the switched source. The annotation `<domain>/switched` is not in git, so
Argo CD leaves it alone; the `<domain>/protect` annotation, if it is in git, is not ignored and stays what git says.

**An ApplicationSet needs one more entry, and its annotations are not the app-of-apps's.** An app-of-apps leaves an annotation that
is not in git alone. An ApplicationSet does not: its controller sets a generated Application's annotations to the template's
(plus the ones it preserves: refresh, hydrate and notification state), so an annotation added to the generated Application by hand
or by the agent is removed on the next reconcile (Argo CD v3.5.0, `applicationset_controller.go`: `found.Annotations =
generatedApp.Annotations`; the controller reconciles again whenever one of its Applications changes). Two consequences:

- the opt-in annotation (`clearance.hangar.io/protect`) must be in the template (as above). One added to the generated Application
  with `kubectl annotate` is dropped at once, and the opt-in with it;
- the agent's own marker (`clearance.hangar.io/switched`) must be listed under `spec.preservedFields.annotations`. Without it the
  controller removes the marker after the agent writes it; the agent then sees an Application on the plugin whose marker has only
  one half (see "The marker has two halves"), calls it its own no longer, and **leaves it on the plugin** (it cannot restore it, and
  an opt-out has nothing to put back): the checks on the parent below do not look for this entry. (Read from the code of both Argo CD and
the agent; **Unverified** on a live cluster until the opt-in is first run.)

`ignoreApplicationDifferences` also stays in force after the opt-out: the restored source is what the plugin's `sources` parameter
held (the snapshot the agent took when it switched the Application, or the last parent-source value it followed; see "A switched
Application follows its parent" below), and a later change to the template's source is not applied to the live Application until the Application
is deleted and generated again (or the entry is removed). Deleting the Application also deletes its managed workloads, because the generated
Application carries the resources finalizer unless the ApplicationSet sets `syncPolicy.preserveResourcesOnDeletion: true`: prefer removing the
entry. Scope the entry with `name:` to the Applications that opt in.

**This check is a guard against fighting the app-of-apps, not a security boundary.** The tracking annotation and the instance label are
written by whoever created the child, so a child can name a parent of its own making. The check prefers an owner reference to the labels,
and refuses a parent that is itself tracked by the child (a cycle), but anyone who can create an Application can still build a parent that
passes it. What protects a namespace is the grant and admission, not this check.

**The agent does not edit the parent.** An app-of-apps is itself owned by git, so a live edit would be reverted by the Application
above it or would start the fight the entry exists to prevent, and giving the agent `patch` on every Application and
ApplicationSet it must not touch widens its RBAC for nothing. It does the check instead: before it first writes an Application it
finds the owner (an `ApplicationSet` owner reference; else the Application named by Argo CD's tracking annotation or the
`app.kubernetes.io/instance` label) and reads it. If the entry is missing (the pointers, the `RespectIgnoreDifferences=true` option,
the owner not readable, or an owner in another namespace) the Application is **not switched**, and the state ConfigMap's status for
it names the owner and what is missing, e.g. `blocked: the parent Application root has no spec.ignoreDifferences entry for group
argoproj.io, kind Application, jsonPointers /spec/source and /spec/sources: it would put the original back`. The operator adds
the entry above to the parent's source in git; the next pass switches the Application.

**What the entry costs.** While an Application is opted in, an edit to its `spec.source` in the parent's git
(a chart version bump, say) is ignored: the live Application keeps the sources it was switched with and the parent shows `Synced`.
**The fix is the parent-source annotation** (next section): a parent that sets it on each child has its source changes followed.
The manual procedure below is for a parent that does not set it. To change them, the parent's ignore entry has to be out of the way while the new source is written, because the entry stays in force
after an opt-out and the restored source is only the snapshot taken at the switch. Under an **app-of-apps** (turn off automated sync on the child, in the parent's git, and wait until the live child shows it
off before step (1); if the parent ignores `/spec` or `/spec/syncPolicy` the git change cannot reach the child: first replace an
entry with no `name:` by entries scoped by `name:` to each child (as below), then narrow only this child's entry to
`/spec/source` and `/spec/sources`, so no sibling's sync policy changes; restore it only once the child is on the plugin again, not when step (6) adds the annotation, since the
agent switches on a later pass: step (4) writes the new source and an automated sync would deploy it before the switch): (1) remove the annotation and
wait until the original is put back; (2) remove the parent's `ignoreDifferences` entry for `/spec/source` and `/spec/sources`; (3) edit the
child's source in the parent's git; (4) sync the parent and wait until the child shows the new source; (5) restore the entry; (6) annotate
again (the agent refuses to switch while the entry is missing). Under an **ApplicationSet** (turn off automated sync on that child for the whole procedure, through the template, for
example a per-child generator value its `syncPolicy` reads: a hand edit of the child's `spec.syncPolicy` is reverted by the
controller on its next reconcile. Wait until the live child shows automated sync off before step (1), and restore it only once
the child is on the plugin again (the agent switches on a pass after the annotation returns). While the child's ignore entry is out of the way the controller writes whatever source the
template holds, which may be an intermediate one, and an automated sync would deploy it): (1) remove the opt-in annotation from the
changed child only and wait until its original is put back. The annotation in a shared template opts in every child, so removing it
there opts them all out: make it per child first with a template condition on a generator field (do not split the
ApplicationSet to get there: deleting the original deletes its generated Applications, and with the default resources
finalizer their workloads too) and
remove it only for the child being changed; (2) remove the `ignoreApplicationDifferences` entry and wait for the controller to write the
template's source; (3) edit the source for that child only (a per-child generator value the template reads, not the
literal template source, which every child and every new child would take) and wait until the edited source is on the generated Application; (4) put the entry back and
add the annotation again. Without that order a new opt-in switches the old snapshot, and the parent can still show `Synced`. Without the annotation the agent does not
adopt the new sources: it has no way to read the parent's rendered manifest. **If the entry has no `name:` it covers every child of the parent**:
before step (2) replace it with entries scoped by `name:` to each child that stays opted in, keep those through the sync, and only the changed
child's entry is out of the way; otherwise the sync writes the original source over every other switched child.

## A new child in the adoption form

A parent can create a child in the [adoption form](annotation-opt-in.md#a-new-application-held-from-its-first-version) (Beta, new in 0.81.0): the child
renders nothing until the agent has switched it, so automated sync can be on from the start. The parent needs the same entries as for any other
child that is switched ([What the parent must say](#what-the-parent-must-say)). Without them the agent does not adopt the child, and its status
names what is missing.

The parent writes the real sources twice: in the form's `sources` parameter, for the creation, and in the
[parent-source annotation](#a-switched-application-follows-its-parent-the-parent-source-annotation-cf-19), so that later changes reach the child.

**App-of-apps.** The child's manifest in the parent's git:

<!-- adoption form example: app-of-apps -->
```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: web-prod
  namespace: argocd
  annotations:
    <domain>/protect: "true"
    <domain>/parent-source: >-
      [{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/web","targetRevision":"2.0.0"}]
spec:
  project: tenants
  source:
    repoURL: https://git.example.test/org/gitops.git
    path: charts/web
    targetRevision: 2.0.0
    plugin:
      name: clearance
      parameters:
        - name: adopt
          string: "true"
        - name: sources
          string: >-
            [{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/web","targetRevision":"2.0.0"}]
  destination:
    server: https://kubernetes.default.svc
    namespace: app-web-prod
  syncPolicy:
    automated: {}
```

**ApplicationSet.** The source stands once, in a generator value, and `templatePatch` writes it to the three places:

<!-- adoption form example: applicationset -->
```yaml
apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata:
  name: tenants
  namespace: argocd
spec:
  goTemplate: true
  goTemplateOptions: ["missingkey=error"]
  generators:
    - list:
        elements:
          - name: web
            source:
              repoURL: https://git.example.test/org/gitops.git
              path: charts/web
              targetRevision: 2.0.0
              helm:
                parameters:
                  - name: image.tag
                    value: "9.9.9"
  ignoreApplicationDifferences:
    - jsonPointers: [/spec/source, /spec/sources]
  preservedFields:
    annotations: [<domain>/switched]   # not parent-source: a preserved annotation is never updated
  template:
    metadata:
      name: '{{ .name }}-prod'
      annotations:
        <domain>/protect: "true"
    spec:
      project: tenants
      destination:
        server: https://kubernetes.default.svc
        namespace: 'app-{{ .name }}-prod'
      syncPolicy:
        automated: {}
  templatePatch: |
    metadata:
      annotations:
        <domain>/parent-source: {{ list .source | toJson | quote }}
    spec:
      source:
        repoURL: {{ .source.repoURL | quote }}
        path: {{ .source.path | quote }}
        targetRevision: {{ .source.targetRevision | quote }}
        plugin:
          name: clearance
          parameters:
            - name: adopt
              string: "true"
            - name: sources
              string: {{ list .source | toJson | quote }}
```

An element with more than one source needs `spec.sources` with the form as its only item. If the parent puts the form back over a child that was switched,
the agent adopts it again. `tools/chart-install-test/adopt.sh` runs this form on a cluster through an ApplicationSet and an app-of-apps, with
Argo CD 3.4.19, 3.5.13 and 3.6.7. The two exact examples above were only given to the agent (`TestAdoptionFormDocExamples`).

## A new child: keep automated sync off until it is switched

This is the way without the adoption form, and for an agent before 0.81.0.

A child that is created with automated sync on can apply its first version before the agent switches it, and nobody has cleared that
version. [A new Application](annotation-opt-in.md#a-new-application-keep-automated-sync-off-until-it-is-switched) says when this can happen and
how to read the agent's status. Under a parent, do the steps in the parent's git.

**App-of-apps.** Write the child without `automated` in its `spec.syncPolicy`. When the status starts with `switched`, add `automated` to the
child in git and let the parent sync. A parent that ignores `/spec` or `/spec/syncPolicy` of the child does not pass this change on.

**ApplicationSet.** Automated sync has to come from the template: the controller puts the template's value back over an edit of the generated
Application. Take `automated` out of the `template`, and let a value of the generator element set it for one child at a time. This needs
`goTemplate: true`:

```yaml
spec:
  goTemplate: true
  generators:
    - list:
        elements:
          - {name: shop, autoSync: true}
          - {name: cart, autoSync: false}   # new: set it to true when the agent's status for cart starts with switched
  template: {}   # yours, with the opt-in annotation and without syncPolicy.automated
  templatePatch: |
    {{- if and (hasKey . "autoSync") .autoSync }}
    spec:
      syncPolicy:
        automated: {}
    {{- else }}
    {}
    {{- end }}
```

- Put your own `prune` and `selfHeal` under `automated`. If you already have a `templatePatch`, add the condition to it.
- Give the elements that exist today `autoSync: true` in the same change. An element without it loses automated sync.
- With a generator that reads files from git, `autoSync` is a field of each file.

By default the controller applies a changed template to the Applications that exist
([Argo CD: controlling resource modification](https://argo-cd.readthedocs.io/en/stable/operator-manual/applicationset/Controlling-Resource-Modification/)),
so the later change to `true` reaches the child. It does not when:

- the policy is `create-only` or `create-delete`: `spec.syncPolicy.applicationsSync` of the ApplicationSet, or the controller's `--policy`, which
  wins over it unless overrides are allowed; or
- `ignoreApplicationDifferences` covers `/spec/syncPolicy`. The entry above, for `/spec/source` and `/spec/sources`, does not.

These steps are from the documentation of Argo CD and the agent's code; no run on a cluster is recorded for them.

## A switched Application follows its parent: the parent-source annotation {#a-switched-application-follows-its-parent-the-parent-source-annotation-cf-19}

The agent cannot work out what a parent would render (an ApplicationSet template holds generator placeholders only Argo CD
fills in), so the parent says it. It sets one more annotation on each child, **`clearance.hangar.io/parent-source`**, whose value
is the child's intended sources: a JSON array of Argo CD source objects, the same format as the plugin's `sources` parameter.
With a product domain `D` set ([product-domain.md](../product-domain.md)) the name is `D/parent-source`; the agent reads both,
the primary prefix first. The annotation is not ignored and not preserved, so Argo CD keeps it current on every change of the
parent, while `/spec/source` and `/spec/sources` stay ignored.

What the agent does with it, on each pass, for an Application that asks to be protected:

- **Switched, with a parent** (the owner the parent check reads: an ApplicationSet owner reference, else the Application named
  by Argo CD's tracking): if the value differs from the plugin's `sources` parameter (compared as JSON), the agent builds the
  plugin source from it and writes it through the usual path: the parent check, the write bound, one update of the Application.
  The `switched` marker keeps its shape. The log says `Application source followed from its parent` with the Application; the
  status stays `switched`. The new sources render through the plugin and are gated like any change: the plugin registers the
  new tree, and nothing new is admitted until it is cleared. The same value: nothing is written.
- **Not switched yet**, or **no parent**: the annotation is not read. The status says so (`switched (the parent-source
  annotation is ...)`), and nothing is written for it. An Application that is not switched yet is switched from its own spec,
  which is what the parent wrote; on a later pass it follows the annotation like any switched Application.
- **Refused**, keeping the current sources, with the status `blocked: the parent-source annotation is refused, ...` and one
  warning: a value that is not a JSON array of one or more objects, over 64 KiB, with a source that uses a plugin, with no git
  source to carry the plugin (every source a chart from an HTTP or OCI repository), or with more than one source for an
  Application switched from `spec.source` (its restore puts back exactly one).

**Who can set it.** Anyone who can annotate the Application can change what it renders through this annotation, as anyone who
can edit its spec can change its source ("Who can set the annotation" above applies). It does not open the gate: the new
sources render through the plugin, the plugin registers what they render, and admission refuses it until a clearance of that
change is in the grant. Under an ApplicationSet a hand edit is put back by the controller on its next reconcile; under an
app-of-apps it is drift that a sync of the parent reverts.

The opt-out is unchanged: it puts back what the `sources` parameter holds, which after a follow is the parent's current
sources. A parent that sets the annotation needs nothing else from the procedure above.

**An ApplicationSet.** Keep the source once, in a generator value, and write both the source and the annotation from it in
`templatePatch` (`goTemplate`, Argo CD 2.10 or later; `toJson` and `list` are the template's own functions):

<!-- parent-source example: applicationset -->
```yaml
apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata:
  name: tenants
  namespace: argocd
spec:
  goTemplate: true
  goTemplateOptions: ["missingkey=error"]
  generators:
    - list:
        elements:
          - name: web
            source:
              repoURL: https://git.example.test/org/gitops.git
              path: charts/web
              targetRevision: 2.0.0
              helm:
                parameters:
                  - name: image.tag
                    value: "9.9.9"
  ignoreApplicationDifferences:
    - jsonPointers: [/spec/source, /spec/sources]
  preservedFields:
    annotations: [clearance.hangar.io/switched]   # not parent-source: a preserved annotation is never updated
  template:
    metadata:
      name: '{{ .name }}-prod'
      annotations:
        clearance.hangar.io/protect: "true"
    spec:
      project: tenants
      destination:
        server: https://kubernetes.default.svc
        namespace: 'app-{{ .name }}-prod'
  templatePatch: |
    metadata:
      annotations:
        clearance.hangar.io/parent-source: {{ list .source | toJson | quote }}
    spec:
      source: {{ toJson .source }}
```

A new chart version is a change to `targetRevision` in the element: the controller writes the new annotation (the source it
also writes is ignored), and the agent follows it on its next pass.

**An app-of-apps.** The child's manifest in the parent's git carries the same sources twice, in `spec.source` (what the child
is created with) and in the annotation; change both together:

<!-- parent-source example: app-of-apps -->
```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: web-prod
  namespace: argocd
  annotations:
    clearance.hangar.io/protect: "true"
    clearance.hangar.io/parent-source: >-
      [{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/web","targetRevision":"2.0.0"}]
spec:
  project: tenants
  source:
    repoURL: https://git.example.test/org/gitops.git
    path: charts/web
    targetRevision: 2.0.0
  destination:
    server: https://kubernetes.default.svc
    namespace: app-web-prod
```

The parent's `ignoreDifferences` entry and `RespectIgnoreDifferences=true` stay as in "What the parent must say": they cover
only `/spec/source` and `/spec/sources`, so a sync of the parent writes the annotation. An entry that ignores `/metadata` or
the annotations, or an ApplicationSet that preserves `parent-source`, freezes the annotation, and the child no longer
follows. `TestParentSourceDocExamples` reads both examples and checks them with the agent's own parser.

## The merged grant

For each namespace a switched Application targets, `clearance-merged` is built from the signed feed the agent has already verified:

- for each switched Application (it asks, carries the marker and is on the plugin), the objects of **its newest live clearance**
  (the change the core cleared for its app and environment on this cluster) **that are in the Application's own destination
  namespace**, keyed `<group>/<kind>/<name>`, each with its rendered hash. An object a clearance lists in another namespace is not
  granted by this Application, so an Application gets objects into a namespace only through its own destination;
- its older live clearances ride along as `carried` trees, as for per-change grants (only objects whose hash differs, newest first, at
  most 16), minus any object another Application claims in its newest clearance;
- nothing from a clearance of an Application that does not ask, is not switched, is in another environment, or is not in the feed.

`expiresAt` is the latest expiry of the clearances in it; the agent rebuilds the grant every pass. `subject.tree` is the sha256 of the included
`<Application>|<change>|<tree>` lines (the CRD wants 64 digits); `clearance.id` is `merged`, `tier` the highest of the included. Each object
names its owner in `app` (display; admission does not read it).

**The rule: while the feed is readable, a merged grant never holds an object or a carried tree that is not in the verified feed.** Whenever a held grant is
kept (a conflict, a size refusal, nothing to merge) it is kept **intersected with what is live**: an object stays only if a clearance in
the feed lists it at that hash in the namespace, a carried tree only if its change is in the feed, and then only the objects that change
lists. A clearance the core revoked, or whose change went to `exception`, leaves the feed, and so leaves the grant on the
next pass (`TestARevokedSoleClearance…`, `TestAChangeThatLeavesTheFeedForAnyReason…`, `TestARevokeDuringAConflict…`,
`TestARevokeDuringASizeRefusal…`; the fake cluster fails any test in which an active merged grant holds a hash the published feed does not
list). When nothing is left after a **revoke with the feed readable**, **the grant is written empty, active and valid** (it admits nothing) **and the namespace keeps its label**:
unlabelling would open the namespace, and a stale grant would admit a revoked hash. The label comes off only through the opt-out.
**Expiry ends differently:** when every clearance in a protected namespace has *expired*, the grant's own expiry (the latest of its
objects') passes, the agent marks the merged grant **inactive and invalid**, the namespace stays labelled, and the admission policy refuses
every write there until a new clearance arrives. Both states refuse everything; they are two states, not one. The
exception scan then reports an object still running at the revoked hash as out-of-band. This is stricter than the per-change path
(which removes the grant and, in a labelled namespace, leaves the same effect: nothing admitted).

"Live" means the same thing here as in the merge: a clearance **of the Application that owns the object** (`app`), for that Application's
environment and this cluster. Another Application's clearance that happens to list the same key at the same hash does not keep a revoked
object alive (`TestAnotherApplicationsClearanceDoesNotKeepARevokedObjectAlive`).

**What holds during a feed or core outage.** The agent keeps the grants as they are while it cannot read the feed, so a clearance revoked
*during* the outage is not seen until it ends: that is the same for per-change grants. What still holds without the feed is each object's
own expiry: every object in a merged grant carries `expiresAt`, the expiry of the clearance it came from (a field beside `app`; per-object
rather than per-Application entries because carried trees and the conflict rule already work per key), and `expireGrants` drops it on the
agent's clock at every pass, feed or no feed. So nothing new is admitted during an outage and each object runs out at its own expiry, not
at the longest sibling's (`TestEachObjectRunsOutAtItsOwnClearancesExpiryWhileTheFeedIsUnreadable`). **Admission cannot enforce this itself:**
Kubernetes CEL in admission has no clock, so the policy never reads `expiresAt`; the bound is the agent's pass interval
(`--grant-interval`, 30 s) and it holds only while the agent runs. If the agent is down, nothing expires (as for per-change grants),
unless the [grant-expiry webhook](grant-expiry-webhook.md#the-grant-expiry-webhook-i-44-built) enforces: it compares each object's `expiresAt` with its own clock.

- **Two Applications, one key.** The rule is: **the Application that already holds a key in the grant keeps it** (the incumbent, read
  from `app` in the held grant), at its own newest live hash, and the newcomer's claim on that key is left out. **A key that two
  Applications claim for the first time in the same pass is left out for both.** This applies whatever the hashes. **Every other key merges normally**, so a team that claims an
  object another team owns can neither freeze the namespace nor stop the owner's next deploy (`TestAConflictOnOneKey…`; the first Application
  cleared to a key owns it). The agent posts a `deploy.exception` (`out-of-band`, the existing path) naming the key and both Applications:
  **once when the conflict starts, again every 24 hours while it lasts (saying for how long), and once when it clears.** Since when,
  and when last, are in the agent's state (key `problems`), so a restart neither forgets a problem nor reports it again at once. The
  incumbent is in the grant itself, so a restart loses nothing; with no held grant (a first merge) there is no incumbent.
- **Size.** A merged grant over 1,500,000 bytes of JSON (`--optin-max-grant-bytes`; etcd refuses a request near 1.5 MiB) or over the
  CRD's 2000 `objects` is refused: the held grant stays, intersected with the feed as above, and the agent reports it the same way
  (start, every 24 hours, clear). Nothing is dropped to make it fit (leaving out `carried` would refuse the running tree's objects while
  a rollout is in progress). With no held grant the namespace keeps its per-change grants and is not labelled.
- **Per-change grants.** A namespace with a switched Application and a merged grant has the merged grant and no per-change
  grant. A namespace with no merged grant to write or hold keeps what it had, so a namespace an operator already labelled is not left
  without a grant while the first clearance is awaited.
- **After an opt-out the namespace gets its per-change grant back.** When the last Application that asked for protection in a
  namespace opts out, the label comes off, the merged grant is removed, and in the same pass the namespace's per-change grant (the
  one the feed names for its live clearance, `ch-<id>`) is written and activated, because per-change grants are written for every
  namespace the feed names, labelled or not (the grant-before-label rule above). This is intended and harmless: the admission policy's
  `namespaceSelector` matches only `clearance.hangar.io/protected: "true"`, so a grant in a namespace the agent unlabelled is never read and
  nothing there is enforced or refused. (A namespace an operator labelled keeps its label through an opt-out, as above, and stays enforced
  under this grant: the case this grant is for.) The agent expires it on its own pass after its `expiresAt`, so with the agent stopped it
  can outlast its clearance, as any grant can; it removes it when the change leaves the feed. It is what a namespace an operator labels later would need anyway. The agent never labels a
  namespace because of it; only a switched Application's merged grant does.
- **The flip to or from a merged grant activates the new grant before it deactivates the old.** For a moment both are active; the policy
  needs an object to pass *each* active grant (an intersection, not a union), so what is admitted in that moment is what both list, never
  more than either, and nothing that ran under the old grant is refused, because the merged grant lists every object of its
  Applications' clearances. Between per-change grants the existing flip (out, then in, with its gap) is unchanged. The test fake fails any
  test in which a labelled namespace that has had an active grant has none at any step.
- **What holds, exactly.** While the agent's label is on, a merged grant nothing else replaces stays (intersected with the feed). A grant
  past its `expiresAt` is marked invalid by the agent and the policy then refuses every write in a labelled namespace: that is the intended
  failure (fail closed), not a gap. What is **not** promised: that a labelled namespace has an active, valid grant at every instant (the
  per-change flip has its gap, and an expired grant refuses), only that the agent never removes the grant of, or the active label from, a
  namespace that is still labelled except by the flip above.

Every Application that writes into a namespace a protected Application targets must be protected too: once the namespace is labelled the
admission policy refuses an object no grant lists, whoever's Application it is.
