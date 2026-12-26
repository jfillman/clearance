---
summary: "The annotation opt-in: how a tenant turns the plugin on, who can set it, the platform's gate rule, and what the agent writes."
brief: >-
  An Application opts in to the plugin by an annotation, and the agent then patches its sources. Anyone who can
  edit the Application can opt it in or out, so the annotation is only as trusted as the Application. The
  platform's gate rule is separate: it selects what must be protected whatever a tenant sets. The page explains
  how to turn the opt-in on, who can set it, the gate rule (W-42) and the single guarded JSON patch the agent
  writes to an Application.
audience: [operate, author]
depth: 3
component: gate
---

# The Argo CD plugin: the annotation opt-in and its gate rule

## Annotation opt-in (G-ARGO-10c, Built)

Status: **Built** in `internal/providers/argocd/agent` (the opt-in, `optin.go`, `merged.go`, `protect.go`), `internal/gate` and `internal/server`
(the protected pairs), `internal/argosrc` (the scope rules, now shared with the plugin) and `charts/clearance-argocd-agent`, with unit,
table, chart and admission tests (`admission-policy` job). Off by default: an agent started without `--optin` (chart
`optIn.enabled: false`) behaves as it did, and the default chart render is byte-identical to the one before this change
(`internal/tools/charttest`). Shipped in v0.49.0 and later (CHANGELOG [0.49.0], G-ARGO-10c);
these docs record no run against a live cluster. G-ARGO-10d to 10h are not built (below).

An Application opts in with the annotation `<domain>/protect: "true"` (`<domain>` is the install's product domain; exactly
that value; `True`, `yes`, `1` and the empty string are not it). The agent reads it under the legacy prefix too, at every
step of the domain's migration and through 1.x ([product-domain.md](../product-domain.md#the-labels-and-annotations-sep-18)).
For such an Application the agent:

1. **reports its pair**: the app and environment go into the set of protected pairs the agent reports to the core;
2. **switches it** to the Clearance plugin, handing the plugin the Application's original sources as `sources` (what 10b renders);
3. **merges the grants**: one `ClearanceGrant`, `clearance-merged`, per destination namespace, from the cleared trees of every
   Application it has switched that targets the namespace;
4. **labels the namespace** `<domain>/protected=true` once that grant is active and valid (under the keys the migration step
   writes: the legacy prefix at step 1, both at step 2).

Removing the annotation reverses it, in the opposite order: report the removal, take the label off, put the original sources back,
and the merged grant goes. An Application without the annotation is read and never written.

### Turning it on

| Where | What |
| --- | --- |
| core, `CLEARANCE_PROVIDERS` | the agent's entry gets `"protection": ["<the agent's principal>=<cluster>"]`, e.g. `["prod/clearance-system/clearance-argocd-agent=prod"]` (the principal as the core knows it; the glob must match one of the entry's `principals`). No `protection`, no reports: the agent's pair reports are refused (403) |
| agent chart | `optIn.enabled: true`; `protectedNamespaces` lists every namespace an opted-in Application may target (the chart then also lets the agent get and patch exactly those Namespace objects); `optIn.denyApplications` names Clearance's own Applications (default `clearance`, `clearance-*`, `*-clearance`) |
| the ClearanceGrant CRD | **applied first**: `providers/argocd/crd/clearancegrant-crd.yaml` (schema revision 3, annotation `clearance.hangar.io/schema-revision`) adds `objects[].app` and `objects[].expiresAt`; the order is **CRD, then the agent, then `optIn.enabled`** |
| each opted-in Application's parent | the entry in [What the parent must say](annotation-parent.md#what-the-parent-must-say) |
| the CMP sidecar | as for 10b (the plugin, its credential and egress); the opt-in does not change it |

**What a plain install must also have in place** (an installer that does not set these up for you meets these first): every namespace in `protectedNamespaces`
exists before the agent chart syncs (the chart creates a `Role` and `RoleBinding` in each, and the agent writes a namespaced `ClearanceGrant`
into it); the core's and clearance-api's `NetworkPolicy` admit the agent and, for the plugin, the repo-server (`networkPolicy.core.from`,
`networkPolicy.api.from`); the core knows both callers (`providers` for the agent with its `principals`, `protection` and `kinds`,
`verifiers` for the repo-server's service account, `feedReaders` for the agent); the agent's `environment` is set (the chart default is
`prod`, which is what an unlabelled protected namespace is cleared as, wrong on a cluster that is not production); and a source the plugin
renders, other than the Application's own repository at the carrier's revision (rendered from the checkout Argo CD hands the
plugin, so it may be private), is reachable without a credential, from a repository listed in the sidecar's `CLEARANCE_CHART_REPOS`
or the Application's own first git source.

The agent's flags (each also an environment variable): `--optin` (`CLEARANCE_OPTIN`), `--optin-plugin-name`, `--optin-deny`,
`--optin-namespaces` (the chart's `protectedNamespaces`), `--optin-interval` (30 s), `--optin-report-every` (5 min),
`--optin-max-grant-bytes` (1,500,000).

**The CRD check.** An API server prunes a field its schema lacks, so an older CRD silently loses `app` (every key would look unowned: contested
keys are left out for both Applications, the rightful owner included) and `expiresAt`, and the stored spec would never equal the desired one
(an update every pass). So the agent reads the CRD's schema at its first opt-in pass (`objects.app`, `objects.expiresAt`, `carried.app`),
and again when a held merged grant looks pruned (objects with no owner), and again every five minutes while it is not satisfied. If a field is
missing, or the CRD cannot be read, **the opt-in does not run at all**: no Application is switched, no pair reported, no merged grant written
or labelled; per-change grants go on as before. The agent logs an error and posts one `deploy.exception` naming the missing fields, and
posts nothing more until the CRD is fixed (`TestAnOlderCRDStopsTheOptInAndIsReportedOnce`, `TestAMergedGrantThatLooksPruned…`). The chart gives
the agent `get` on that one CRD for it.

**A failing schema read does not tear anything down.** A schema that is read and lacks fields is an answer (the opt-in is off, the CRD is read again in
five minutes). A read that fails (forbidden, a timeout, the API briefly down) is not: the opt-in keeps running on the last good answer of this
process, or, with none yet, stays off and the read is retried at the ordinary pass interval with a backoff up to five minutes. While the opt-in is
off, **a namespace that holds a `clearance-merged` grant is left exactly as it is**: no grant of it is deleted or deactivated, no per-change grant is
written for it, no label changes, and the Applications stay on the plugin; the held merged grant still loses what the feed no longer lists and what has
expired, and gains nothing (`TestAFailedSchemaReadKeepsTheHeldMergedGrant…`: forbidden, timing out, fields missing, an agent restart, zero other
writes, recovery). The exception for a failing check is posted only once it has failed continuously for five minutes, and at most once per 24 hours for
the same condition; it names the CRD from the configured group.

**What persists across an agent restart** (the state ConfigMap, `state.json`, beside the feed's epoch and seq): the time of each
Application write in the last ten minutes (the write bound); the merged-grant problems being reported and since when; the pairs the core
last took and the number of the last report. Everything else is read again from the cluster: the incumbents are in the merged grants, the
label marker is on the namespace, the original sources are in the Application. In memory only, and so lost: the failed-write backoff, the
discovery answer, the "warned once" log lines, and which opt-outs the core was told about (a restart tells it once more).

### Who can set the annotation

Anyone who can edit the Application can opt it in **or out**. The annotation is the opt-in, so it is as trusted as the Application:
keep Application edits in git (the annotation then lives in the parent's manifest, so a hand edit is a drift Argo CD reports, and
a change to it is a reviewed pull request) and in Argo CD's project and RBAC rules. Two things bound what an opt-out costs:

- **it is reported, and recorded, before it takes effect.** The agent leaves the pair out of its next report (the reason names the
  Application) and does not touch the label or the Application until the core has taken that report. The core records it as a
  `protection.report`, naming the pair removed. If the core cannot be reached the Application stays on the plugin and the namespace
  stays labelled: protection is never dropped because a report could not be sent;
- **it cannot take away what the core lists.** A pair whose environment `CLEARANCE_PROTECTED_ENVIRONMENTS` names (or any pair when
  the list is empty) stays protected at the core whatever the agent reports, and the core says so in the record and its answer
  (`static_removed`); the agent logs it. The Application itself is still put back: **an opt-out of a statically listed pair is
  recorded, not refused.** Refusing it would trap an Application on the plugin with no way for its owners to repair it, and the
  agent cannot know the core's list. What an opt-out costs there is what the Application had before it opted in: no stamped
  objects and no namespace label. A delay (a grace period before the label comes off) was considered and is not built: nothing
  reads a record in that time. If a statically listed environment must keep its label, an operator labels the namespace
  (a label without the agent's marker is never removed by the agent).

An Application the deny list names is never switched, and one that was switched is put back, the same way an opt-out is (reported
first). A denied Application that is annotated is not a protected pair.

### The gate rule (W-42)

The annotation is the tenant's: anyone who can edit the Application can remove it. **The gate rule is the platform's.** It selects
Applications by properties every Application already has, and an Application it selects is gated as if it carried the annotation.
Removing the annotation does not release it. With no rule (the default) nothing here applies and the agent behaves exactly as before.

**Where it lives.** One YAML file, `--gate-rule-file` (`CLEARANCE_GATE_RULE_FILE`; empty: no rule). The agent chart renders it from the
`gateRule` value into the ConfigMap `<fullname>-gate-rule` (key `rule.yaml`), mounts it read-only, and adds a checksum annotation to the
pod template so a change rolls the pod; the agent also re-reads the file every pass. A platform team changes it with a values change,
reviewed as a pull request like any other. The rule needs the opt-in: the chart fails to render `gateRule` without `optIn.enabled`, and
the agent refuses to start with `--gate-rule-file` and no `--optin`. With `gateRule` unset the chart renders byte for byte as before.

```yaml
gateRule:
  version: 1
  select:                         # empty or absent: the rule gates nothing
    - name: tenants-prod          # required, a DNS label; it appears in records and in the status
      projects: [tenants]         # globs on spec.project
      namespaces: ["app-*-prod"]  # globs on spec.destination.namespace
      labels: {tier: prod}        # exact key=value on the Application's labels
    - name: platform
      projects: [platform]        # a project-only entry gates the project in every environment
  exempt:
    - application: argocd/web-prod   # glob on <namespace>/<name>
      reason: "a migration to the new chart"
      expires: "2026-12-19"          # a date (00:00 UTC) or an RFC 3339 time
      ref: PR-123                    # optional: a ticket or pull request
```

**Matching.** Inside one `select` entry the keys present are ANDed; inside one key the values are ORed (`*` and `?` globs, the deny
list's matcher), except `labels`, where every listed label must match exactly; across entries, any entry is enough. An entry with none
of the three keys is refused (it would match everything): to gate every Application the agent can see, write `projects: ["*"]` on
purpose. The rule never widens what the agent may touch. An Application outside `argocd.projects` is not seen at all (the rule is not
evaluated for it). A selected Application whose destination namespace is not in `protectedNamespaces` is `blocked` in the status,
with the reason, and still reported to the core as a protected pair, exactly as a blocked annotated one.

**Precedence**, first that applies wins: the deny list (never gated); an exemption the core has accepted (lifts the rule only); the
rule; the annotation. So an exempt Application that carries the annotation stays gated, and a tenant can add to the rule but never
subtract from it. The agent never writes the annotation for a ruled Application; it evaluates the rule every pass. No Application
field, label or annotation creates an exemption (`clearance.hangar.io/exempt` is not read).

**Releases are bounded.** Narrowing the rule can release many Applications at once, so rule-caused releases (narrowing, or an
exemption) are limited to `--gate-release-max` (`gateRuleOptions.releaseMax`, default 3) per hour, counted in the agent's state so a
restart does not reset it; the rest stay gated and their status says `held: ... release bound`. A release first takes a
reservation, saved in the state before anything is written (one that cannot be saved is not taken, and the Application stays
gated); the reservation counts until the release completes, however long that takes, and the completed release counts for the
hour from when it completed. A release abandoned (the Application is gated again) gives its reservation back. A release follows the normal removal
order: report the removal (reason `<app> the rule no longer matches (<app>/<env>)`, or the exemption), unlabel, restore the source,
remove the grant, and nothing is released while the core has not taken the report.

**A bad or unreadable rule file** keeps the last good rule; nothing is released for it, and one exception is posted a day. The agent
keeps a copy of the last good rule (and its digest) in its state ConfigMap, so a restart with a bad file uses that copy. With neither
it is **not ready**: the opt-in loop and the merged-grant step change nothing (nothing new gated, nothing released, no label or grant
removed) until a good file appears, which is picked up without a restart. The agent has no readiness endpoint; the state ConfigMap's
`gate/rule` status and the exception say so.

**Exemptions.** An `exempt` entry lifts the rule from the Applications its glob names until `expires`. `reason` is 10 to 500
characters; `expires` is at most `--gate-exempt-max` (default 90 days, never more than the core's 90) away; an invalid entry is
ignored on its own (the Application stays gated) and reported. There is no approver field: who added it is the pull request.

- **The core decides every one.** The agent posts a `gate-exemption` record with state `requested` naming the Application's app and
  environment, and honours the exemption only once the core has taken it ([Gate exemptions: the core's decision](exceptions.md#gate-exemptions-the-cores-decision)).
  The core refuses one whose environment `CLEARANCE_PROTECTED_ENVIRONMENTS` protects (`refused: static`; an empty list protects
  everything); the Application then stays gated and its status shows `exemption refused: static`. A core too old to know the kind
  refuses the record (400): every exemption is ignored and one exception says so.
- **The answer is keyed** to the Application, its app and environment pair, the entry as written and the rule file's digest; any change
  asks again before anything is honoured. An honoured exemption is asked again every `--gate-exemption-recheck` (5 minutes), each ask
  with a deadline (`--gate-exemption-recheck-timeout`, 30 s). A refusal revokes it; an unanswered or late ask drops it at once (no
  retention). Either way the Application is gated again at once.
- **Records.** `requested` at each ask (one record a day per key: the core de-duplicates on `source.event_id` after deciding), `active`
  once a day while honoured, `expiring` once, seven days before `expires`, and `expired` when it lapses (`why: lapsed`), is revoked
  (`revoked`) or withdrawn from the file (`withdrawn`); an expired entry left in the file is reported once a day as `stale`. A refusal is
  recorded as `refused`. The removal report that releases an exempt Application names its pair in `exempted`. A record the core cannot be reached
  for (the end of an exemption dropped because the core was down, say) is queued in the state and delivered when it is back,
  with its `source.event_id`, so a retry is the same record. The end of an exemption is kept even when its entry has left
  the file or its Application was deleted. A throttled post (429) or a server error is kept and retried
  like an unreachable core; any other refusal is final. The queue lives in the state ConfigMap, so it is bounded: at most
  500 records and 256 KiB, and no record is queued that would take the serialized state past 768 KiB. Past that, a repeating record (`requested`, `active`, `expiring`, a stale entry's daily
  `expired`) is dropped and logged, and an end or a refusal is **counted**, with its Application (the first 50), and posted
  as one exception, `gate exemption records lost`, once the queue has drained (it names as many of those
  Applications as its 1,000-byte detail holds, and how many more). The gate never waits on the queue: an
  exemption is dropped, and its Application gated again, before its end is queued. If the state cannot be written either,
  a record queued then is lost at a restart, and the log says it was not posted. An end names the rule digest its
  acceptance was for, not the one in force when it ended. A removal report whose answer was lost is sent again with the
  same number and set; the core takes it as the report it already holds: it records nothing more unless the report carries a
  reason, which is recorded (the core does not keep the last reason, so it cannot tell a retry's from a new explanation,
  and recording one twice beats losing one). If
  the set changed before the retry (another exemption, say), the rebuilt report reuses the held number with another set:
  the core answers 409 (its number check runs before the exempted pairs are checked), and the agent reads the core's held
  number **and set** again and builds the next report against them, so its state matches what the core committed (unless
  `CLEARANCE_PROTECTED_ENVIRONMENTS` changed meanwhile to protect an exempted pair: the retry is then refused 409, and the
  Application stays gated). Release reservations are taken and settled by the opt-in loop alone, the one that releases; the
  grant loop only reads them, so a classification made with an older rule cannot cancel one.
- **Gating again does not wait for the core.** A first gating waits for the core to take the pair (as for the annotation). An
  Application an exemption released (the state remembers which) that the rule gates again, because the exemption lapsed or its acceptance
  was revoked or dropped, is switched at once, without that wait: the core being down is exactly when an acceptance is dropped. That the exemption
  released it is saved in the state before its source is put back; if it cannot be saved, it is not put back. Its pair
  is in every report the agent sends from then on, so it reaches the core when the core is back. The switch is what gates it at once (the
  plugin renders nothing the core has not cleared); its merged grant and the namespace label still follow the signed feed, as always.

**ApplicationSet-made Applications.** The rule needs no annotation on the Application, so an ApplicationSet that resets annotations
cannot remove the platform's requirement. The agent's own `clearance.hangar.io/switched` marker is still an annotation it would wipe:
for a ruled Application owned by an ApplicationSet the parent check also asks for `spec.preservedFields.annotations` to include
`clearance.hangar.io/switched`, and the Application is `blocked` until it does. A ruled Application whose marker was wiped anyway (on the
plugin with the agent's parameter, no annotation) is left alone, as any foreign plugin Application, and reported as a `drift`
exception once a day.

**Who can change it.** Whoever can merge a values change to the agent chart. With `gateRule` set, the agent's state Role keeps `get` and
`patch` on its own state ConfigMap only (`resourceNames`), so the agent cannot write the rule's ConfigMap. Tenants have no write path to
the agent's namespace unless their Argo CD projects give them one.

The agent's flags: `--gate-rule-file`, `--gate-exempt-max` (2160h), `--gate-release-max` (3), `--gate-exemption-recheck` (5m),
`--gate-exemption-recheck-timeout` (30s). Every one has a safe default; the rule itself is off until a file is named. The chart's values:
`gateRule` (empty) and `gateRuleOptions` {exemptMax, releaseMax, exemptionRecheck, exemptionRecheckTimeout}.

### What the agent writes to an Application

One JSON patch, guarded by a test of the `resourceVersion` it read: `spec.source` (or `spec.sources`) and the annotation
`clearance.hangar.io/switched`. Nothing else. A stale version fails the patch (a conflict) and the next pass starts from what is
there.

The switched Application keeps its shape: a `source` becomes a `source`, `sources` becomes a one-element `sources`. The source is

```yaml
repoURL: <the first git source's repoURL>
targetRevision: <its targetRevision>
path: <its path>
plugin:
  name: clearance
  parameters:
    - {name: sources, string: '<the original spec.source(s) as a JSON array, unchanged>'}
    - {name: app, string: <the label `applicationLabels.app` names, else the Application's name>}
    - {name: env, string: <the label `applicationLabels.env` names, else the agent's environment>}
    - {name: cluster, string: <the agent's cluster>}
    - {name: clusterScopedKinds, string: '!Cluster,Composition'}   # only when the cluster's discovery differs from the plugin's rules
```

The first git source carries the plugin because Argo CD hands the sidecar a checkout of the plugin source and keys its manifest
cache on that source's revision. A chart from an HTTP or OCI repository cannot carry it: an Application whose every source is one
is **not switched** (status `blocked`). `clusterScopedKinds` is the 10b audit made live: the agent reads the cluster's discovery
(`/api`, `/apis`; a kind served with two scopes is left out) every ten minutes and passes the kinds the plugin's built-in rules
(`internal/argosrc`) scope wrongly; nothing is switched until discovery has been read once, and a later failure keeps the last answer. **A change in the cluster's discovered
cluster-scoped kinds (a new CRD) changes the `clusterScopedKinds` parameter of every switched Application: the agent rewrites each (one
patch each), and Argo CD re-renders each.**

**A 422 on the patch.** The write is a JSON patch guarded by a `test` of the resourceVersion. kube-apiserver answers a failed `test`, and an
op on a path that is gone, with the same 422 (`reason: Invalid`, `message: "the server rejected our request due to an error in our request"`,
no `details`: measured against kube-apiserver 1.36.2 with envtest, `providers/argocd/crd`'s harness): the agent reads that as "the object
changed since it was read" and starts again from a fresh read. Any other 422 (a schema or validation refusal names its `causes`) is reported
as invalid and not retried as a conflict. **That shape was measured on one Kubernetes version (1.36.2).** On a version that words a failed patch
differently, a failed `test` is classified as invalid: it is not retried in a loop (the write bound of three per ten minutes applies to attempts, failed or
not) and the status says the write failed; the next pass reads the Application afresh, so the cost is a slower switch, not a fight.

**Restoring.** The original sources are in the `sources` parameter, and the original shape is in the switched annotation, so
an Application is put back with no other memory: `source` back to the original object, `sources` removed (or the reverse), the
annotation removed, in one patch. The test compares the restored Application with the original object by value.

**What is never switched** (status `blocked`, the Application untouched, the reason in the state ConfigMap's `optin.json` and the
log): a source that already uses a plugin; an Application already on the plugin that the agent did not switch (see "The marker has two
halves" below); an Application outside the agent's `--projects` (never read into the opt-in at all); an Application whose
`spec.destination` is not this cluster (a `server` other than `https://kubernetes.default.svc`, a `name` other than `in-cluster`);
an Application whose destination namespace is not one the agent is configured for (`--optin-namespaces`, the chart's
`protectedNamespaces`: it could never be labelled, and its unlabel could never be done); an Application whose environment label (`applicationLabels.env`)
disagrees with its namespace's `clearance.hangar.io/environment` label; no destination namespace; an app, environment or cluster name that is not a DNS label (the plugin
requires one; the pair is left out of the report too, because the core would refuse the whole report); every source a chart from
a repository; discovery never read; a parent that would fight (below). An Application that is `blocked` is still reported as a
protected pair: protection is not withheld because the switch was (an Application whose environment is ambiguous cannot name a pair
and is left out of the report).

**The environment an Application is cleared under.** The Application's own environment label (`applicationLabels.env`) cannot choose it: whoever can label an
Application could pick a laxer environment, and its tree would be cleared under that policy and merged into a namespace the operator thinks
is prod. For an opted-in Application the environment is its **configured destination namespace's** `clearance.hangar.io/environment` label,
and when that namespace has none, **the agent's `--environment`** (the chart's `environment`). An Application whose own label differs from that is
**blocked and reported** (`TestAnUnlabelledNamespaceIsTheAgentsEnvironment…`); one with no label, or the same, uses it. **Operators should label the
namespaces they protect** with `clearance.hangar.io/environment`; an unlabelled one is the agent's default environment. If the namespace's labels
cannot be read (not "not found": a namespace Argo CD has not created yet has none) the environment is **unknown**, never the default: that
Application is skipped for the pass (no parameter rewritten, no pair removed, no opt-out acted on), and **only its namespace** is left as it is in
the grant pass; every other namespace's grant is reconciled in the same pass (`TestAnUnreadableNamespaceHoldsOnlyItself`). Nothing changes
with the opt-in off: outcomes still read the Application's own label.

**An opt-out that cannot be undone changes nothing.** Before an opt-out unlabels a namespace or the pair is reported removed, the agent checks
that the original sources in the plugin's `sources` parameter are present and well formed in the shape the marker names. If not, the
Application stays on the plugin, **stays a protected pair and stays labelled**, the status says it is blocked, and one exception is posted
(`TestAnOptOutWhoseOriginalCannotBeReadBack…`).

**Leaving the agent's projects is an opt-out.** An Application the agent switched that is no longer in `--projects` is still visible in the Argo CD
namespace: it is put back first, then the pair, label and grant follow, with the reason "left the agent's projects". One that was never
switched is not read at all.

**The marker has two halves.** The annotation `clearance.hangar.io/switched` can be written by anyone who can annotate; the plugin
source's own `switched` parameter can only be written by editing the spec. The agent treats an Application as its own, and restores it,
only when both are present and agree (`source` or `sources`). An Application on the plugin without both (set up by hand, by the
chart-mode parameters of G-ARGO-4, or with a forged annotation) is **left alone** and said so once in the status; otherwise an annotate-only
user could take a hand-made plugin Application off the plugin.
