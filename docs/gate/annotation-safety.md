---
summary: "The opt-in's order of operations, protected pairs reported to the core, what a crash leaves, RBAC added, work left for later and rules chosen."
brief: >-
  The agent labels a namespace and puts the protected-by marker in the same patch, then reports the protected
  pairs to the core on a schedule and at once when the set changes. It keeps no state the cluster does not: a
  restart starts from the Applications, labels and grants, and a second reconcile writes nothing. The page lists
  what each crash leaves, the RBAC that exists only when the opt-in is enabled, work left for later cards, and the
  rules chosen where the card left a choice.
audience: [operate, author]
depth: 3
component: gate
---

# The Argo CD plugin: order of operations, crashes, RBAC and the rules chosen

## Order of operations

| | Order | State after each step |
| --- | --- | --- |
| **add** | report the pair; switch the Application; the plugin registers the tree and it is cleared; the signed feed lists it; the merged grant is written (not active) and marked valid; it is made active; **then** the namespace is labelled | before the label nothing is enforced, as before; the label is written only when the grant is read back active, valid and unexpired, never from an uncleared tree |
| **remove** | report the removal (the core records it); **label off**; the Application put back; the merged grant removed | the grant is never removed from a namespace that is still labelled; a label an operator put is not touched |

A namespace the agent labelled carries `clearance.hangar.io/protected-by: optin` (put in the same patch as the label); only a
namespace with that marker is unlabelled. The agent patches a namespace only when its label would change.

## Protected pairs from the agent

`PUT /v1/protection/{cluster}` (`docs/core.md`). The agent reports the whole set every `--optin-report-every` and at once when the set
changes. The core protects a pair if `CLEARANCE_PROTECTED_ENVIRONMENTS` or the cluster's agent says so, so an install that sets
nobody's annotation behaves as before, and the variable keeps working as an additional static source.

- **who may report**: the provider's `protection` entries pair a principal with a cluster; the cluster in the path must be the
  cluster of an entry the caller matches. An agent on cluster A that sends cluster B's path gets 403, and so does another provider
  that also lists B (a cluster belongs to the first provider that lists it).
- **a report is a record**: a changed set is one `protection.report` in the evidence chain (who, the pairs added and removed,
  the reason as claimed). An unchanged one records nothing and renews the report's time, **unless it carries a reason**, which is an event:
  opting out of one of two Applications that share a pair changes no set and is still recorded, with the other Application named. Deleting
  an annotated Application is an opt-out too: the pair is left out of the next report with the reason `application deleted (<app>/<env>)`
  (the pairs the core last took are in the agent's state, so this survives a restart).
- **a flipping tenant cannot delay another team's pair**: a report that only ADDS pairs is never refused by the hourly bound and is not counted
  against it (additions have their own bound: 300 addition records per cluster per hour, 429 beyond; removals never spend it, so a legitimate addition is never refused
  because of removals, and a compromised agent cannot write 5000 additions one by one); removals, mixed reports and reasons are bounded as below. The agent sends a pure
  addition at once, debounces a report that removes (changes within one minute are coalesced), and splits a report that both adds and removes
  so the additions go first on their own. It does not switch an Application until the core has taken its pair. A report the core has refused for more than
  10 minutes is in the agent's status and one exception is posted.
- **old or replayed reports cannot replace newer ones**: each report carries a number that only goes up per cluster (kept in the agent's
  state; the same set again, the heartbeat, repeats the number). The core refuses a number not above the held one that carries another set
  (409, recorded once as `protection.refused`; the "once" is memory, so a restart records a repeated refusal once more, inside the bound
  below). After a state loss the agent starts from the core's last number (`GET /v1/protection` returns it). The core also bounds how often
  a removal or an explained report is recorded: 30 per cluster per hour (429 beyond), so a compromised agent cannot flood the ledger. A heartbeat is not a
  record. **A report must carry `seq` of 1 or more (400 otherwise)**: this route came with this rule in 0.49.0, so there is no older client to keep. The
  refused-report memory is bounded (1000 entries, oldest forgotten). **Two agents for one cluster are not supported**: they number their reports
  independently, the one with the lower numbers gets 409s on every change, resets from the core's number and then races the other, and their
  sets overwrite each other. Run one agent per cluster (the chart runs one replica with the Recreate strategy).
- **an agent that stops reporting changes nothing**: the last set stays in force. `GET /v1/protection` (read by the agent that reports the cluster: it needs its last sequence number, and gets only its own cluster's entry and the static
  list; an admin reads all; any other provider principal gets 403) shows each cluster's
  `reported_at`, its age, and `stale` once it is over 15 minutes old. That is all staleness does; nothing is acted on it, and clearance-api
  and a portal UI do not show it yet.
- **removal is explicit**: a pair leaves only in a report that omits it. The agent never reports from an Application list that failed
  (an empty list would remove every pair), and it does not act on an opt-out until the core has taken the report.

## What each crash leaves

The agent keeps nothing the cluster does not: a restart starts from the Applications, the namespaces' labels and the grants.

| It stops after | State left | The next pass |
| --- | --- | --- |
| the pair is reported, before the Application is patched | pair protected at the core; Application unchanged | switches it |
| the Application is patched | on the plugin, the original in its parameter; the plugin holds a tree nobody cleared, or applies one that was | the feed lists the cleared tree; grant, then label |
| the merged grant is written (not active) or marked valid | the old active grant (or none) still rules; no label | flips it active |
| the merged grant is active, before the label | grant active and valid; the namespace not labelled | labels it |
| the label is written | protected, with its grant | nothing |
| opt-out: the removal is reported, nothing else | pair gone at the core; Application on the plugin; namespace labelled (over-protected, never under) | label off, then the Application, then the grant |
| opt-out: label off, Application not yet put back | not enforced (the agent's label is off); the plugin's stamped objects are harmless without a label | puts it back; the grant is removed |
| opt-out: Application put back, grant not yet removed | not enforced (when the agent removed the label); a grant with no label | removes it (a per-change grant of a live clearance then takes its place, never read without the label) |
| a label that cannot come off | the Application is not put back and the grant is not removed | retries |
| the core cannot be reached | no removal acted on and **no new Application switched** (a pair is added at the core before its Application is switched); Applications already switched stay | reports, then switches and removes |
| the core refuses reports (429, 409) | removals wait; additions are never refused by the bound; after 10 minutes the status says so and one exception is posted | retries |
| the CRD lacks the opt-in fields | the opt-in does not run; one exception | rechecks every 5 minutes |
| an opt-out whose original cannot be restored | nothing changes: still on the plugin, protected, labelled; one exception | waits for a person |
| the Application list cannot be read | nothing is written, reported or removed; the grant loop leaves the grants as they are | reads again |
| a destination namespace's labels cannot be read | that Application skipped: no rewrite, no pair removed, no opt-out acted on; the grant pass changes nothing | reads again |
| a clearance is revoked or goes to exception (feed readable) | the next grant pass removes its objects from the merged grant; with none left the grant is **empty, active and valid** and the label stays | nothing |
| every clearance in the namespace has expired | each object goes at its own expiry; at the last one the grant is **inactive and invalid**, the label stays, every write is refused | a new clearance |
| an Application's env label disagrees with its namespace's (a relabel) | it is `blocked` and not rewritten; the pair its plugin source still carries (`PARAM_APP`, `PARAM_ENV`) stays in every report, so changes the plugin registers under it stay protected; the pair leaves once a rewrite has landed and been read back | fix the label, or the namespace's |
| the Application is deleted | its pair is left out of the next report, reason `application deleted`; the namespace is unlabelled once the core has it, then the grant goes | label off, grant removed |
| a refused unlabel of a namespace the agent is not configured for | not held against the opt-out: the Application is put back | puts it back |
| a refused unlabel of a configured namespace | the Application is not put back, the grant stays | retries |

Tests that pin these: `TestEveryCrashPointIsRepairedByTheNextPass`, `TestOptOutCrashPointsLeaveTheNamespaceProtectedOrUnenforcedNeverHalfway`,
`TestIfTheLabelCannotComeOffTheGrantStays`, `TestAnOptOutWaitsForTheCoreAndAdditionsDoNot`, and the fake cluster, which fails any test in which a
namespace the agent labelled has no active, valid grant at any step.

## Not fighting

A pass that finds nothing to change writes nothing (`TestASecondReconcileMakesNoWrites`: no Application, namespace or ConfigMap write and no
report). A failed write backs off (1, 2, 4, 8, 16 intervals); an Application is written (attempted) at most three times in ten minutes,
however it got back to the original, **counted in the agent's state, so a restart or a crash loop does not reset it** (the worst case is
three writes per Application in any ten minutes, tested across a restart), so a parent, an ApplicationSet or a person that puts it back is met with a log line and a status
(`held: written 3 times in 10 minutes: something keeps changing it back`) rather than a loop. The loop wakes on an Application change
but waits at least five seconds between passes.

## RBAC the opt-in adds

Only when `optIn.enabled`; the default render has none of it.

| Resource | Verbs | Why | Narrowed by |
| --- | --- | --- | --- |
| `applications.argoproj.io`, the Argo CD namespace | `patch` (added to get, list, watch) | the one JSON patch above | Kubernetes cannot restrict a patch to fields; the agent writes `spec.source`, `spec.sources` and its annotation only. No `update`, `create` or `delete` |
| `applicationsets.argoproj.io`, the Argo CD namespace | `get` | the parent check | |
| `customresourcedefinitions.apiextensions.k8s.io` | `get` | the schema check | `resourceNames`: the ClearanceGrant CRD only |
| `namespaces` | `get`, `patch` | the protected label | `resourceNames`: the chart's `protectedNamespaces` (with `scope: namespaces`, the default), so it cannot label `kube-system` or a tenant it was not told. With `scope: cluster` there is no `resourceNames`: [every namespace](argo-agent.md#cluster-wide-scope-scope-cluster). `patch` can still change any label of those namespaces; the agent changes only its two |

**Blast radius, plainly.** Kubernetes cannot restrict a `patch` to a field, so a compromised agent can change **any field of any Application in
the Argo CD namespace** (including pointing it at another repository) and **any label or annotation of the named namespaces** (including
removing `clearance.hangar.io/protected` from them). With `scope: namespaces` it cannot touch a namespace not in `protectedNamespaces`; with `scope: cluster` it can reach every namespace ([Cluster-wide scope](argo-agent.md#cluster-wide-scope-scope-cluster)). It cannot read a Secret, or write a
ClearanceGrant except through the grant rules the agent already had. The grant-writer admission policy still names only the agent's service
account as the writer of grants.

No Secret, no wildcard in a rule's resources or verbs (`scope: cluster` drops the namespace `resourceNames` and nothing else), no new delete. Discovery needs no rule. Observe-k8s attributes writes by `rules.grantAgentSubject` to grants only:
the agent's Application and Namespace writes are not yet a named rule there and will show as unattributed writes until one is added.

## Left for later, and not done here {#left-for-10d-to-10h-and-not-done-here}

- Several Argo CD instances (one agent reads one Argo CD namespace), the load test, the platform instance's
  rollout, and cluster-scoped grants (a cluster-scoped object is never in a merged grant).
- **Argo CD's manifest cache** still does not see the original sources' repositories (a finding of rendering any source): the plugin source's revision is the
  first source's, so a change in that repository re-renders, but one in a chart repository or a `$ref` repository does not until a hard
  refresh. The agent does not resolve and write commits into `sources` (that needs a credential and egress it does not hold).
- A private repository's credential and the sidecar's egress (a finding of rendering any source), unchanged.
- Applications with no destination namespace are blocked, not decided.
- clearance-api and a portal UI do not show a cluster's reported pairs or their age yet; the core route does.

## Rules chosen where the card left a choice

1. The annotation value is exactly `true`. 2. The first git source carries the plugin; a shape is kept. 3. The agent never edits a parent;
it checks and blocks, and the check is a guard, not a boundary. 4. A blocked Application is still a protected pair (unless its environment
is ambiguous). 5. Nothing is switched until the cluster's discovery has been read once. 6. A merged grant takes the **newest** live
clearance of each Application and carries its older ones. 7. Only objects in the Application's own destination namespace are granted.
8. **A merged grant never holds anything the verified feed does not list now**; a kept grant is the held grant intersected with the feed;
when a revoke leaves nothing the grant is empty, active and valid and the label stays (when everything has expired it is inactive and invalid, the label stays). 9. **A conflict freezes nothing**: the incumbent keeps
its key at its newest hash, the newcomer's claim is left out, other keys merge; reported at the start, every 24 hours and at the end.
Overflow keeps the held grant (intersected) and is reported the same way. 10. The label is written only after the merged grant is read back
active, valid and unexpired; removed before the grant; only a namespace with the agent's marker is ever unlabelled. 11. The core's pair
protection is app and environment, added to the environment list; a report never removes what the list gives. 12. Cluster binding is
`<principal glob>=<cluster>` in the provider entry. 13. A report is a record when the set changes or it carries a reason; reports are
numbered and an old one is refused (409), at most 30 records per cluster per hour (429); a stale report is shown, never acted on.
14. An opt-out is recorded before it is acted on, and is not refused for a statically listed pair. 15. At most three writes per
Application in ten minutes, kept in the state; backoff on failure. 16. The deny list defaults to `clearance`, `clearance-*`,
`*-clearance`. 17. The environment an Application is cleared under is its namespace's label when there is one; a disagreeing Application is
blocked; an unreadable namespace is unknown, never the default. 18. The marker is two halves, the annotation and the plugin source's own
`switched` parameter. 19. Applications outside `--projects`, for another cluster, or for a namespace the agent is not configured for are
never switched; a refused unlabel of an unconfigured namespace does not hold an opt-out. 20. The flip to or from a merged grant activates the
new grant first (the overlap is an intersection).
