---
summary: "The Argo CD plugin's second wait Job: why a held change has one, what you see while it waits, and what still does not wait."
brief: >-
  Self-heal at an already synced revision and a sync with the apply strategy run no hooks, so the PreSync wait Job
  cannot hold them. A held render therefore also has the wait as an ordinary Job in the first wave of the sync. The
  agent chart must know that Job, so it is upgraded before the plugin. The page lists what an operator sees and the
  syncs that still do not wait, which only the admission policy in Deny refuses.
audience: [operate]
depth: 3
component: gate
---

# The Argo CD plugin's second wait Job

Some syncs run no hooks, so a PreSync Job cannot hold them: self-heal at a gitops revision that Argo CD has already synced
([when a render can be held there](#held-at-a-synced-revision)), and `argocd app sync --strategy apply`. For these a held render also
has the wait as an ordinary Job, `clearance-awaiting-approval-sync-<h>`, in wave `-1000000000` of the Sync phase. Argo CD applies the next
wave, with the application's objects, only when the Job has completed. It runs exactly what the hook runs.

- **What you see.** The operation is Running with `waiting for healthy state of batch/Job/<name>`, and the Application is OutOfSync. Its
  health does not change. In a full sync the hook waits first, and the second Job then ends within seconds.
- **The finished Job stays** in the namespace until the next held change replaces it or a sync with pruning removes it. Deleting the
  Application with its resources removes it too.
- **While a self-heal sync waits, Argo CD repairs no drift** of the Application: it runs one operation at a time.
- **After a wait that failed** (a denial, or the wait timeout), Argo CD starts no automated sync at that revision. Sync by hand.
- **The agent chart must know this Job**: its admission policy, its grant-expiry webhook and its exception scan. Upgrade it before the
  plugin, in every mode ([order](../install-argocd-plugin/operating.md#upgrade-and-rollback)). `CLEARANCE_WAIT_SYNC_JOB=off` leaves the Job out.

## A held render at a revision that is already synced {#held-at-a-synced-revision}

Two things must come together:

- **The render changes while the gitops revision stays the same.** Its chart or another source is on a branch or a moved tag, or the
  plugin image or the cluster's versions change.
- **The revision was first cleared by a change of another commit**, as after an ordinary pull request: the change was approved for the pull
  request's head, and the merge commit renders the same tree.

If the revision has a decided change of its own, the core refuses the other tree with `DG-CHANGE-MISMATCH`
([the change id](subjects.md#the-change-id)). The Application then shows a `ComparisonError`, and nothing is applied until the gitops
revision moves.

## What still does not wait

Only the admission policy in Deny refuses these:

- A sync of chosen objects, started by hand, that leaves the Job out.
- The retry of a self-heal sync that began before the change was held. Argo CD keeps the list of objects that it began with. If the
  finished Job of an earlier hold is still in the namespace, it is on that list, and the retry waits.
- A held version that comes back after two other approved versions at the same gitops revision, when its first wait never succeeded. The
  old Job then counts as already there.
- A controller whose view of Jobs is behind just when the old Job is replaced. It can take the old, completed Job for the new one. Argo CD
  pauses between waves to avoid this: do not set `ARGOCD_SYNC_WAVE_DELAY` below its default of 2 seconds.
