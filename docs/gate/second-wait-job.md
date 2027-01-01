---
summary: "The Argo CD plugin's second wait Job: why a held change has one, what you see while it waits, and what still does not wait."
brief: >-
  Self-heal at an already synced revision and a sync with the apply strategy run no hooks, so the PreSync wait Job
  cannot hold them. A held render therefore also has the wait as an ordinary Job in the first wave of the sync. The
  Job reads its change from a ConfigMap. The agent chart must know both, so it is upgraded before the plugin. The page
  lists what an operator sees and the syncs that still do not wait, which only the admission policy in Deny refuses.
audience: [operate]
depth: 3
component: gate
---

# The Argo CD plugin's second wait Job

Some syncs run no hooks, so a PreSync Job cannot hold them: self-heal at a gitops revision that Argo CD has already synced
([when a render can be held there](#held-at-a-synced-revision)), and `argocd app sync --strategy apply`. For these a held render also
has the wait as an ordinary Job, `clearance-awaiting-approval-sync-<h>`, in wave `-1000000000` of the Sync phase. Argo CD applies the next
wave, with the application's objects, only when the Job has completed. It runs exactly what the hook runs.

The Job reads its change id and tree from a ConfigMap in the wave before, `-1000000001`. So its pod template is the same for every
change, which it has to be: a pod template cannot change, and Argo CD 3.6 compares an Application with `ServerSideApply=true` by a server-side
dry run, which would refuse a Job with the old name and another template. Everything else in the Job is in the hash of its name, so another wait
image, core URL or timeout gives another name. The hook has its values in its arguments, as before: Argo CD does not compare hooks.

- **What you see.** The operation is Running with `waiting for healthy state of batch/Job/<name>`, and the Application is OutOfSync. Its
  health does not change. In a full sync the hook waits first. With the Argo CD agent the second Job then ends within seconds.
- **Without the agent an approved change syncs about three minutes after the approval.** Nothing reports a grant, so the hook waits
  its whole `--granted-timeout`, two minutes, and ends with a warning. The second Job then finds the change cleared the first time it
  reads it, and waits 40 seconds at most. When it sees the change held first, no hook ran before it, and it waits the two minutes. With the
  wait image of 0.81.0 each Job waited two minutes, about four together.
- **In a sync without hooks the 40 seconds hold with the agent too.** There the second Job is the only one, and the approval can come just
  before it starts. The agent writes the grant in its next pass, which starts 30 seconds later at most by default. With a `grantInterval` of more than
  40 seconds in the agent's chart the Job can end before the grant is there. The policy in Deny then refuses the sync, and Argo CD has to
  sync again.
- **The finished Job and the ConfigMap stay** in the namespace until the next held change replaces them or a sync with pruning removes them.
  Each change of the wait's settings, a plugin upgrade with a new wait image included, leaves one more finished Job, under the old name.
  Without pruning they add up, and they count in a quota on Jobs. Deleting the Application with its resources removes them too.
- **While a self-heal sync waits, Argo CD repairs no drift** of the Application: it runs one operation at a time.
- **After a wait that failed** (a denial, or the wait timeout), Argo CD starts no automated sync at that revision. Sync by hand.
- **An AppProject that lists the kinds it allows** (`namespaceResourceWhitelist`) must allow `ConfigMap` and `Job`.
- **The agent chart must know both objects**: its admission policy, its grant-expiry webhook and its exception scan. Upgrade it before the
  plugin, in every mode ([order](../install-argocd-plugin/operating.md#upgrade-and-rollback)). `CLEARANCE_WAIT_SYNC_JOB=off` leaves both out.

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
- A self-heal sync of an approved version that still runs when a held version comes at the same gitops revision. Argo CD renders again and
  goes on with the held version's objects, but the wait has ended by then, or reads the approved change. A change of the wait's settings
  can start such a sync too, because the Job gets another name.
- A held version that comes back after two other approved versions at the same gitops revision, when its first wait never succeeded. The
  old Job then counts as already there.
- A controller whose view of Jobs is behind just when the old Job is replaced. It can take the old, completed Job for the new one. Argo CD
  pauses between waves to avoid this: do not set `ARGOCD_SYNC_WAVE_DELAY` below its default of 2 seconds.
- An API server whose own cache of ConfigMaps is behind by more than that pause, just when the Job's pod starts, or a node that still runs a
  pod of the Job and has not yet seen the new ConfigMap. The pod then reads the change before, which is cleared, and the wait ends at once.
  Keep the pause here too.
- The retry of a self-heal sync that waits while the plugin's wait image or another setting of the wait changes. The Job then has another
  name, which is not on the sync's list. Upgrade the plugin while no change is held.
- A sync whose ConfigMap somebody changes between the two waves. Whoever may write ConfigMaps in the namespace can choose what the Job
  waits for.
