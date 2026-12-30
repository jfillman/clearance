---
summary: "The Argo CD plugin with more than one repo-server replica: a values file, what the replicas do not share, and what a drain does."
brief: >-
  The plugin runs in every repo-server pod, so more replicas need nothing from Clearance. The page names an example
  values file for two replicas, lists each store of the plugin with what a cold replica, a restarted container and a
  replaced pod find in it, and says what a drain or a cluster upgrade does to a render that is running.
audience: [operate]
depth: 3
component: gate
---

# The Argo CD plugin with more than one repo-server

The plugin runs in every repo-server pod, so running the repo-server with more than one replica needs nothing from
Clearance: each replica's sidecar renders on its own. A working example for the `argo-cd` chart (checked against chart
10.20.14, Argo CD v3.6.7) is [`docs/examples/argo-cd-repo-server-ha-values.yaml`](../examples/argo-cd-repo-server-ha-values.yaml):
`repoServer.replicas: 2`, `repoServer.pdb` with `minAvailable: 1`, a preferred topology spread over nodes (a
preference: see the file for requiring one replica per node),
`terminationGracePeriodSeconds: 90`, and the sidecar exactly as in [the install](sidecar.md#with-the-official-argo-cd-helm-chart). It is opt in: add it to your own `argo-cd`
values. Nothing in Clearance's charts or defaults changes, and a single repo-server keeps working as before.

**What is shared and what is not.** Argo CD reaches the repo-server through its Service, so the requests for one
Application can land on any ready replica. Every store of the plugin is on its own pod's `/tmp` emptyDir (or wherever
`CLEARANCE_CMP_CACHE_DIR` and `CLEARANCE_CMP_METRICS_DIR` point), never shared between replicas:

| Store | On a second replica (cold) | When the sidecar **container** restarts (the emptyDir stays) | When the **pod** is replaced (a new emptyDir) |
|---|---|---|---|
| **Chart fetch cache** (`charts/`) | misses: the replica clones the chart once, then hits | kept; a fetch the restart interrupted leaves a `.tmp-*` directory, removed by a later fetch that stores a chart once it is 10 minutes old; a dead process's file lock is released by the kernel | empty: one clone per chart commit again |
| **Pre-render cache** (`renders/`) | misses: one full render per Application, then hits | kept; every entry is checked against its SHA-256 on read, and a torn or unreadable one is a miss | empty |
| **Cleared tree** (`*.json`) | misses: one call to the core per tree (the core answers the same cleared change, so the stamps are the same); while the core is unreachable, a tree this replica has not cleared is an outage hold | kept (at most 4096 entries, the oldest written going first) | empty: while the core is unreachable, a tree this replica never cleared is an outage hold, not served |
| **Last-known-good** (`lkg/`, off by default) | empty: a fault on this replica fails closed until it has cleared a render of those inputs itself | kept | empty: it covers faults within a pod's life only ([last known good](settings.md#last-known-good-optional-off-by-default)) |
| **Metrics store** (`CLEARANCE_CMP_METRICS_DIR`, off by default) | its own counts; every replica is scraped and the rules sum across pods ([metrics](operating.md#metrics-and-alerts-optional-off-by-default)) | kept, counts continue | a counter reset, which `rate()` handles |
| **Render scratch** (`clearance-render-*`, `clearance-lookup-*` under `/tmp`) | none | a run killed before its cleanup (SIGKILL: Argo CD's exec timeout, an OOM kill) leaves its scratch; a later render removes any older than 10 minutes | gone |
| **Render slots** (`slots/`, `CLEARANCE_CMP_MAX_RENDERS`) | its own: the bound is per pod, so two replicas render up to twice as many at once (and call the core up to twice as often) | kept (lock files only) | empty |

So a cold replica is **correct, only slower**: it emits byte for byte what a warm one does (the same render, the same
change id from the core, the same stamps) and pays one clone per chart commit, one full render and one core call per
Application on its first request. Argo CD's own manifest cache (in Redis) is shared by every replica, so a replica only
renders what that cache does not already answer. Nothing a replica writes is read by another, so there is nothing to
keep consistent between them; within one pod, concurrent renders share the caches under their locks (one fetch per
chart commit, writes renamed into place).

**Disruptions.** With the PDB a drain or a cluster upgrade evicts one replica at a time, and the other keeps rendering.
A replica that is not ready receives no new requests. A render already running on the evicted pod either finishes or
is killed with the pod; the 90 s grace period is there so the default 30 s does not cut off a run that may take up to
the plugin's 80 s (whether the cmp-server waits for it after SIGTERM is Argo CD's behaviour, not tested here). A killed
render leaves nothing that another replica reads: the Application shows a comparison error until its next refresh,
which a ready replica answers. Size the emptyDir (or its `sizeLimit`) per pod, as for one replica
([sizing the cache](settings.md#every-setting)): the bounds are per pod.

**What CI checks.** The `cmp-ha` job (`.github/workflows/cmp.yaml`) renders the example with the `argo-cd` chart and
checks the two replicas, the PDB selecting them, the grace period and the sidecar on a per-pod emptyDir, and runs the
tests that a second replica with a cold cache and a replica restarted mid-write emit the same manifests, that renders
sharing one cache directory are safe, that the tree cache is bounded and that a killed run's scratch is swept
(`providers/argocd/cmp/ha_test.go`). It also checks the init container's image and rights in every install of
[the sidecar page](sidecar.md) except OpenShift GitOps (`tools/cmp-tools-check.py`). A kind cluster running Argo CD with two repo-server replicas is not part of CI.
