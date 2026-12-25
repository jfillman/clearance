---
summary: "Break-glass, the support bundle, sizing and uninstall for Clearance on OpenShift. Not run on an OpenShift cluster."
brief: >-
  Part of the draft OpenShift guide, which has not been run on an OpenShift cluster: opening a break-glass window,
  collecting a support bundle, the requests and limits on a shared GPU node, and the order for removing Clearance.
  Each step is marked as the main guide marks it.
audience: [operate]
depth: 3
component: install
---

# Installing on OpenShift: break-glass, support, sizing and uninstall

Part of [Installing Clearance on OpenShift](../install-openshift.md), which is a draft: nothing has been run on an OpenShift cluster.

## Break-glass

**Read** ([gate.md](../gate/exceptions.md#break-glass), [cli.md](../cli/commands.md#writes)). An admin (`admins`, or a delegate naming one) opens a window
of at most four hours on one protected environment: the core records `breakglass.open` before any effect, and every change in the
window is still reported and tagged with the window's id. It clears nothing and applies nothing: Clearance holds no write
credential to the cluster, so the window is what you use while you apply a fix by another route.

```shell
clearance login
clearance breakglass open --cluster ocp-example --env prod --ttl 30m --reason "<what is broken, ticket id>"
clearance breakglass list
clearance breakglass close <id>
```

`open` is always interactive and asks you to confirm the scope and the reason it will record. When the window ends the core
writes `breakglass.close` listing what providers reported in it, with the limit that a change made directly appears only if a
detector watching this environment reported it. The environment must be one Clearance protects (otherwise
`DG-BREAKGLASS-SCOPE`: there is no glass to break). Break-glass needs the core to be up. When the core is unreachable, the plugin's outage policy and its
last-known-good setting decide what syncs ([install-argocd-plugin.md](../install-argocd-plugin/settings.md#last-known-good-optional-off-by-default)).

## The support bundle

**Built, beta, on `main` and not yet in a release** (v0.75.0 does not have it). `clearance support-bundle` (N-11) writes one
`tar.gz` with the versions, the settings' names (never their values), the `doctor directory` check and the recent error
lines of a log you pipe in ([the CLI](../cli/chain-and-support.md#clearance-support-bundle-beta), [backup.md](../backup.md#the-support-bundle)). It does
not collect the cluster side, so also collect by hand and redact: `helm list -A`, `helm get values` (never a Secret),
`oc -n clearance get pods -o wide`, the pods' logs, `clearance-cmp doctor` from the repo-server sidecar, and `clearance coverage`.
On a release before it, collect all of that by hand. Do not attach a Secret, a token or a DSN.

## Sizing on a shared GPU node

**Rendered** (the requests and limits below are from `helm template` of the three example files; the sidecar's are from the
example `ArgoCD` resource).

Clearance asks for no GPU, no `nvidia.com/gpu` and no CPU limit. It sets CPU requests and memory limits only, so it shares a
GPU node without competing for the device or being CPU-throttled:

| Pod | Replicas | CPU request | Memory request | Memory limit |
|---|---|---|---|---|
| core | 1 | 500m | 128Mi | 512Mi |
| api | 2 | 25m each | 64Mi each | 256Mi each |
| web UI | 1 | 25m | 64Mi | 256Mi |
| agent | 1 | 20m | 32Mi | 128Mi |
| grant-expiry webhook | 2 | 10m each | 24Mi each | 96Mi each |
| observe-k8s (optional) | 1 | 50m | 64Mi | 384Mi |
| plugin sidecar, in the repo-server pod | 1 | 50m | 128Mi | 2560Mi |

The requests sum to about 0.67 CPU and 0.52 GiB without the optional collector, and 0.72 CPU and 0.58 GiB with it. The
limits are larger: the sidecar's 2560Mi covers four renders at once at 512Mi per step plus 512Mi for the plugin, and is the one
to lower on a small node (`CLEARANCE_CMP_MAX_RENDERS`, `CLEARANCE_CMP_RENDER_MAX_MEMORY`; [Render limits](../install-argocd-plugin/settings.md#render-limits-and-the-filesystem-sandbox)).
Postgres is separate: your own, or CloudNativePG's default of 50m / 128Mi requests and a 512Mi limit, with 2Gi of storage.
These are the defaults and the chart's, not measurements: a measured run on a single-node cluster is an owed live check.

## Uninstall

**Not built as a tool.** A supported uninstall (N-13) does not exist yet. What follows is from the docs of each part, in the
order that keeps the cluster safe, and was not run:

1. If the admission policy is in Deny, remove each Application's protection first (delete `<prefix>protect`, which the agent
   reverses: report the removal, take the label off, put the original sources back), or objects without a stamp are refused
   ([install-argocd-plugin.md](../install-argocd-plugin/operating.md#turning-it-off-again)). Set `gate.enforce: false` first if you can.
2. Remove the `clearance-cmp` container and its two volumes from the `ArgoCD` resource's `spec.repo`. An Application that still
   names the plugin shows a `ComparisonError`, never an ungated sync.
3. `helm uninstall clearance-argocd-agent -n clearance`. The chart installs the `ClearanceGrant` CRD with `helm.sh/resource-policy: keep`, so
   `helm uninstall` leaves it and every grant in place; remove it yourself when no grant is wanted (`oc delete crd clearancegrants.<group>`; `clearance product-domain names` prints the group), and any
   namespace label the agent set (its `protected-by` label says which are its).
4. `helm uninstall clearance -n clearance`. **The evidence chain is in Postgres and stays there**: drop the database only when
   you have exported what you must keep (`clearance packet`, [packet.md](../packet.md)). With `cnpg.enabled` the chart's
   `Cluster` stays too, and is deleted by name ([chart.md](../install/chart.md#removing-the-release-keeps-the-database)). The core's signing key and the web client's
   Secrets are yours to remove.
5. Remove the `ClusterLogForwarder`, the observe-k8s release and the `APIServer` audit profile if you set them.
