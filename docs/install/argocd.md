---
summary: "Install, check, upgrade and roll back Clearance with Argo CD: one Application, your values in Git, and no secret in Git."
brief: >-
  Argo CD is the main way to install Clearance. One Application takes the published chart by version from the OCI
  registry and the values from your own Git repository. The namespace, the Postgres database and its Secret come first,
  then the core and the read API, then the collectors and the Argo CD plugin. Clearance does not gate its own install, so
  a repair never waits for the core that is down. Argo CD does not run the chart's test hook, so the page gives the same
  chain check as a command. An upgrade is a changed version in Git, after clearance upgrade check; a rollback is a
  reverted commit, within the limits of the schema.
audience: [operate]
depth: 3
component: install
ids: [DOC-16]
---

# Installing Clearance with Argo CD

*Following along? Go back to [step 3](../start/follow-along.md#step-3).*

This is the main way to install Clearance and keep it: Git holds the version and the values, and Argo CD applies them.
If you do not run Argo CD, [install with Helm](chart.md#install) instead: it is the same chart and the same values file.

To have an assistant write this folder with your answers, and a runbook, use [the production prompt](../ai/production-prompt.md).

This page installs **Clearance**. The [Argo CD plugin](../install-argocd-plugin.md) is a different thing: it gates your
*applications*, and it comes after the core.

## The folder

The example is [`docs/examples/argocd/`](https://github.com/jfillman/clearance/tree/main/docs/examples/argocd/). Copy it into your
Git repository as `clearance/`:

| File | What it is |
|---|---|
| `clearance/bootstrap.yaml` | An Application that keeps `clearance/apps/` applied. You apply it once |
| `clearance/apps/clearance-app.yaml` | The Application for the core and the read API |
| `clearance/values/clearance-values.yaml` | The chart's values: [the base](settings.md#level-1-the-base-for-everyone) |
| `clearance/values/clearance-production-values.yaml` | Optional: [what to add before production](settings.md#level-2-before-production), as a second line in `valueFiles` |
| `clearance/secrets/clearance-db.yaml` | Optional: an ExternalSecret for the database Secret |

Replace four things: `git.example.com/platform/gitops.git` with your repository (in `bootstrap.yaml` and
`apps/clearance-app.yaml`), `CLEARANCE_VERSION` with `{{ clearance_version }}`, the database's address range, and the callers. The
files name Argo CD's namespace as `argocd`; change it if yours differs.

## 1. What must exist first

- **Kubernetes** 1.27 or newer, and **Argo CD**. CI installs this folder on Argo CD v3.6.7. Use at least
  the patch 3.4.19 on 3.4, 3.5.13 on 3.5, or 3.6.7 on 3.6: they fix two critical faults of Argo CD
  ([GHSA-43vj-mr2c-f2gw](https://github.com/argoproj/argo-cd/security/advisories/GHSA-43vj-mr2c-f2gw),
  [GHSA-32j2-vqvw-hj3m](https://github.com/argoproj/argo-cd/security/advisories/GHSA-32j2-vqvw-hj3m)). The plugin has
  [its own range](../install-argocd-plugin/sidecar.md#prerequisites). Argo CD needs read access to your Git repository, and
  its repo-server must reach `ghcr.io`.
- **The namespace.** It holds the Secret, so it comes before the first sync:

  ```shell
  kubectl create namespace clearance
  ```

- **A Postgres database** the cluster can reach. PostgreSQL 15 to 18 are supported; CI tests 15, 17 and 18.
- **The database Secret**, `clearance-db`, with the connection string under the key `uri`. No secret goes into Git. Make it
  in one of two ways:

  By hand. Run this line by itself, then paste `postgres://<user>:<password>@<host>:5432/<database>`. It is not shown, and not kept
  in the shell's history:

  ```shell
  read -rs DSN && printf %s "$DSN" | kubectl -n clearance create secret generic clearance-db --from-file=uri=/dev/stdin; unset DSN
  ```

  Or from a secret store, with the [External Secrets Operator](https://external-secrets.io/) in the cluster: edit
  `clearance/secrets/clearance-db.yaml` to name your store and entry, and apply it.

  ```shell
  kubectl apply -f clearance/secrets/clearance-db.yaml
  kubectl -n clearance wait --for=condition=Ready externalsecret/clearance-db --timeout=60s
  ```

  Other Secrets, such as [the token signing key](chart.md#the-clearance-token-signing-key), come the same way: the chart's
  values name a Secret, and never hold its value.

## 2. The core and the read API

The Application, `clearance/apps/clearance-app.yaml`. Its first source is the published chart, by version. Its second is your
repository, named `values`, so that `$values` in `valueFiles` is that repository's root:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: clearance
  namespace: argocd
spec:
  project: default
  destination:
    server: https://kubernetes.default.svc
    namespace: clearance
  sources:
    - repoURL: ghcr.io/jfillman/charts
      chart: clearance
      targetRevision: {{ clearance_version }}
      helm:
        valueFiles:
          - $values/clearance/values/clearance-values.yaml
    - repoURL: https://git.example.com/platform/gitops.git
      targetRevision: main
      ref: values
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
```

The values, `clearance/values/clearance-values.yaml`:

```yaml
productDomain: clearancehq.dev
database:
  existingSecret: clearance-db
verifiers: ["ci/deploy-gate"]
networkPolicy:
  core:
    from:
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ci}}
  postgres:
    to:
      - ipBlock: {cidr: 10.0.12.0/24}
```

Commit and push the folder, then apply the bootstrap once:

```shell
kubectl apply -f clearance/bootstrap.yaml
```

If you already have a parent (an app of apps or an ApplicationSet), add `apps/clearance-app.yaml` to it and leave
`bootstrap.yaml` out.

- **The registry has no `oci://`.** With `chart:` set, Argo CD reads a `repoURL` with no scheme as an OCI registry
  ([Argo CD: Helm](https://argo-cd.readthedocs.io/en/stable/user-guide/helm/)). The chart is public, so it needs no credential.
- **The Application's name is the Helm release name.** Keep `clearance`, or the Services get other names.
- **The chart needs no sync wave, no `CreateNamespace` and no `ServerSideApply`.** Its order is in the readiness of its pods.

!!! warning "Caution: deleting the Application removes Clearance"
    - **`argocd app delete clearance` and *Delete* in the UI cascade by default**: they remove Clearance from the cluster, with or
      without a finalizer in the file ([Argo CD: App Deletion](https://argo-cd.readthedocs.io/en/stable/user-guide/app_deletion/)).
    - **The evidence stays.** A database of your own is never one of the chart's objects. With `cnpg.enabled` the chart's
      `Cluster` is one, but it is marked `Prune=false,Delete=false`: neither a cascading delete, nor a sync after you set
      `cnpg.enabled` to `false`, removes it, its volumes or its data. After the second, the Application shows `OutOfSync`,
      because the `Cluster` is on the cluster and not in the chart's output. A new Application with the same name and values
      takes it over. What the kept database lacks, and how to delete it on purpose:
      [chart.md](chart.md#removing-the-release-keeps-the-database).
    - **An install from before this protection needs a sync of its own first.** Sync the newer chart with `cnpg.enabled`
      unchanged, check that the `Cluster` has the annotations ([the command](chart.md#removing-the-release-keeps-the-database)),
      and only then turn it off or delete the Application. If one sync does both, nothing puts the annotations on the
      `Cluster`, and Argo CD deletes it with the evidence.
    - **Deleting the namespace deletes the database**, with or without the annotations.
    - **A plain `kubectl delete` of the Application, or `argocd app delete clearance --cascade=false`, leaves Clearance running.**
      The example has no `resources-finalizer`; with one, `kubectl delete` cascades too.
    - **The parent, `clearance-apps`**: a cascading delete also deletes the `clearance` Application, but Clearance keeps running,
      because that Application has no finalizer. A plain delete leaves the `clearance` Application in place as well.

## 3. Check it

After the first apply, wait for Argo CD to make the Application, sync it, and start the core:

```shell
for i in $(seq 60); do kubectl -n argocd get application clearance 2>/dev/null && break; sleep 5; done     # the parent makes it
kubectl -n argocd wait application/clearance --for=jsonpath='{.status.sync.status}'=Synced --timeout=5m
kubectl -n clearance rollout status deploy/clearance-core --timeout=10m
```

If the first line keeps waiting, look at the parent: `kubectl -n argocd describe application clearance-apps`. Then check:

```shell
kubectl -n argocd get application clearance \
  -o jsonpath='{.status.sync.status} {.status.health.status} {.status.sync.revisions[0]}{"\n"}'   # Synced Healthy {{ clearance_version }}
kubectl -n clearance exec deploy/clearance-core -- /clearance chain verify                          # ok <count> head <hash>
```

The second command verifies the evidence chain from genesis, read-only, and exits 1 if a record is bad. It is what `helm test`
runs. **Argo CD does not run it for you**: the chart's test is a `helm.sh/hook: test` resource, a hook Argo CD does not support
and skips ([Argo CD: Helm hooks](https://argo-cd.readthedocs.io/en/stable/user-guide/helm/#helm-hooks)). It never creates that pod,
and *Healthy* does not mean that this check ran. `helm test` itself does not work here either, because Argo CD renders the
chart and leaves no Helm release.

If you cannot `exec` into pods, run [`clearance chain verify`](../cli/chain-and-support.md#clearance-chain-verify) with the database's connection
string from a place that can reach the database.

## 4. Then the collectors and the plugin

Add these when the core is Healthy. Each calls the core, so it only fails and retries before that.

1. **The audit collectors**, the [Kubernetes](../observe-k8s.md) and [AWS](../observe-aws.md) ones: copy `apps/clearance-app.yaml` to a new
   file in `apps/`, and change the Application's name, the `chart` (`clearance-observe-k8s` or
   `clearance-observe-aws`), the values file and the destination namespace. Give each chart the same `productDomain`.
2. **The gate for your applications**: the `clearance-argocd-agent` chart the same way, then the plugin, which is a sidecar
   of Argo CD's own repo-server and not a chart ([its guide](../install-argocd-plugin/sidecar.md)). List the repo-server's service
   account in the core's `verifiers`, and its namespace in `networkPolicy.core.from`.

The order is the order you commit them in. Sync waves between Applications do not wait for the earlier one to be Healthy unless you
restore the Application health check that Argo CD removed in 1.8
([Argo CD: health](https://argo-cd.readthedocs.io/en/stable/operator-manual/health/#argocd-app)).

## Clearance does not gate its own install

The Application uses Argo CD's own Helm support, not the `clearance-cmp` plugin, and does not carry the `protect`
annotation. Keep it that way, for the agent and the collectors too.

The gate fails closed: when the core is down, a gated change waits. If Clearance's own Application were gated, the change that
repairs the core would wait for the core. So review a change to this folder the way you review any other: a required
approval in Git, by people who may change Clearance.

## Upgrade

An upgrade is a changed version in Git. The sync is automatic, so the check comes **before** the merge:

1. Run the check against the running core. It names a no-rollback release and any provider to upgrade first:

    ```shell
    clearance upgrade check --to {{ clearance_tag }} --url https://clearance.example.com --token-file token
    ```

2. Read [the release's notes](../upgrade/notes-by-release.md). If the check names a no-rollback release,
   [take a backup](../backup.md).
3. On exit 0, change `targetRevision` in `clearance/apps/clearance-app.yaml`, and `image.digest` too if your values set it (a digest
   wins over the version). Merge it. Argo CD polls Git about every
   three minutes unless you have a webhook.
4. [Check it](#3-check-it) again.

The core restarts and never overlaps, so callers fail closed for the seconds in between. The Application is *Progressing* until
the core has verified the chain. If the render fails, as it does with no `productDomain`, the Application shows the error
and nothing changes in the cluster.

## Roll back

Revert the commit that changed `targetRevision`. `argocd app rollback` is refused while automated sync is on
([Argo CD: automated sync](https://argo-cd.readthedocs.io/en/stable/user-guide/auto_sync/)), and Git would no longer say what runs.

The schema only moves forward. Reverting works across expand migrations; past a no-rollback release the older core
refuses to start, and the way back is the backup
([No-rollback releases and the way back](../upgrade/how-upgrades-work.md#no-rollback-releases-and-the-way-back)).
**Before a restore, stop the automated sync, in Git**: otherwise Argo CD starts the core again while you restore
([how, and when to turn it on again](../backup.md#first-if-argo-cd-runs-the-install-stop-its-automated-sync)).

## What is tested

The `argocd-install` job (`tools/chart-install-test/argocd.sh`) copies the example folder into a Git repository, with the placeholders
filled, and installs it with Argo CD on a new kind cluster with a plain Postgres:

- the last published release, from `ghcr.io`, becomes Healthy and its chain verifies;
- a commit that changes only `targetRevision` upgrades it to the chart and image of the change under test, and the chain still holds
  what was recorded before;
- what Argo CD applied equals the manifest of a `helm install` with the same values, for both versions;
- a folder that an agent made with [the production prompt](../ai/production-prompt.md), both values files included, becomes
  Healthy with no edit. Its identity provider and its witness do not exist, so this does not test a sign-in or a witnessed log.

The `keep-database` job (`tools/chart-install-test/keep-database.sh`) checks on Argo CD that the chart's own database outlives a
prune and a cascading delete, and that a new Application takes it over.

It does not test the ExternalSecret, the rollback, or the other charts under Argo CD.
