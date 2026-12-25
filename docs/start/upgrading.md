---
summary: "Upgrade Clearance by checking the target release, then changing the version in Git, or helm upgrade; some releases cannot be rolled back."
brief: >-
  Run clearance upgrade check for the target release before you upgrade: it says what the schema does, whether the
  release is no-rollback, and which providers the new core would refuse, which go first. Then change the version in Git
  for Argo CD, or run helm upgrade, and verify the chain. The core restarts rather than overlaps, verifies the chain from genesis, and applies its schema migrations at
  start, forward only, under the writer lock. Rolling back works across expand migrations; past a no-rollback
  release the way back is to restore the pre-upgrade backup, never a downgrade.
audience: [operate]
depth: 2
component: install
---

# Upgrading Clearance

<figure class="clr-diagram" markdown>
![Upgrade, rollback and version skew: check, upgrade providers, upgrade the core, and the way back](../visuals/upgrade.svg)
<figcaption>Upgrade, rollback and version skew. A contract migration closes the door back; a backup is the way through it.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Run clearance upgrade check first; it names any release on the way that cannot be rolled back, so you take a backup. Upgrade any provider the new core would refuse, then the core, which applies migrations forward only. To roll back, start the older core, which accepts a newer schema if it meets the schema's min_core; after a contract migration, restore the backup instead.
</details>
</figure>

## Upgrade with Argo CD

**What you do.** Check the new release first, with your core's address and a token in the file `token`. Go on only if the exit code is 0. Then set
`targetRevision: {{ clearance_version }}` in `clearance/apps/clearance-app.yaml`, and merge it: Argo CD does the upgrade.

```shell
clearance upgrade check --to {{ clearance_tag }} --url https://clearance.example.com --token-file token \
  --provider argocd-agent=0.74.0
echo "exit $?"
```

**What you should see.** After the merge, the new version is in place, and the evidence chain still verifies.

```shell
kubectl -n argocd get application clearance \
  -o jsonpath='{.status.sync.status} {.status.health.status} {.status.sync.revisions[0]}{"\n"}'
kubectl -n clearance exec deploy/clearance-core -- /clearance chain verify
```

```text
Synced Healthy {{ clearance_version }}
ok <count> head <hash>
```

**If you do not.** Exit 1 from the check means that something blocks the upgrade, or that it could not reach the core or read the release's
files: it says which. Exit 2 is a mistake in the command. To roll
back, revert the commit; past a no-rollback release, restore the backup instead.

**Read more:** [upgrading with Argo CD, step by step](../install/argocd.md#upgrade)

## What it is

The schema is versioned. The new core applies the migrations it carries at start, each in one transaction, and a core
older than the schema's `min_core` refuses to start with `schema_requires_newer_core`. Each release's notes, and
`upgrade check`, say whether it is **no-rollback**. Compatibility is a table, `compat.json`, shipped with each release.

## When you need it

Every upgrade, and before a rollback.

## The second way, with Helm

```shell
clearance upgrade check --to {{ clearance_tag }} --url https://clearance.example.com --token-file token \
  --provider argocd-agent=0.74.0 \
  && helm upgrade clearance oci://ghcr.io/jfillman/charts/clearance --version {{ clearance_version }} -n clearance -f clearance/values/clearance-values.yaml
helm test clearance -n clearance --logs           # verifies the evidence chain, read-only
```

Without a running core, use `--current-file` with a saved `GET /v1/version` answer; `--compat` and `--notes` take a
local file in place of the release's assets. The core restarts (it never overlaps), so callers fail closed for the
seconds in between; `/readyz` is 503 while it verifies the chain.

## Three things that go wrong

!!! warning "Caution: three things that go wrong"
    1. **Rolling back past a no-rollback release.** The older core refuses to start with
       `schema_requires_newer_core`. The way back is to restore the pre-upgrade backup
       ([backup and restore](../backup.md)), taken before you upgrade, then run `clearance restore verify`. With Argo CD,
       [stop its automated sync first](../backup.md#first-if-argo-cd-runs-the-install-stop-its-automated-sync), or it starts
       the core again while you restore.
    2. **The wrong order.** A provider the new core would refuse is rejected with HTTP 412
       `provider_version_unsupported`, so upgrade it first. Some releases need the core first (0.70.0 and the plugin):
       `upgrade check` and the release's section in [the upgrade page](../upgrade.md) say which.
    3. **No product domain.** From 0.75.0 the chart does not render, so the upgrade changes nothing, until you add `productDomain`. An
       existing install names its legacy domain and keeps its names until it migrates
       ([the migration steps](../upgrade/notes-0-69-to-0-75.md#0750-name-the-product-domain-on-every-install)).

## Go deeper

- [Upgrading, rolling back and version skew](../upgrade.md): the rules, the table and every release's notes
- [Backup, restore and the support bundle](../backup.md)
- [The product domain and its migration](../product-domain.md)
- [Cutting a release](../releasing.md) and [deprecations](../deprecations.md)
