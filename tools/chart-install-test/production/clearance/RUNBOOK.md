# Runbook: install Clearance 0.76.0

For the person who installs it. An assistant wrote this folder from the team's answers. It has changed no cluster, and it
has seen no secret.

## Open points

None. Every question was answered, and every check below passed.

## What was checked, and what was not

Checked on the assistant's machine, with no cluster:

| Check | Result |
|---|---|
| Signature of the chart, `ghcr.io/jfillman/charts/clearance:0.76.0` | verified, `sha256:ec3e1d3fdcef742ec117671f7d145d8f6fe51af6c981fa49fb43ac1d9681a887` |
| Signature of the image, `ghcr.io/jfillman/clearance:v0.76.0` | verified, `sha256:de20cab294fe187044568148f599d84f855cfbf4c767af7e5a2e366637e5ad51` |
| `helm lint --strict` and `helm template` with the two values files | passed, 19 objects |
| Every setting is one the chart has | yes |
| No secret, no example value and no placeholder is left | none found |

The list for production:

| Part | State |
|---|---|
| People sign in | set |
| Who owns what | set: `web` belongs to `team-web`; `reviewers` is the second group |
| The signing key | set; you make the key in step 1 |
| The ledger, with a witness | set; you make the key in step 1, and the audit team adds its public half in step 2 |
| TLS | set; you bring the certificates in step 1 |
| Alerts | set |
| Backups | no setting: the database team does it, and step 6 proves it |

Not checked: that the cluster reaches the database, the identity provider and the witness; that the certificates are right;
that a person can sign in; that a backup can be restored. The steps below show each one.

## Steps

No command below names a cluster. Before you start, run `kubectl config current-context` and be sure it is the right one.

### 1. The namespace and the Secrets

```shell
kubectl create namespace clearance
```

Make these five Secrets in the namespace `clearance`. None of them goes into Git or into a chat.

| Secret | Key | What it holds |
|---|---|---|
| `clearance-db` | `uri` | The connection string of your Postgres |
| `clearance-signing-key` | `signing-key.pem` | A new private key. It signs the token of each cleared change |
| `clearance-ledger-key` | `ledger-key` | A new private key. It signs the evidence log |
| `clearance-core-tls` | `tls.crt`, `tls.key` | The certificate for `clearance-core.clearance.svc`, from your CA |
| `clearance-api-tls` | `tls.crt`, `tls.key` | The certificate for `clearance-api.clearance.svc`, from your CA |

Run this line by itself, then paste `postgres://<user>:<password>@<host>:5432/<database>`. It is not shown and not kept in the
shell's history.

```shell
read -rs DSN && printf %s "$DSN" | kubectl -n clearance create secret generic clearance-db --from-file=uri=/dev/stdin; unset DSN
```

Then the other four:

```shell
# work in a folder that only you can read
umask 077 && mkdir clearance-keys && cd clearance-keys
openssl ecparam -name prime256v1 -genkey -noout -out signing-key.pem
kubectl -n clearance create secret generic clearance-signing-key --from-file=signing-key.pem
clearance ledger keygen --name clearance-production --out ledger.key      # prints the public key: keep it for step 2
kubectl -n clearance create secret generic clearance-ledger-key --from-file=ledger-key=ledger.key

# with the certificate and key files from your CA
kubectl -n clearance create secret tls clearance-core-tls --cert=core.crt --key=core.key
kubectl -n clearance create secret tls clearance-api-tls --cert=api.crt --key=api.key
```

- **What to see**: `kubectl -n clearance get secrets` lists the five names.
- **Then**: keep a copy of the two new keys where your team keeps such keys, and delete the folder `clearance-keys`.
- **To go back**: `kubectl delete namespace clearance`. Nothing else exists yet.

### 2. The witness

Give the audit team the public key that `keygen` printed. They add it to the logs that `example-witness` confirms.

- **What to see**: their word that it is there. Until then the evidence is kept, but no witness has confirmed it.
- **To go back**: they remove the key again.

### 3. Review and merge

Push the branch `clearance-production` and open a pull request to `main`. A person who may change Clearance approves it.
Merge it, then apply the parent Application, once:

```shell
kubectl apply -f clearance/bootstrap.yaml
```

- **What to see**: `kubectl -n argocd get applications` lists `clearance-apps` and, a little later, `clearance`.
- **To go back**: `kubectl -n argocd delete application clearance-apps clearance`. That leaves Clearance running. To give up
  this install, delete the namespace `clearance` too. That deletes the volume of the evidence log; the records themselves
  are in your database, which stays.

### 4. Check the install

```shell
kubectl -n argocd get application clearance \
  -o jsonpath='{.status.sync.status} {.status.health.status} {.status.sync.revisions[0]}{"\n"}'
kubectl -n clearance exec deploy/clearance-core -- /clearance chain verify
kubectl -n clearance get pods -o jsonpath='{range .items[*]}{.metadata.name} {.status.containerStatuses[0].imageID}{"\n"}{end}'
```

- **What to see**: `Synced Healthy 0.76.0`; then `ok <count> head <hash>`; then, on each pod, the image digest from the
  table above.
- **If it is not Healthy**: read `kubectl -n clearance logs deploy/clearance-core`. If the database does not answer, find
  its address and add that one address to `networkPolicy.postgres.to`, by a commit. Do not turn the network policy off.
- **To go back**: do step 3's way back, and revert the merge commit.

### 5. One change, end to end

Run the CI job `ci/deploy-gate` for a small change of the application `web`. If it is held, have a member of `team-web`
sign in and clear it.

- **What to see**: `chain verify` counts more records than before.
- **If the person cannot sign in**: the core must reach `192.0.2.10` on port 443, and the token's audience must be `clearance`.
- **To go back**: nothing to undo. A record stays in the evidence for good.

### 6. A backup that was restored once

Ask the database team to restore a backup into a new, empty database and to check it, as
[Backup and restore](https://docs.clearancehq.dev/backup/) says.

- **What to see**: the check passes on the restored copy.
- **Until you have seen it**, do not rely on this install for production.
- **To go back**: delete the copy.

## Upgrade

1. Run `clearance upgrade check --to <new version> --url <the core's address> --token-file <file>`, and read
   [the release's notes](https://docs.clearancehq.dev/upgrade/notes-by-release/).
2. If the check names a no-rollback release, take a backup first.
3. Change `targetRevision` in `apps/clearance-app.yaml`, have it reviewed, and merge it. Then do step 4 again.

## Roll back

Revert the commit that changed `targetRevision`. After a no-rollback release the older version refuses to start: the way
back is then the backup from before the upgrade.

## Later

You chose no collectors and no gate for Argo CD applications now. If you add the gate, it starts in warn mode: it reports,
and blocks nothing.
