# Installing Clearance 0.76.0: runbook

For the person who installs it. Argo CD applies the files in this folder; you run the other steps by hand. Nothing has
been installed yet.

**What gets installed:** the *core* (decides about changes and records them; always one copy) and the *read API* (two
copies), in the namespace `clearance`. They use our own Postgres. No collectors and no gate for Argo CD applications yet,
so **nothing here blocks or changes a deployment**.

**Words used here:** the *evidence chain* is the list of records in Postgres, each naming the one before. The *ledger* is a
signed log of that chain. The *witness* is the audit team's service that countersigns the log, so a rewrite shows.

| File | What it is |
|---|---|
| `clearance/bootstrap.yaml` | An Application that keeps `clearance/apps/` applied. You apply it once |
| `clearance/apps/clearance-app.yaml` | The Application for the core and the read API |
| `clearance/values/clearance-values.yaml` | The base settings |
| `clearance/values/clearance-production-values.yaml` | Sign-in, who approves, keys, witness, TLS, alerts |

There is no `secrets/` folder: the Secrets are made by hand (section 3).

## 1. Open points, what was checked, what was not

### Open points

None. Every setting comes from an answer, the release, or the chart's own default. Section 4 still has steps that only you
and other teams can do (Secrets, the witness, the gateway routes, checks).

One value was **told, not read**: `oidc.jwksURL` could not be checked from where the files were written (the host did not
resolve). Step 1 checks it before the merge.

### Checked on 2026-12-25, with no cluster

| Check | Result |
|---|---|
| Signature of the chart and of the image (`cosign verify`, identity of the release workflow at `v0.76.0`) | passed |
| `helm pull` 0.76.0; the pulled digest equals the signed one | passed |
| `helm lint --strict` with both values files, in order | passed, 0 failed (one note: chart has no icon) |
| `helm template` with both files | passed, 19 objects |
| Every key set in the values is in `helm show values` of this chart | passed |
| No secret, documentation example or unfilled placeholder in the YAML files | passed |
| The witness's public key matches its name (key id `d80fcc41`) | passed |

Digests:

| Reference | Digest |
|---|---|
| `ghcr.io/jfillman/charts/clearance:0.76.0` | `sha256:ec3e1d3fdcef742ec117671f7d145d8f6fe51af6c981fa49fb43ac1d9681a887` |
| `ghcr.io/jfillman/clearance:v0.76.0` | `sha256:de20cab294fe187044568148f599d84f855cfbf4c767af7e5a2e366637e5ad51` |

The values name the image by tag `v0.76.0` (the chart's default), not by digest. Step 6 compares what runs with the
digest above.

| Needed before production | State |
|---|---|
| People sign in | done in the files; proved only by step 8 |
| Names match (Git login and email) | done in the files; proved only by step 8 |
| Who owns what | done |
| Token signing key | done in the files; you make the Secret |
| Ledger with a witness | done in the files; the audit team must add the log's key (step 4) |
| TLS | done in the files; you make the two certificates. Plain http stays on as well for now (section 7) |
| Backups | the database team backs up every night; a restore is **not yet tried** (step 9) |
| Alerts | done in the files; step 6 checks that Prometheus sees them |

### Not checked

- Nothing ran against a cluster, the database, the identity provider or the witness.
- The `clearance` command was not run here: its commands below come from its documentation.
- **`clearance restore verify` is not tested until a person has run it.**

### Worth knowing

- **A restore from a nightly backup can lose a day of records, and the witness will notice.** `restore verify` then fails,
  and the ledger stays stalled until the log gets a new name that the witness is given. Ask the database team for
  point-in-time recovery (WAL archiving) so a restore loses far less.
- Argo CD reads Git over plain `http`. Anyone who can alter that traffic can alter who may approve. Ask for `https`.
- Ask the database team whether Postgres offers TLS. If it does, say so in the connection string (step 3); a private CA
  for it needs more than these files set.
- `172.16.0.0/12` is wide. If the control plane team gives a smaller range or single addresses, narrow
  `networkPolicy.kubeAPIServer.cidrs`.

## 2. Tools

| Tool | For | Where to get it |
|---|---|---|
| `git` | the branch and the merge | https://git-scm.com/downloads |
| `kubectl` | the cluster | https://kubernetes.io/docs/tasks/tools/ |
| `openssl` | keys and certificate requests | your system's package, or https://www.openssl.org |
| `curl`, `jq`, `dig` | checks | https://curl.se , https://jqlang.org/download/ , your system's DNS tools package |
| `cosign`, `helm` | checking the release again | https://docs.sigstore.dev/cosign/system_config/installation/ , https://helm.sh/docs/intro/install/ |
| `psql`, `pg_dump`, `pg_restore`, `createdb` | the restore test | https://www.postgresql.org/download/ (version at least that of the server) |
| `clearance` | keys, checks, signing in | build it, below |

The release has no ready-made `clearance` program. With Go 1.26 or newer (https://go.dev/dl/), per
https://docs.clearancehq.dev/cli.md:

```shell
go install github.com/jfillman/clearance/cmd/clearance@v0.76.0
export PATH="$PATH:$(go env GOPATH)/bin"
```

Run the steps in one terminal, from the root of this repository. First, name the cluster. Run this line by itself, then
type the context name (`kubectl config get-contexts` lists them):

```shell
read -r CTX
```

## 3. The Secrets to make before the first sync

| Name (namespace `clearance`) | Key | What it holds |
|---|---|---|
| `clearance-db` | `uri` | the Postgres connection string |
| `clearance-signing-key` | `signing-key.pem` | the private key that signs tokens of cleared changes |
| `clearance-ledger-key` | `ledger-key` | the private key that signs the ledger |
| `clearance-core-tls` | `tls.crt`, `tls.key` | the core's certificate |
| `clearance-api-tls` | `tls.crt`, `tls.key` | the read API's certificate |

No value goes into Git, a chat or a ticket. The commands are in step 3 of the next section.

## 4. Steps, in order

### Step 0. Look before you start

```shell
kubectl --context "$CTX" version
kubectl --context "$CTX" -n argocd get deploy,statefulset -o wide
kubectl --context "$CTX" get crd podmonitors.monitoring.coreos.com prometheusrules.monitoring.coreos.com
kubectl --context "$CTX" get storageclass
kubectl --context "$CTX" -n kube-system get pods -l k8s-app=kube-dns
kubectl --context "$CTX" -n ci get serviceaccount deploy-gate
kubectl --context "$CTX" get namespace monitoring gateway ci
kubectl --context "$CTX" -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o wide
```

See: Kubernetes 1.27 or newer; an Argo CD that supports several sources per Application (the install is tested with
v3.6.2); both CRDs; one storage class marked `(default)`; at least one DNS pod; the service account; the three namespaces;
API server addresses inside `172.16.0.0/12` on port `6443`.

If something differs, stop and change the files first: with no default storage class set `ledger.persistence.storageClass`;
with other DNS labels set `networkPolicy.dns`. Do not switch the network policy off. Back: nothing changed.

### Step 1. Check the identity provider and the witness

From a machine that reaches them:

```shell
curl -sS https://idp.example.test/.well-known/openid-configuration | jq -r '.issuer, .jwks_uri, .device_authorization_endpoint'
dig +short idp.example.test
dig +short witness.example.test
```

See: `https://idp.example.test` (exactly, no trailing slash), then `https://idp.example.test/oauth2/keys`, then an address
(not `null`: that is the device flow); then `192.0.2.10`; then `192.0.2.20`. A different `jwks_uri` or address goes into
`clearance/values/clearance-production-values.yaml` before the merge, as that one address (`/32`). Ask the audit team to
confirm the witness's public key in that file: it is what you trust. Back: nothing changed.

### Step 2. Make the namespace, and check the release again

```shell
kubectl --context "$CTX" create namespace clearance
```

```shell
for ref in ghcr.io/jfillman/charts/clearance:0.76.0 ghcr.io/jfillman/clearance:v0.76.0; do
  cosign verify "$ref" --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/jfillman/clearance/.github/workflows/release.yaml@refs/tags/v0.76.0 >/dev/null || echo "FAILED $ref"
done
```

See: `namespace/clearance created`; for each reference a list of checks, and no `FAILED`. A failure means stop.
Back: `kubectl --context "$CTX" delete namespace clearance` (only before anything has been recorded: it deletes the
Secrets too).

### Step 3. Make the Secrets

**Database.** Ask the database team for an empty database for Clearance, and a user that owns it (the core creates its
tables). Its address must be in `10.244.0.0/16`, port 5432. Run this line by itself, then paste the connection string,
`postgres://USER:PASSWORD@HOST:5432/DATABASE` (special characters in the password must be percent-encoded):

```shell
read -rs DSN
```

```shell
printf %s "$DSN" | kubectl --context "$CTX" -n clearance create secret generic clearance-db --from-file=uri=/dev/stdin; unset DSN
```

**A private work folder** for the keys:

```shell
W=$(mktemp -d); chmod 700 "$W"; echo "$W"
```

**Token signing key.**

```shell
(umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$W/signing-key.pem")
kubectl --context "$CTX" -n clearance create secret generic clearance-signing-key --from-file=signing-key.pem="$W/signing-key.pem"
```

**Ledger key.** This log's name is `clearance-prod-1cee3487`. No other install may use it.

```shell
(umask 077; clearance ledger keygen --name clearance-prod-1cee3487 --out "$W/ledger.key" | tee "$W/ledger.vkey")
kubectl --context "$CTX" -n clearance create secret generic clearance-ledger-key --from-file=ledger-key="$W/ledger.key"
```

See: one line that starts `clearance-prod-1cee3487+`. That is the **public** key; step 4 sends it.

**Now put a copy of `signing-key.pem` and `ledger.key` into your secret store or password manager**, by a way that does
not show them (file upload). A lost ledger key stalls the ledger until the witness is given a new one. Then:

```shell
rm "$W/signing-key.pem" "$W/ledger.key"
```

**Certificates, from our own CA.** Make a key and a request for each:

```shell
CORE_SAN="DNS:clearance-core,DNS:clearance-core.clearance,DNS:clearance-core.clearance.svc,DNS:clearance-core.clearance.svc.cluster.local,DNS:clearance-core-status,DNS:clearance-core-status.clearance,DNS:clearance-core-status.clearance.svc,DNS:clearance-core-status.clearance.svc.cluster.local,DNS:clearance.example.test"
API_SAN="DNS:clearance-api,DNS:clearance-api.clearance,DNS:clearance-api.clearance.svc,DNS:clearance-api.clearance.svc.cluster.local,DNS:clearance-api.example.test"
(umask 077
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$W/core.key" -out "$W/core.csr" -subj "/CN=clearance-core" -addext "subjectAltName=$CORE_SAN"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$W/api.key" -out "$W/api.csr" -subj "/CN=clearance-api" -addext "subjectAltName=$API_SAN")
```

Have the CA sign `core.csr` and `api.csr` as server certificates with those names, the way you sign others. Save the
results (with any intermediate certificates after them) as `$W/core.crt` and `$W/api.crt`, and the CA's public certificate
as `$W/ca.crt`. If your CA is just a certificate and a key file, name them and the lifetime in days, one line at a time:

```shell
read -r CA_CRT
```

```shell
read -r CA_KEY
```

```shell
read -r DAYS
```

```shell
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n' "$CORE_SAN" > "$W/core.ext"
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n' "$API_SAN" > "$W/api.ext"
openssl x509 -req -in "$W/core.csr" -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial -days "$DAYS" -sha256 -extfile "$W/core.ext" -out "$W/core.crt"
openssl x509 -req -in "$W/api.csr" -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial -days "$DAYS" -sha256 -extfile "$W/api.ext" -out "$W/api.crt"
cp "$CA_CRT" "$W/ca.crt"
```

Check and store:

```shell
openssl verify -CAfile "$W/ca.crt" "$W/core.crt" "$W/api.crt"
kubectl --context "$CTX" -n clearance create secret tls clearance-core-tls --cert="$W/core.crt" --key="$W/core.key"
kubectl --context "$CTX" -n clearance create secret tls clearance-api-tls --cert="$W/api.crt" --key="$W/api.key"
rm "$W/core.key" "$W/api.key"
kubectl --context "$CTX" -n clearance get secret -o name
```

See: `OK` twice, and all five names. **Write down when the certificates expire.** Nothing renews them: before then, make
new ones and replace the two Secrets (the pods re-read them, no restart). Keep `$W/ca.crt` (it is public).

Back: `kubectl --context "$CTX" -n clearance delete secret NAME`, then make it again. After the core has run, do not
replace the signing or ledger key this way: that is a key rotation.

### Step 4. Give the witness the log's key

Send the audit team the log's name, `clearance-prod-1cee3487`, and the line in `$W/ledger.vkey`. Ask them to add it to the
logs their witness `example-witness` countersigns, and to allow connections from this cluster to
`https://witness.example.test`.

See: their confirmation. Without it the core still starts, but the ledger stalls, and riskiest (tier 3) changes wait.
Back: ask them to remove it.

### Step 5. Review and merge

```shell
git log --stat main..clearance-install
git push -u origin clearance-install
```

Open a pull request into `main`. A second person who may change Clearance reviews it, above all `admins`, `directory`,
`approverAliases` and the network rules. Require such an approval for `clearance/` from now on: Clearance does not gate
its own install. Then merge.

See: the branch merged. Nothing changes in the cluster yet. Back: revert the merge commit.

### Step 6. Apply the bootstrap, once

```shell
git switch main && git pull
kubectl --context "$CTX" apply -f clearance/bootstrap.yaml
```

Then wait:

```shell
until kubectl --context "$CTX" -n argocd get application clearance 2>/dev/null; do sleep 5; done
kubectl --context "$CTX" -n argocd wait application/clearance --for=jsonpath='{.status.sync.status}'=Synced --timeout=5m
kubectl --context "$CTX" -n clearance rollout status deploy/clearance-core --timeout=10m
kubectl --context "$CTX" -n clearance rollout status deploy/clearance-api --timeout=10m
kubectl --context "$CTX" -n argocd get application clearance -o jsonpath='{.status.sync.status} {.status.health.status} {.status.sync.revisions[0]}{"\n"}'
kubectl --context "$CTX" -n clearance get pods -o jsonpath='{range .items[*]}{.metadata.name} {.status.containerStatuses[0].imageID}{"\n"}{end}'
kubectl --context "$CTX" -n clearance exec deploy/clearance-core -- /clearance chain verify
```

See: `Synced Healthy 0.76.0`; image ids with the image digest of section 1 (stop if not); `ok COUNT head HASH`. Argo CD
does not run the chart's own test, so that last command is the chain check.

Then the ledger and the alerts. In a second terminal:

```shell
kubectl --context "$CTX" -n clearance port-forward deploy/clearance-core 8080:8080
```

```shell
curl -sS http://localhost:8080/readyz | jq .
```

See: `ledger.state` is `current` within a few minutes. Stop the port-forward (Ctrl-C). In Prometheus, look for the
`clearance-core` target (up) and the rules `ClearanceChainSuspect` and `ClearanceLedgerStalled`. If they are missing, check
that Prometheus picks up monitors and rules from the namespace `clearance`.

If it does not work, find the cause (`describe pod`, `logs deploy/clearance-core`): a missing Secret, the database
address, the API server range (every caller gets 401). Allow only the one address and port that is blocked.

Back: `kubectl --context "$CTX" -n argocd delete application clearance-apps`, then the same for `clearance`. That leaves
Clearance running. To remove it too, use *Delete* in the Argo CD UI on `clearance` instead: the database and the Secrets
stay.

### Step 7. Routes and CI

Ask the gateway's team (namespace `gateway`) for two `https` routes, in their own files:

| Host | To |
|---|---|
| `clearance.example.test` | Service `clearance-core`, namespace `clearance`, port `8443` (https) |
| `clearance-api.example.test` | Service `clearance-api`, namespace `clearance`, port `8443` (https) |

They check the pods' certificates with `$W/ca.crt`, against the name `clearance-core.clearance.svc` or
`clearance-api.clearance.svc`. They must not skip that check. If the public names use our own CA too, people's computers
must trust it.

Tell the CI team: call `https://clearance-core.clearance.svc:8443`, trust our CA (`CLEARANCE_CA_FILE`), send the service
account token with audience `clearance`, and send the author's **Git login** (`alice`, not an email) as the proposer. For
the CA file they need a ConfigMap in `ci`:

```shell
kubectl --context "$CTX" -n ci create configmap clearance-ca --from-file=ca.crt="$W/ca.crt"
```

See: `curl -sS https://clearance.example.test/healthz` and `curl -sS https://clearance-api.example.test/healthz` answer.
Back: the gateway team removes the routes; delete the ConfigMap.

### Step 8. A person signs in, and an author is refused

This registers a made-up change "written by alice". It deploys nothing. You need alice and bob (or each at their own
computer for the sign-in parts).

**8a. Register it**, as the CI's service account:

```shell
mkdir -p "$W/t/before" "$W/t/after"
for n in 1 2; do
  d=before; [ "$n" = 2 ] && d=after
  printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: install-test, namespace: install-test}\nspec:\n  replicas: %s\n  selector: {matchLabels: {app: install-test}}\n  template:\n    metadata: {labels: {app: install-test}}\n    spec: {containers: [{name: c, image: registry.k8s.io/pause:3.10}]}\n' "$n" > "$W/t/$d/app.yaml"
done
(umask 077; kubectl --context "$CTX" -n ci create token deploy-gate --audience clearance --duration 10m > "$W/ci-token")
GITHUB_ACTOR=alice clearance register --url https://clearance.example.test --app web --env install-test --cluster install-test \
  --repo install-test/install-test --head "$(git rev-parse HEAD)" --pr 0 --before "$W/t/before" --after "$W/t/after" \
  --token-file "$W/ci-token" --dry-run
```

See: a request body whose proposer is `user:alice`. **If it is not, stop.** Then run the last command again without
`--dry-run`, and after it `rm "$W/ci-token"`.

See: `ID holding tier 2` and a line about who it waits for (exit status 3). Run this line by itself and type that ID:

```shell
read -r ID
```

**8b. Alice tries to clear it** (on alice's computer; set `ID` there too):

```shell
export CLEARANCE_URL=https://clearance.example.test CLEARANCE_API_URL=https://clearance-api.example.test
export CLEARANCE_OIDC_ISSUER=https://idp.example.test CLEARANCE_OIDC_CLIENT_ID=clearance
clearance login
```

```shell
clearance changes clear "$ID" --reason "install test: the author tries"
```

See: sign-in gives a web address and a code, then `signed in as user:alice@example.test`. The clear shows the change,
asks `[y/N]` (answer `y`), and is **refused with `DG-PROPOSER`**. If it is approved, **authors can approve their own
changes: stop, do not use Clearance for real changes**, and check `approverAliases`. Any other refusal does not prove the
rule.

**8c. Bob signs in the same way and closes it:**

```shell
clearance changes deny "$ID" --reason "install test finished"
```

See: denied. Both run `clearance logout`. It is worth doing 8a and 8b once for each of bob, carol and dana's Git logins.
Back: nothing to undo; the records stay, as they should.

### Step 9. Restore a backup once, into an empty database

Note the chain before the backup. Write down both values:

```shell
kubectl --context "$CTX" -n clearance exec deploy/clearance-core -- /clearance chain verify
```

Ask the database team for a backup taken **after** that (best: their nightly one, restored by their usual method, so that
their backups are what you test) into a **new, empty** database. If you do it yourself with `pg_dump`, from a place that
reaches Postgres, set four names, one line at a time (each tool asks for the password):

```shell
read -r DBHOST
```

```shell
read -r DBUSER
```

```shell
read -r DBNAME
```

```shell
read -r SCRATCH
```

```shell
(umask 077; pg_dump --format=custom -h "$DBHOST" -p 5432 -U "$DBUSER" -f "$W/clearance.dump" "$DBNAME")
createdb -h "$DBHOST" -p 5432 -U "$DBUSER" "$SCRATCH"
pg_restore --no-owner -h "$DBHOST" -p 5432 -U "$DBUSER" -d "$SCRATCH" "$W/clearance.dump"
```

Run this line by itself, then paste the connection string of the **restored** database:

```shell
read -rs CLEARANCE_DSN
```

```shell
export CLEARANCE_DSN
```

Type the noted count and head, joined by a colon (`COUNT:HEAD`):

```shell
read -r ANCHOR
```

```shell
clearance chain verify --anchor "$ANCHOR"
```

See: `ok` with a count at least as large as the one noted, and exit status 0. It fails if the backup lost or altered
records.

Then try the fuller check, which has **not been tested by anyone on this install**:

```shell
printf 'witness example-witness example-witness+d80fcc41+BBkhwozx/wbpzCUNMQ8EOo3oLR1y5tIhu8m8nRWhdzXO https://witness.example.test\nquorum example-witness\n' > "$W/witness-policy.txt"
clearance restore verify --witness-policy "$W/witness-policy.txt"
unset CLEARANCE_DSN
```

See: `PASS` if nothing was witnessed after the backup. If the witness has seen later records it says `FAIL` and marks the
**scratch** database; that is expected for an older backup. Write down what happened.

Back: drop the scratch database, `rm "$W/clearance.dump"`. The live database is not touched.

## 5. What comes later

There is no `later/` folder: you chose no collectors and no gate for now. When you want them, add them one at a time,
after the core is healthy, each with its own review. The gate must start in warn mode (it reports and blocks nothing).
There is no move from warn to enforce to describe until it exists.

## 6. Upgrade and roll back

### Upgrade

The sync is automatic, so check **before** the merge. Set the new version (like `v0.76.0`, without quotes):

```shell
read -r NEW
```

```shell
(umask 077; kubectl --context "$CTX" -n ci create token deploy-gate --audience clearance --duration 10m > "$W/token")
clearance upgrade check --to "$NEW" --url https://clearance.example.test --token-file "$W/token"
rm "$W/token"
```

(In a new terminal, make `W` again, step 3.) See exit status 0. Then:

1. Read the release notes: https://docs.clearancehq.dev/upgrade.md. If the release is marked **no-rollback**, take a
   database backup first.
2. Verify the new chart and image with `cosign` (step 2, with the new version in all places).
3. Change `targetRevision: 0.76.0` in `clearance/apps/clearance-app.yaml`. Merge. Argo CD picks it up within about three
   minutes.
4. Repeat the checks of step 6.

The core restarts and there is only one, so callers are refused for some seconds.

### Roll back

Revert the commit that changed `targetRevision` (`argocd app rollback` does not work with automated sync). This is enough
**unless** the newer release was no-rollback: then the older core refuses to start, and the only way back is the backup.

### Restore from a backup (only when you must)

1. **Stop Argo CD's automated sync in Git**, or it starts the core again while you restore. In
   `clearance/apps/clearance-app.yaml` remove the `automated:` block (with `prune` and `selfHeal`), and set
   `targetRevision` to the version that ran when the backup was taken. Merge.
2. Wait until this prints that version and then the branch (for example `0.76.0 main`), with no `{"prune":true,"selfHeal":true}` after them:

   ```shell
   kubectl --context "$CTX" -n argocd get application clearance -o jsonpath='{.spec.sources[*].targetRevision} {.spec.syncPolicy.automated}{"\n"}'
   ```

3. Stop both, wait four minutes, and check they are still at 0:

   ```shell
   kubectl --context "$CTX" -n clearance scale deploy/clearance-core deploy/clearance-api --replicas=0
   kubectl --context "$CTX" -n clearance get deploy clearance-core clearance-api
   ```

4. The database team restores into an empty database. If its address or name differs, replace the Secret `clearance-db`.
   Put back lost key Secrets from your store.
5. Run `clearance restore verify` as in step 9, against the restored database. On `FAIL`, stop and follow
   https://docs.clearancehq.dev/backup.md: do not start the core.
6. On `PASS`, put `automated` back in Git and merge. Do not scale by hand: the sync starts both. If the core then says its
   ledger volume is ahead of the chain, delete that volume claim (it is rebuilt from the database), as the backup page says.

## 7. Later hardening, when CI and the gateway use https

Set `tls.plainHttp: false` in `clearance-production-values.yaml`, merged alone, so tokens can no longer travel over plain
http. Do it only after both callers use port 8443. Back: revert.
