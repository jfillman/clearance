---
summary: "Ten steps on a practice cluster, from nothing to a protected app and a first evidence packet, and where to go then for production."
brief: >-
  Follow ten steps in order, from an empty kind cluster to a protected app and a first evidence packet. Try the
  quickstart, get a cluster and a Git repository ready, install the core with Argo CD, connect sign-in, protect a first
  app in warn mode, clear its first change, turn protection on, add a witness and a backup, make a first packet, and remove it all. Each
  step has the same four parts: what you do, what you should see, what to do if you do not, and one link to read more. It is
  a practice install: the cluster, the database, the sign-in service and the witness beside the core are not for production.
  For the real one, go on to the production prompt and to level 2 of the settings page. CI runs the
  commands of this page and compares what they print with what the page says.
audience: [evaluate, operate]
depth: 3
component: install
ids: [DOC-19]
---

# Follow along

Ten steps, in order, from nothing to a protected app and a first evidence packet. Each one says what to do, what you
should see, and what to do if you do not. Use one terminal for all of them. You need Git, `kind`, `kubectl`, `helm`, Go, `openssl`, `perl`, `python3`, `curl`, and Docker or
Podman. In the outputs, `<...>` is a value that is different for you, and `...` is text left out.

**This is practice, and it ends with step 10.** The cluster, the database, the sign-in and the witness beside the core are not for
production. For the real install, go on to [the production prompt](../ai/production-prompt.md), which has an assistant write it with you as
files, and to [what to set before production](../install/settings.md#level-2-before-production).
In step 6 you approve a change that you pushed yourself. In production the author of a change must be refused, and that works only
when [the names match](../install/settings.md#names-that-match).
Step 7 turns protection on. On a cluster you keep, stay in warn mode with a core before 0.78.0: there, an app that is still running loses
its grant seven days after its change was cleared, and its namespace can then refuse writes
([issue 691](https://github.com/jfillman/clearance/issues/691)).

Start in a new folder:

```shell
mkdir follow-along && cd follow-along
git clone --depth 1 https://github.com/jfillman/clearance
```

## 1. Try it on kind {#step-1}

**What you do.** Run one script. In about ten minutes it makes a small cluster, holds a change, and clears it.
After `it syncs` the script is quiet for two to four minutes. That is normal here: two
Jobs wait for a component that this step does not install.

```shell
clearance/hack/quickstart-kind.sh
```

**What you should see.** The last two lines are:

```text
...
== done in <time>. Look around with: kubectl --context kind-clearance-quickstart -n argocd get applications
== Remove it all with:   hack/quickstart-kind.sh cleanup
```

**If you do not.** Read the last line: it names the tool or the part that failed. Fix it and run the script again; it goes on
from where it stopped.

**Read more:** [the quickstart, step by step](../quickstart-kind.md)

## 2. Get a cluster and a Git repository ready {#step-2}

**What you do.** Remove the first cluster and make a new, empty one. Put the example files in an empty Git repository of
yours. Argo CD must be able to read it, and you must be able to push to it without typing a password. Then install Argo CD with the Clearance plugin.

```shell
clearance/hack/quickstart-kind.sh cleanup
export KUBECONFIG="$PWD/kubeconfig"
kind create cluster --name follow-along
```

The second line keeps every command away from your other clusters. In a new terminal, run it again first, in the folder
`follow-along`. Now name your repository; change the address before you run this:

```shell
export GITOPS_URL=https://git.example.com/platform/gitops.git
```

```shell
git clone "$GITOPS_URL" gitops && cd gitops
cp -R ../clearance/docs/examples/follow-along clearance
find clearance -type f -exec perl -pi -e 's|https://git\.example\.com/platform/gitops\.git|$ENV{GITOPS_URL}|g; s|CLEARANCE_VERSION|{{ clearance_version }}|g' {} +
git add clearance && git commit -m "Add Clearance" && git branch -M main && git push -u origin main
helm install argocd argo-cd --repo https://argoproj.github.io/argo-helm --version 10.20.14 \
  -n argocd --create-namespace -f clearance/argocd-values.yaml --wait --timeout 10m
```

**What you should see.** Argo CD's repo-server runs with two containers. The second one is the plugin.

```shell
kubectl -n argocd get pods -l app.kubernetes.io/name=argocd-repo-server --no-headers
```

```text
argocd-repo-server-<id>   2/2   Running   <restarts>   <age>
```

**If you do not.** `kubectl -n argocd describe pods -l app.kubernetes.io/name=argocd-repo-server` says why under *Events*. Most often an image
is still being pulled: wait a minute and look again.

**Read more:** [the plugin's sidecar, and what it needs](../install-argocd-plugin/sidecar.md)

## 3. Install the core with Argo CD {#step-3}

**What you do.** Stay in the folder `gitops`. Make the Secrets by hand, so that none is in Git. Start a practice database.
Then give Argo CD one file, and it installs the rest from Git.

```shell
kubectl create namespace clearance
PW=$(openssl rand -hex 16)
kubectl -n clearance create secret generic clearance-db-password --from-literal=password="$PW"
kubectl -n clearance create secret generic clearance-db \
  --from-literal=uri="postgres://clearance:$PW@postgres.clearance.svc:5432/clearance?sslmode=disable"
openssl ecparam -name prime256v1 -genkey -noout |
  kubectl -n clearance create secret generic clearance-signing-key --from-file=signing-key.pem=/dev/stdin
kubectl apply -f clearance/practice/postgres.yaml
kubectl apply -f clearance/bootstrap.yaml
for i in $(seq 60); do kubectl -n argocd get application clearance 2>/dev/null && break; sleep 5; done
kubectl -n argocd wait application/clearance --for=jsonpath='{.status.sync.status}'=Synced --timeout=5m
kubectl -n clearance rollout status deploy/clearance-core --timeout=10m
```

**What you should see.** The core is in place, and its evidence chain verifies. The read API may need a little longer: while the
first line says *Progressing*, ask again, for up to 3 minutes.

```shell
kubectl -n argocd get application clearance \
  -o jsonpath='{.status.sync.status} {.status.health.status} {.status.sync.revisions[0]}{"\n"}'
kubectl -n clearance exec deploy/clearance-core -- /clearance chain verify
```

```text
Synced Healthy {{ clearance_version }}
ok <count> head <hash>
```

**If you do not.** `kubectl -n argocd describe application clearance` says what Argo CD could not do. If there is no such application,
ask for `clearance-apps` instead, which makes it. If it cannot read your repository, give Argo CD access to it. If the core does not start, `kubectl -n clearance logs deploy/clearance-core` says why.

**Read more:** [installing with Argo CD, with your own database](../install/argocd.md)

## 4. Connect sign-in {#step-4}

**What you do.** Start a practice sign-in service, tell Clearance about it, and sign in with the command line tool. Open the link it
prints. The person is `alice@example.com` and the password is `password`. For your own sign-in, change the lines that
`clearance/steps/4-sign-in.yaml` names.

```shell
kubectl apply -f clearance/practice/sign-in.yaml
kubectl -n sign-in rollout status deploy/dex --timeout=3m
cp clearance/steps/4-sign-in.yaml clearance/values/
clearance/push.sh "Connect sign-in"
clearance/connect.sh
go install github.com/jfillman/clearance/cmd/clearance@{{ clearance_tag }}
export PATH="$PATH:$(go env GOPATH)/bin"
export CLEARANCE_URL=http://localhost:18080 CLEARANCE_API_URL=http://localhost:18081
export CLEARANCE_OIDC_ISSUER=http://localhost:5556/dex CLEARANCE_OIDC_CLIENT_ID=clearance-cli
clearance login
```

**What you should see.** Clearance knows who you are, and which app is yours.

```shell
clearance whoami -o table | grep -E '^(principal|apps)'
```

```text
principal   user:alice@example.com
apps        web
```

**If you do not.** If a connection is refused, run `clearance/connect.sh` again. If the tool cannot read the keychain, this
computer has none: use one with a desktop. If you waited too long at the link, run `clearance login` again.

**Read more:** [the settings for people and sign-in](../install/values.md)

## 5. Protect a first app, in warn mode {#step-5}

**What you do.** Add two files: the agent with the cluster's rule, and a small app named `web`. The rule only warns for now. The
app's first change waits for a person.

```shell
kubectl create namespace web-prod
cp clearance/steps/5-*.yaml clearance/apps/
clearance/push.sh "Protect web, in warn mode"
```

**What you should see.** The rule warns, and the app waits. Until the second line is there, ask again, for up to 3 minutes.

```shell
kubectl get validatingadmissionpolicybinding clearance-protected-writes.clearancehq.dev \
  -o jsonpath='{.spec.validationActions}{"\n"}'
kubectl -n argocd get application web -o jsonpath='{.status.operationState.message}{"\n"}'
```

```text
["Warn","Audit"]
waiting for completion of hook batch/Job/clearance-awaiting-approval-<id>
```

**If you do not.** `kubectl -n argocd describe application web` shows a code that starts with `CMP-`. Look it up in
the list of codes.

**Read more:** [the deployment gate in five minutes](the-deployment-gate.md)

## 6. Clear the first change {#step-6}

**What you do.** Find the change that waits for you, look at it, and clear it. You pushed it yourself, so this is for practice only: in
production, Clearance must refuse the author of a change.

```shell
clearance inbox -o table
CHANGE=$(clearance inbox -o table | awk '$2 == "web" {print $1}')
clearance changes show "$CHANGE" -o table
clearance changes clear "$CHANGE" --reason "The first change, reviewed" --yes -o table
```

**What you should see.** The change is cleared. Then Argo CD applies the app: ask again until it is in place, for up to 5 minutes.

```text
...
approved <id>: the change is cleared, owner 1/1 (record <n>)
```

```shell
kubectl -n argocd get application web -o jsonpath='{.status.sync.status} {.status.health.status}{"\n"}'
```

```text
Synced Healthy
```

**If you do not.** If the inbox is empty, go back to step 5: the app must be waiting. If the answer is that your sign-in is too old,
run `clearance login` and clear it again.

**Read more:** [tiers and approvals in five minutes](tiers-and-approvals.md)

## 7. Turn protection on {#step-7}

**What you do.** Install cert-manager, which the check on old approvals needs. Switch the rule from warn to refuse. Wait until the app has
its grant, the list of what was cleared. Then mark the namespace as protected.

```shell
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.18.2/cert-manager.yaml
kubectl -n cert-manager wait deploy --all --for=condition=Available --timeout=5m
cp clearance/steps/7-enforce.yaml clearance/values/
clearance/push.sh "Turn protection on"
kubectl -n web-prod wait clearancegrants -l clearancehq.dev/active=true --for=jsonpath='{.status.valid}'=true --timeout=3m
kubectl label namespace web-prod clearancehq.dev/protected=true
```

**What you should see.** Argo CD can no longer write something that nobody cleared. This writes as Argo CD.
The rule needs a moment to start: ask again until it refuses, for up to 1 minute.

```shell
kubectl -n web-prod create configmap by-hand --from-literal=a=b \
  --as=system:serviceaccount:argocd:argocd-application-controller
```

```text
... ValidatingAdmissionPolicy 'clearance-protected-writes.clearancehq.dev' ... denied request...
```

**If you do not.** If it answers `configmap/by-hand created`, the rule had not started. Remove the object with `kubectl -n web-prod
delete configmap by-hand` and ask again. If it is still created, check the label with `kubectl get namespace web-prod --show-labels`.
To go back to warn mode, remove the label: `kubectl label namespace web-prod clearancehq.dev/protected-`.

**Before you push the next change,** wait until the agent has reported the version that runs. It takes up to 3 minutes:
the agent's log then says `outcome posted` with the application's name, and `GET /v1/clearances/<change id>` shows
`outcome.applied: true`. In the same way, let a sync end before you push another change.
Otherwise the clearance of the version that runs can end, and Argo CD's writes are refused until you approve the new change.

**Read more:** [the agent, the rule and the order to turn them on](../gate/argo-agent.md)

## 8. Add a witness and a backup {#step-8}

**What you do.** Make two keys, and keep them out of Git. Start a witness, which signs that it saw the evidence. Then back up the
database. For an install you keep, run the witness somewhere else and make a backup every day. If `~/clearance-practice` exists
from an earlier run, move it away or remove it first.

```shell
KEEP=~/clearance-practice; mkdir -m 700 "$KEEP" &&
clearance ledger keygen --name example-log --out "$KEEP/ledger-key" > "$KEEP/log-keys.txt" &&
clearance ledger keygen --witness --name example-witness --out "$KEEP/witness-key" > "$KEEP/witness.pub"
export LOG_KEY=$(cat "$KEEP/log-keys.txt") WITNESS_KEY=$(cat "$KEEP/witness.pub")
perl -pi -e 's|LOG_PUBLIC_KEY|$ENV{LOG_KEY}|; s|WITNESS_PUBLIC_KEY|$ENV{WITNESS_KEY}|' clearance/steps/8-*.yaml
kubectl create namespace clearance-witness
kubectl -n clearance-witness create secret generic witness-key --from-file="$KEEP/witness-key"
kubectl -n clearance create secret generic clearance-ledger-key --from-file="$KEEP/ledger-key"
cp clearance/steps/8-ledger.yaml clearance/values/ && cp clearance/steps/8-witness-app.yaml clearance/apps/
clearance/push.sh "Add a witness"
kubectl -n clearance exec deploy/postgres -- pg_dump -U clearance --format=custom clearance > "$KEEP/clearance.dump"
```

**What you should see.** The witness has signed, and the backup lists the table with the evidence. Only a restore shows
that a backup works. The witness signs once a minute: ask again until
the first line is there, for up to 3 minutes.

```shell
kubectl -n clearance logs deploy/clearance-core | grep 'checkpoint witnessed' | tail -1
kubectl -n clearance exec -i deploy/postgres -- pg_restore --list < "$KEEP/clearance.dump" | grep 'TABLE DATA.* clearance_evidence '
```

```text
...ledger: checkpoint witnessed...
...TABLE DATA public clearance_evidence...
```

**If you do not.** If something exists already, an earlier try made it. If that try did not reach the push, remove what it made and
start this step again (this deletes the backup and the packet in that folder too): `rm -r ~/clearance-practice; git restore clearance/steps; kubectl delete namespace clearance-witness
--ignore-not-found; kubectl -n clearance delete secret clearance-ledger-key --ignore-not-found`. After the push, the core has started
its log with the first key and does not accept a second one: do step 10, then begin again in a new folder with an empty repository.
Otherwise, `kubectl -n clearance logs deploy/clearance-core | grep ledger` says what the core is waiting for. Check that
`clearance/steps/8-ledger.yaml` holds your witness's public key, the one in `witness.pub`.

**Read more:** [what to set before production](../install/settings.md)

## 9. Make a first evidence packet {#step-9}

**What you do.** Collect the last day's records in one folder, the packet. An auditor can check it without your cluster.

```shell
clearance/connect.sh
export CLEARANCE_DSN=$(kubectl -n clearance get secret clearance-db -o jsonpath='{.data.uri}' | base64 -d |
  sed 's/postgres.clearance.svc:5432/localhost:15432/')
printf 'witness example-witness %s http://witness-clearance-witness.clearance-witness.svc:8080\nquorum example-witness\n' \
  "$WITNESS_KEY" > "$KEEP/witness-policy.txt"
clearance packet --days 1 --out "$KEEP/packet" \
  --ledger-log-keys "$KEEP/log-keys.txt" --ledger-witness-policy "$KEEP/witness-policy.txt"
```

**What you should see.** Four checks pass. The last line says *not fully verified*, and that is right here: no collector watches
this cluster yet, so the packet cannot say that nothing else changed.

```shell
clearance verify "$KEEP/packet" --log-keys "$KEEP/log-keys.txt" --witness-policy "$KEEP/witness-policy.txt"
```

```text
...
  [PASS] manifest: <n> files, every SHA-256 matches
  [PASS] records: hashes and chain links: ...
...
  [PASS] ledger: checkpoint signed by the log: ...
...
  [PASS] ledger: witness countersignatures: witness policy satisfied by ...
...
NOT FULLY VERIFIED: nothing failed, but these could not be established: ...
```

**If you do not.** If the folder is not empty, name a new one after `--out`. If a line says `[NOT CHECKPOINTED]`, wait until step 8
shows what it should, and make a new packet.

**Read more:** [the evidence chain and packets in five minutes](evidence-and-packets.md)

## 10. Remove it all {#step-10}

**What you do.** Sign out, close the connections, and delete the cluster and the folder `~/clearance-practice`, with the keys, the backup and the packet. What you pushed stays in your Git
repository, and the folder `follow-along` stays on this computer: delete them yourself.

```shell
clearance logout
clearance/connect.sh stop
kind delete cluster --name follow-along
rm -r ~/clearance-practice
unset KUBECONFIG
```

**What you should see.** The cluster is gone.

```text
...
Deleted nodes: ["follow-along-control-plane"]
```

**If you do not.** `kind get clusters` lists the clusters that are left. If `follow-along` is one of them, run the third line again.

**Read more:** [the prompt that writes your production install](../ai/production-prompt.md)
