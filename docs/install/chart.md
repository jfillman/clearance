---
summary: "Installing the Clearance core and read API with the Helm chart on Kubernetes 1.27 or newer: install, witness, sizing and operation."
brief: >-
  Clearance needs a Kubernetes cluster, 1.27 or newer, and a Postgres database. Argo CD is the main way to install the
  chart and has its own page. This page gives what the chart does, a minimal install with Helm, the separate witness chart, the clearance token signing key, hosted-recorder mode,
  measured sizing for start time and writes, upgrade behaviour, detecting tampering and the one-writer rule. The
  chart's values are on two further pages.
audience: [operate]
depth: 3
component: install
---

# Installing Clearance: the chart, sizing and operation


**Status: Built and deployed.** The image (`ghcr.io/jfillman/clearance`) and the Helm chart
(`oci://ghcr.io/jfillman/charts/clearance`) are built and published by the release workflow from the first tag after
v0.27.0. The chart's install test passes on a fresh kind cluster in CI (`.github/workflows/chart.yaml`), and
the release workflow reruns it on the published chart and image.

Clearance installs on any Kubernetes cluster (1.27 or newer). It needs a Postgres database and nothing else: no
Autopilot, no Backstage, no other platform. Those are integrations you can turn on with values.

Want to see it work first? [The ten-minute quickstart](../quickstart-kind.md) installs this chart and the Argo CD plugin on a
throwaway kind cluster and walks one change from held to cleared.

## What you get

| Feature | What the chart does |
|---|---|
| **One writer** | The core (`clearance core`) is always **one replica** with the `Recreate` strategy. It holds Postgres's advisory writer lock for its whole life, so a second core fails to start instead of forking the evidence chain. There is no `core.replicas` value; setting one is an error. |
| **The read API** | clearance-api (`clearance api`), two replicas behind a PodDisruptionBudget (`minAvailable: 1`), a rolling update that never drops below that. It reads with a read-only role, never takes the lock and never writes. |
| **Hardened pods** | The image is one static Go binary on distroless static, nonroot, pinned by digest: no shell, no package manager. Every pod runs as uid 65532 with a read-only root filesystem, all capabilities dropped, no privilege escalation and seccomp `RuntimeDefault`. |
| **Default-deny network** | A NetworkPolicy denies all ingress and egress for every pod of the release. The core and the api each get only DNS, Postgres, the Kubernetes API server (TokenReview), and the callers and egress you list. With no `networkPolicy.core.from`, no pod can reach the core. |
| **Secrets by reference** | No secret value is ever a chart value. The DSN comes from a Secret you name (or the one CloudNativePG writes); the GitHub App's key and webhook secret are mounted as files from a Secret (or one an ExternalSecret creates). The chart renders no `Secret` object. |
| **Service identity** | Callers in the cluster send a projected service-account token for the audience `clearance`; the core and the api verify it by TokenReview (the chart binds `system:auth-delegator` to their service accounts, nothing more). Backstage calls carry a projected token for the `backstage` audience. |
| **Optional pieces** | A CloudNativePG `Cluster` with a read-only `clearance_reader` role, ExternalSecrets for the App and the reader's password, Gateway API `HTTPRoute`s for the core (or just its webhook) and the api. |
| **`helm test`** | Runs `clearance chain verify` against the database, read-only: the evidence chain verifies from genesis. |

## Install

**With Argo CD, the main way**: [Installing Clearance with Argo CD](argocd.md) has one Application that takes this chart by
version and your values from Git, and how to check it, upgrade it and roll it back.

**With Helm, the second way.** The same chart and the same values file, complete here:

```shell
kubectl create namespace clearance
```

The core's DSN is a Secret that you manage, with the key `uri` (or turn on `cnpg.enabled` and skip this). Run this line by itself, then
paste `postgres://<user>:<password>@<host>:5432/<database>`; it is not shown.

```shell
read -rs DSN && printf %s "$DSN" | kubectl -n clearance create secret generic clearance-db --from-file=uri=/dev/stdin; unset DSN
```

Then install, and verify the chain:

```shell
helm install clearance oci://ghcr.io/jfillman/charts/clearance --version {{ clearance_version }} -n clearance -f values.yaml
helm test clearance -n clearance --logs        # chain verify
```

A minimal `values.yaml` that lets one provider decide and record and one CI identity register changes. Its first line is
required: **every Clearance chart that reads the product domain refuses to render without it** ([product-domain.md](../product-domain.md)).
A new install names `clearancehq.dev`; an install that is upgrading names the legacy domain instead and keeps its names
([upgrade.md](../upgrade/notes-0-69-to-0-75.md#0750-name-the-product-domain-on-every-install)).

```yaml
productDomain: clearancehq.dev
database:
  existingSecret: clearance-db
providers:
  - {name: my-gateway, version: "1.0.0", principals: ["agents/my-gateway"]}
verifiers: ["ci/deploy-gate"]
networkPolicy:
  core:
    from:
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: agents}}
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ci}}
  postgres:
    to:
      - ipBlock: {cidr: 10.0.12.0/24}    # where your Postgres is
```

Three kinds of pod call the core: the Argo CD repo-server, the agent, and, with the Argo CD plugin, the PreSync wait Jobs in the
application namespaces. The Jobs' namespaces are not known in advance, so admit them by pod label from any namespace, next to your
other peers (reachability only; the core still authenticates the Job's token; the key follows `productDomain`):

```yaml
networkPolicy:
  core:
    from:
      - namespaceSelector: {}
        podSelector: {matchLabels: {clearancehq.dev/injected: wait}}
```

A caller's pod mounts its token for the core's audience and sends it as `Authorization: Bearer <token>`:

```yaml
volumes:
  - name: clearance-token
    projected:
      sources:
        - serviceAccountToken: {path: token, audience: clearance, expirationSeconds: 3600}
```

The core authenticates it as `<namespace>/<serviceaccount>`, which is what `providers[].principals`, `verifiers`,
`delegates` and `api.auditors` match (fnmatch globs).

Services: `<release>-core` and `<release>-api` on port 8080 (`clearance-core` and `clearance-api` when the release is
named `clearance`).

## Install a witness

A witness cosigns the ledger's checkpoints, so the core can prove its log was not rewritten. It is a separate chart,
`clearance-witness`, and should run outside the core's failure domain (its own namespace at least, ideally another cluster).
One replica only. The names below are examples.

1. Make the keys, on a machine you trust. The secret keys go to files (mode 0600) and only the public keys are printed, first the
   witness's and then the log's:

   ```shell
   clearance ledger keygen --witness --name example-witness --out witness.key
   clearance ledger keygen --name example-log --out ledger.key
   ```

2. Create the two Secrets from those files. The chart never creates them:

   ```shell
   kubectl create namespace clearance-witness
   kubectl -n clearance-witness create secret generic example-witness-key --from-file=witness-key=witness.key
   kubectl -n clearance create secret generic clearance-ledger-key --from-file=ledger-key=ledger.key
   ```

   Put a copy of both files into your secret store. Then, and not before, delete them from the machine:

   ```shell
   rm witness.key ledger.key
   ```

3. Install the witness with the log's public key as the one log it cosigns for:

   ```yaml
   # witness-values.yaml
   existingSecret: example-witness-key
   key: witness-key
   logs: |
     <the log's public vkey from step 1>
   ```

   ```shell
   helm install witness oci://ghcr.io/jfillman/charts/clearance-witness --version {{ clearance_version }} -n clearance-witness -f witness-values.yaml
   ```

   The Service is `<release>-clearance-witness` on port 8080, so `witness-clearance-witness.clearance-witness.svc:8080`
   here. The witness's state volume is a claim, not scratch space: keep it. [Chart README](https://github.com/jfillman/clearance/blob/main/charts/clearance-witness/README.md).

4. Point the core at it and upgrade the `clearance` release. The vkey is the witness's public key from step 1:

   ```yaml
   ledger:
     enabled: true
     key:
       source: file
       existingSecret: clearance-ledger-key
       item: ledger-key
     witnessPolicy: |
       witness example-witness <the witness's public vkey> http://witness-clearance-witness.clearance-witness.svc:8080
       quorum example-witness
     egress:                       # with networkPolicy.enabled: the core may reach the witness
       - to:
           - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: clearance-witness}}
         ports: [{protocol: TCP, port: 8080}]
   ```

   This address and this rule fit a witness in the same cluster. **In another cluster**, run steps 2 and 3 for the witness there, and give it an
   `https` address that the core can reach, through your ingress or gateway. Put that address at the end of the `witness` line. Under `egress`, put
   `- ipBlock: {cidr: <its address range>}` in place of the `namespaceSelector`, and port 443 in place of 8080.

5. Check it. `/readyz` on the core shows `ledger.state: current` once a checkpoint is witnessed, and the core log has
   `ledger: checkpoint witnessed`. With `core.alerts.enabled`, `ClearanceLedgerStalled` fires if the witness stays away:
   [Ledger alerts](../core/ledger.md#ledger-alerts).

Both charts' images are tagged `v` + the chart's appVersion (for example `v0.73.0`) unless you set `image.tag`.

## OpenShift

On OpenShift (4.19 or later, with OpenShift GitOps 1.21 or later): [Installing Clearance on OpenShift](../install-openshift.md), a Draft guide that
states what has and has not been run, and its known limits.

## The Argo CD plugin

The deployment gate's Argo CD half, the `clearance-cmp` plugin, is a sidecar of Argo CD's repo-server and installs
separately from this chart: [Installing the Argo CD plugin](../install-argocd-plugin.md) (the sidecar for the official
`argo-cd` Helm chart or plain manifests, every setting, `clearance-cmp doctor`, troubleshooting, upgrade). On the core
the one step is to list the repo-server's service account (`<namespace>/<serviceaccount>`) in `verifiers`.

## The clearance token signing key

The core signs a clearance token for every cleared change ([core.md](../core/tokens.md#the-clearance-token)) with an
ECDSA P-256 key you hold. The chart never creates the Secret and never renders a key; you make the key and the
Secret yourself, outside the chart:

```shell
# On a machine you trust; the key never goes in git, values, a log or a chat.
openssl ecparam -name prime256v1 -genkey -noout -out signing-key.pem   # SEC 1 "EC PRIVATE KEY"
kubectl -n clearance create secret generic clearance-signing-key --from-file=signing-key.pem=signing-key.pem
rm signing-key.pem   # not before a copy is in your secret store
```

or put the PEM in your secret store and sync it with an ExternalSecret you manage (the Secret's key must be the
chart's `token.signingKey.key`). Then set `token.signingKey.existingSecret: clearance-signing-key`. The core logs the key's `kid` at
start and publishes the public half at `GET /v1/keys` (the core and clearance-api).

- **Rotation**: replace the key in the Secret and restart the core. The live tokens are re-signed with the new key at
  once; the old public key stays in `GET /v1/keys` for 24 hours. If the old key leaked, revoke it after the rotation
  (`clearance keys revoke <kid> --reason R`): it leaves `GET /v1/keys` at once.
- **KMS**: a KMS-held key is not built yet, so the chart has no setting for one.

## The hosted-recorder mode

`mode` (default `standard`: nothing is rendered and the install is as before) set to `hosted-recorder` makes the core a
recorder: it keeps the evidence chain and ledger and takes records at the entries receiver, and issues no clearance token (its
token routes answer `501 not-in-this-mode`). It needs `ledger.enabled` with `ledger.key.source: minted`, `sync.receive.enabled`
(with a provider that lists `sync.entries`, or `admins`), and no `token.signingKey.existingSecret`, `githubApp.enabled` or `hcpRunTask.enabled`; the chart refuses a
render that lacks any of them, naming the key, as the core refuses to start. Chart checks (at render): the ledger, the minted key, `sync.receive.enabled`, and no signing key, GitHub App or run task; the receiver's own way-in rule (a provider that lists `sync.entries`, or `admins`) is a chart check of the receiver too, but `admins` alone only bootstraps: submitting entries needs a provider matching the caller's principal, with `routes` including `sync.entries` and `kinds` including `audit.event`. Core-only checks (at start): `--insecure-dev-auth`, which the chart never sets, and anything set through `core.extraEnv`. `database.auth` may be either value. See
[core.md](../core/ledger-keys.md#the-hosted-recorder-mode-c-21) and `ci/recorder-values.yaml`.

## Sizing: start time grows with the chain

The core listens first and then verifies the evidence chain before it is ready: from the newest signed checkpoint, so only the
records written since then, or from genesis when there is no usable checkpoint (the first start after an upgrade, or no signing
key). The time from process start to ready grows with the number of records it has to verify. The core also re-verifies the whole
chain in the background, waiting `core.verifyInterval` (24h by default) after each pass ends, on the read pool and without blocking
writes: the cost is one sequential read of the chain per pass, at the rates below. Until then `/readyz` answers 503 with its progress
(`{"state":"verifying","verified":N,"of":M}`). Measured on one core:

| Records | `verifyStream` (one pass) | `Open` (full start of the store) | Peak RSS |
|---|---|---|---|
| 100,000 | about 50,000 records/s, 2.0 s (43,000 to 64,000) | about 64,000 records/s, 1.6 s (57,000 to 67,000) | 23 to 40 MB |
| 1,000,000 | about 51,000 records/s, 19.6 s (49,000 to 62,000) | about 64,000 records/s, 15.6 s (57,000 to 66,000) | 29 to 50 MB |

Each cell is the median of three to four runs on the same chain, with the range in brackets. Roughly: plan for 40,000
records per second per core (the low end of the range) for a verify pass, so about 25 seconds of start per million
records. `Open` was as fast as a single verify pass in these runs: the time is the chain read, not the other work `Open` does.
Memory stays flat, because the chain is streamed in batches. No probe allowance needs raising for this: the startup
probe (`/healthz`) passes once the process listens, and the readiness probe (`/readyz`) keeps traffic away until
verification ends. Expect a new core pod to take that long before it serves, and a rolling update to wait that long for it.

**Method.** `tools/startbench.sh N` builds an N-record chain in a local PostgreSQL through the normal append path
(`internal/store/pg/chaingen`: 60% decisions, 15% outcomes and 25% observations, each a few hundred bytes to about 1 KB),
then runs `BenchmarkVerifyStream` and `BenchmarkOpen` with `GOMAXPROCS=1`, one iteration each, and prints records/s,
seconds and peak RSS from `/usr/bin/time`. The figures above are from one Apple M4 Pro (48 GiB, arm64, macOS), PostgreSQL
17.12 on the same machine over loopback, the machine shared with other work (load average 9 to 13), which is why the runs spread. A network hop to the database, slower disks or a
cold cache will make them worse; run the script against your own database to size yours.

## Sizing: writes and the ledger's catch-up

`tools/recordload` measures what one core takes in through `POST /v1/records`, and how fast the
[evidence ledger](../core/ledger.md#the-evidence-ledger-c-3) is `current` again after its witness was away. It runs a core with the
ledger on, a `clearance-witness` and PostgreSQL on one machine. The `record-load` workflow runs it weekly. The targets it is held to:

| Target | Evaluated |
|---|---|
| 50 records/s for 20 minutes with a p99 write latency under 250 ms and no error | in a full-size run |
| With the witness back, a backlog of 1,000,000 records not yet under a witnessed checkpoint is `current` in under 15 minutes | in a full-size run |
| 100 records/s for 20 minutes without an error | in a full-size run; its latency is reported, without a target |
| Table and index growth per million records | reported, without a target |

In every rate the witness is stopped for the middle third. A full-size run is 20 minutes per rate and a backlog of
1,000,000 records; a missed target fails it. A smaller run reports its numbers and says that the targets were not evaluated.

**Measured at reduced sizes only**, on one GitHub-hosted runner (4 logical cores, 16 GiB, shared by the load, the core, the witness and
PostgreSQL 17) on one day, 2026-12-16: 2 minutes per rate. The targets were not evaluated, and no full-size run has been made yet.

| Records/s | Written | Errors | p50 | p99 |
|---|---|---|---|---|
| 1 | 120 of 120 | none | 3.6 ms | 78.3 ms |
| 10 | 1,200 of 1,200 | none | 3.0 ms | 4.5 ms |
| 50 | 6,000 of 6,000 | none | 2.5 ms | 4.2 ms |
| 100 | 12,000 of 12,000 | none | 2.3 ms | 4.6 ms |

The evidence table and its indexes grew by 435 MiB for 100,000 records of about 1 KB, about 4.3 GiB per million if growth stays linear.
That includes dead rows: to plan a disk, use [about 3 kB for each record](../core/ledger.md#how-large-the-chain-grows). At 1 record/s the p99
is the second slowest of 120 writes. Extrapolated from this reduced run, a steady 50 records/s is about 18 GiB a day.

The drain time includes up to one checkpoint interval (`CLEARANCE_LEDGER_CHECKPOINT_INTERVAL`, 1 minute by default), because the log
asks its witnesses once per interval. At 100,000 records it is nearly all interval: 61 s with the default, 11 s with a 10 s interval
(two reduced runs on 2026-12-16, on different runners). The drain time of a large backlog is left for the full-size run.

## Upgrade

With Argo CD, change the version in Git ([Upgrade](argocd.md#upgrade)). With Helm:

```shell
helm upgrade clearance oci://ghcr.io/jfillman/charts/clearance --version {{ clearance_version }} -n clearance -f values.yaml
helm test clearance -n clearance --logs
```

- **The core restarts, never overlaps.** `Recreate` stops the old core before the new one starts: decisions are
  refused for the seconds in between (callers fail closed; the Go and Python clients report the core unavailable).
  The new core listens at once but answers only `/healthz` and `/readyz` while it verifies the chain from genesis
  (`/readyz` is 503 with `verified` and `of`); it serves nothing else until that ends, and a chain that does not
  verify stops it from starting rather than being extended. Read the progress from
  `/readyz` through a port-forward.
- **The api rolls.** One new pod at a time, never below `minAvailable`.
- **Schema.** The schema is versioned with forward-only migrations. The new core applies the ones the database lacks at
  start, under the writer lock, each in one transaction, and a core older than the schema's `min_core` refuses to start.
  There is no migration step to run; the release notes say which releases cannot be rolled back
  ([upgrade.md](../upgrade/how-upgrades-work.md#the-schema)).
- **Read the notes first.** A minor version may change a value's meaning; the CHANGELOG says so under the release. From
  0.75.0 the chart refuses to render without `productDomain`: an upgrade with it unset fails in `helm upgrade` and changes
  nothing (with Argo CD, the Application shows the error). Add the line and run it again ([upgrade.md](../upgrade/notes-0-69-to-0-75.md#0750-name-the-product-domain-on-every-install)).

## Removing the release keeps the database

With `cnpg.enabled` the chart's CloudNativePG `Cluster` holds the evidence chain, which cannot be rebuilt. No change to the
release deletes it: it stays, with its volumes and the operator's Secret `<fullname>-pg-app`, after `helm uninstall`, after
`cnpg.enabled` goes back to `false`, and [under Argo CD](argocd.md#2-the-core-and-the-read-api) after the same steps.

- **Upgrade first, as a step of its own.** The protection is two annotations on the `Cluster`. An install from a release
  before they were added gets them from an upgrade that leaves `cnpg.enabled` on. If the same upgrade also sets it to
  `false`, the new chart does not render the `Cluster`, nothing puts the annotations on it, and Helm deletes it with the
  evidence. So upgrade with `cnpg.enabled` unchanged, check that the annotations are there, and only then turn it off or
  uninstall. The volume claims of the ledger, the witness and the Kubernetes observer are the same under Argo CD: do not, for
  example, set `ledger.enabled: false` in that upgrade.

    ```shell
    kubectl -n clearance get cluster.postgresql.cnpg.io clearance-pg -o jsonpath='{.metadata.annotations}'
    ```

- **Deleting the namespace deletes the database**, with or without the annotations.
- **Installing again** with the same release name, namespace and values takes the kept `Cluster` over, and the core
  continues the chain in it.
- **With `cnpg.enabled: false`** the core needs a DSN: set `database.existingSecret` to `<fullname>-pg-app` to stay on the
  kept database, and admit its pods in `networkPolicy.postgres.to` (`podSelector`, label
  `cnpg.io/cluster: <fullname>-pg`).
- **Changed `cnpg.*` values** do nothing while the `Cluster` is only kept. They take effect at the next install, except those
  that create the database (`cnpg.database`, `cnpg.owner`, the reader's grants): `bootstrap` never runs twice.
- **The kept database has no NetworkPolicy.** The chart's policy for the instances goes with the release: after an uninstall,
  after the Application is deleted, and with `cnpg.enabled: false`. Until the next install, any pod that can reach the
  namespace can reach the database's port, and only the password protects it. If you leave it so for longer, apply this
  (release `clearance`), and delete it after the next install:

    ```yaml
    apiVersion: networking.k8s.io/v1
    kind: NetworkPolicy
    metadata: {name: clearance-pg-kept, namespace: clearance}
    spec:
      podSelector: {matchLabels: {cnpg.io/cluster: clearance-pg}}
      policyTypes: [Ingress]
      ingress:
        - from:   # the core and the api, if they still run on it, and the instances themselves
            - podSelector:
                matchLabels: {app.kubernetes.io/instance: clearance}
                matchExpressions: [{key: app.kubernetes.io/component, operator: In, values: [core, api]}]
            - podSelector: {matchLabels: {cnpg.io/cluster: clearance-pg}}
          ports: [{protocol: TCP, port: 5432}]
        - from:   # the CloudNativePG operator and the instances: the status port
            - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: cnpg-system}}
            - podSelector: {matchLabels: {cnpg.io/cluster: clearance-pg}}
          ports: [{protocol: TCP, port: 8000}]
    ```

- **To delete the database on purpose**, take the backup you must keep ([backup.md](../backup.md)), then delete it by name.
  The operator deletes its volumes with it:

    ```shell
    kubectl -n clearance delete cluster.postgresql.cnpg.io clearance-pg
    ```

A database outside the chart (`database.existingSecret`) is never the chart's to delete.

## Detecting tampering

The core re-verifies the whole evidence chain in the background; a record that fails puts it in **chain-suspect**: it refuses
every write, `/readyz` answers 503 `{"state":"chain-suspect","seq":N,"reason":"..."}`, and the finding is written to the table
`clearance_chain_suspect`, so a restart starts in chain-suspect again until an operator runs `clearance chain clear-suspect`
([Recovering from chain-suspect](../upgrade/restore-and-recover.md#recovering-from-chain-suspect)). That holds only if the marker was written: when
the insert fails (it is logged at error level) the core refuses writes until it stops, and a restart can then start writable.
A core rolled back to a release before this one ignores the marker too. Two settings make that worth something:

- **Turn on the evidence ledger** (`ledger.enabled`, [The evidence ledger](../core/ledger.md#the-evidence-ledger-c-3)). Its witness
  countersigns the chain's root, so a rewrite of the chain that keeps every hash link valid (a consistent rewrite) is refused at a
  start from genesis, and found by the first background pass after a start from a verified checkpoint, whenever it falls within the size the witnesses countersigned. Without the ledger nothing outside the database sees such a
  rewrite.
- **Alert on chain-suspect**, so a person looks before anyone restarts or rolls back the core. The gauge is
  `clearance_chain_suspect` (1 in chain-suspect, else 0). For example, as a Prometheus rule:

  ```yaml
  groups:
    - name: clearance-chain
      rules:
        - alert: ClearanceChainSuspect
          expr: clearance_chain_suspect == 1
          for: 0m
          labels:
            severity: critical
          annotations:
            summary: "The Clearance evidence chain failed a full verification: the core refuses every write"
            description: "Do not restart or roll back the core. Read /readyz (port-forward) for the bad seq, then follow the chain-suspect recovery in docs/upgrade/restore-and-recover.md."
  ```

  The core serves that gauge on its opt-in metrics listener (`CLEARANCE_METRICS_LISTEN`, chart `core.metricsListen`; scrape it
  only from the peers `networkPolicy.core.metricsFrom` names). With the listener off, alert on what the core does serve: `/readyz`
  answering 503 with `"state":"chain-suspect"` (a blackbox probe that matches the body), or the core pod not ready for longer
  than its start takes, for example `kube_pod_status_ready{namespace="clearance", pod=~"clearance-core-.*", condition="false"} == 1`
  for 10 minutes, with kube-state-metrics.

**The limit.** Someone who can write to the database can also delete or clear the marker, as they can edit the chain. The marker
guards against a careless or automated restart of a suspect core; the ledger and its witnesses guard against a database-level
attacker.

## The one-writer rule

The evidence chain is a hash chain: every record names the hash of the one before. Two writers would each extend
the head they saw and fork it. So:

- Only the core writes. It takes Postgres's advisory writer lock (`pg.LockKey`) on a dedicated connection when it
  opens the store, holds it until it exits, and runs every write on that connection. A second core, Go or Python,
  fails to open the store and exits.
- The chart runs exactly one core, upgraded with `Recreate`. Do not run a second release against the same database,
  and do not scale the core Deployment by hand (the second pod crash-loops on the lock; it does no harm, but it is
  not a standby).
- The api and `clearance chain verify` open the store read-only (`pg.OpenReader`): no lock, no migration, every
  session read-only. Give them a read-only role.
- High availability is the database's (CNPG instances) and the api's (replicas), not the core's: the core restarts
  in seconds, and callers fail closed meanwhile.
