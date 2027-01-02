---
summary: "Install the Clearance core and read API with Argo CD from your own Git repository, or with Helm: a preflight checklist and one install."
brief: >-
  Clearance needs Kubernetes 1.27 or newer and a Postgres database. Argo CD is the main way to install it: one
  Application takes the published chart by version, and the values come from your own Git repository. Helm is the second
  way, with the same chart and values. Before you install: create the database Secret, name a product domain (the chart refuses to
  render without one), and list which namespaces may call the core, because the chart denies all traffic by default.
  The core runs as exactly one replica, the single writer of the evidence chain. The OpenShift guide is a draft not yet
  run on a cluster.
audience: [operate]
depth: 2
component: install
---

# Installing Clearance

<figure class="clr-diagram" markdown>
![Installing with Argo CD: first the namespace, database and Secret, then the core from Git, then the collectors and the plugin](../visuals/install-order.svg)
<figcaption>The order of an install with Argo CD. Git holds the version and the values, never a secret.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
First, before the first sync: the namespace, a Postgres database, and the database Secret, made by hand or by an ExternalSecret. Second, the core: your Git repository holds the Application, with the chart's version, and the values; Argo CD takes them, takes the published chart from the registry at ghcr.io, and applies the core and the read API, which use the database. Third, once the core is healthy: the audit collectors, then the agent and the Argo CD plugin, which gate your applications. Clearance's own Application is not gated.
</details>
</figure>

## Install it with Argo CD

**What you do.** Copy the folder `docs/examples/argocd/` of the Clearance repository into your Git repository as `clearance/`. Replace its
placeholders: your repository, your database's address range, your callers, and `CLEARANCE_VERSION` with `{{ clearance_version }}`. Push it. Then
run these one block at a time. The second waits: paste `postgres://<user>:<password>@<host>:5432/<database>`; it is not shown.

```shell
kubectl create namespace clearance
```

```shell
read -rs DSN && printf %s "$DSN" | kubectl -n clearance create secret generic clearance-db --from-file=uri=/dev/stdin; unset DSN
```

```shell
kubectl apply -f clearance/bootstrap.yaml
for i in $(seq 60); do kubectl -n argocd get application clearance 2>/dev/null && break; sleep 5; done
kubectl -n argocd wait application/clearance --for=jsonpath='{.status.sync.status}'=Synced --timeout=5m
kubectl -n clearance rollout status deploy/clearance-core --timeout=10m
```

**What you should see.** The core is in place, and its evidence chain verifies. If it says *Progressing*, ask again in a minute.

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
ask for `clearance-apps` instead, which makes it. If the core does not start,
`kubectl -n clearance logs deploy/clearance-core` says why.

**Read more:** [installing with Argo CD, with every file](../install/argocd.md)

## What it is

Two parts from one image and one Helm chart (`oci://ghcr.io/jfillman/charts/clearance`): the **core**
(always one replica with the `Recreate` strategy, holding Postgres's writer lock) and **clearance-api** (two replicas,
read-only). Argo CD does not run the chart's `helm test`; the chain
check above is the same check. Clearance does not gate its own Application: if the core is down, its repair must not wait for it.

## When you need it

When you move from the quickstart to a cluster you keep.

## Preflight: what must be there first

- [ ] Kubernetes 1.27 or newer, with Argo CD (or `helm` 3), and a namespace.
- [ ] A Postgres database of your own (PostgreSQL 15 to 18 are supported; CI tests 15, 17 and 18), and its DSN in a Secret with key `uri` (`database.existingSecret`). No secret goes into
      Git. Or let the chart make the database with `cnpg.enabled: true`, if the CloudNativePG operator is installed: it
      [stays when the release is removed](../install/chart.md#removing-the-release-keeps-the-database).
- [ ] Disk for that database. It only grows: [how much](#how-much-disk).
- [ ] This line in your values. Copy it as it is: it is Clearance's own name, not a domain of yours.
      `productDomain: clearancehq.dev`. Only an install from before 0.75.0 [keeps another one](../product-domain.md).
- [ ] The principals allowed to call the core: `providers` for your gate providers and gateways, `verifiers` for CI jobs
      (`<namespace>/<serviceaccount>` globs, as in the chart's `values.yaml`). Both are empty by default, and an empty
      list means nobody is allowed.
- [ ] The namespaces that call the core, under `networkPolicy.core.from`: [who that is](#who-calls-the-core). And your
      database's address range, under `networkPolicy.postgres.to`.

### How much disk {#how-much-disk}

The evidence is in Postgres, and nothing deletes a record. Plan for **about 3 kB for each record, indexes included**
([one measurement, in a lab](../core/ledger.md#how-large-the-chain-grows)).

| What happens | Records |
|---|---|
| An AI agent's call | 2: the decision and the outcome. 1 if it is refused, or if the gateway reports no outcome. 1 more for each new session |
| A deployment of one application | 3 to 6: the registration, each clearance, the outcome, the end of the change it replaces, and an attestation if you turn that on. A denied one: 2 |
| A change that a collector sees | 2 or 3: what was seen, how it was judged and, for most changes that no clearance explains, what became of it |
| A collector that runs, also when nothing happens | 1 a minute for Kubernetes, about 525,600 a year. 1 every 5 minutes for AWS, about 105,000 a year |

**An example for one year.** Each day 2,000 agent calls, 20 deployments of 5 records, 500 observed changes of 3 records, and one Kubernetes
collector: about 7,000 records a day, so 2.6 million records and **about 8 GB a year**. How many changes a collector sees in your
cluster, we cannot say: run it for a week and count.

**The chart's own database starts with 2Gi** (`cnpg.storage.size`). In this example that is full in about 100 days. The collector's own
reports alone fill it in about 16 months. Both come sooner in practice, because Postgres keeps its write-ahead log on the same
volume. Set a larger size before you install.

**The ledger's volume is small.** It holds hashes, not records: about 80 bytes for each record, so the default of 1Gi is enough for millions
([calculated, not measured](../core/ledger.md#how-large-the-chain-grows)).

### Who calls the core {#who-calls-the-core}

The chart blocks every caller that you do not list. Start with the first row, and add a row when you install that part.

| Caller | Runs in | Needed from |
|---|---|---|
| The CI job that registers a change | Its own namespace. CI outside the cluster comes through your ingress or gateway | The first change |
| Your ingress or gateway, for people who sign in and for GitHub's messages | Its own namespace | The first person who clears a change, or the GitHub App |
| The Argo CD plugin | Argo CD's namespace, in the repo-server | The plugin |
| **The wait Job of a held change** | **The namespace of each application that you gate** | The plugin |
| The Argo CD agent | Its own namespace. It also calls the read API: `networkPolicy.api.from` | The agent |
| An AI agent gateway | Its own namespace | The first agent call |
| A collector, for Kubernetes or AWS | Its own namespace | The collector |

One rule lets in the wait Jobs of all your applications, because the plugin gives each Job this label:

```yaml
networkPolicy:
  core:
    from:
      - namespaceSelector: {}
        podSelector: {matchLabels: {app.kubernetes.io/managed-by: clearance-cmp}}
```

If an application's namespace blocks outgoing traffic, its own policy must let the Job out to the core as well, and
[before the first sync](../gate/plugin.md#the-presync-wait).

## The second way, with Helm

The same namespace, Secret and values file, with no Argo CD:

```shell
helm install clearance oci://ghcr.io/jfillman/charts/clearance --version {{ clearance_version }} -n clearance -f clearance/values/clearance-values.yaml
helm test clearance -n clearance --logs
```

**OpenShift** uses the same chart. [Its guide](../install-openshift.md) is a **draft**: its main parts have run on OpenShift Local, and nobody has followed it end to end.

## Three things that go wrong

!!! warning "Caution: three things that go wrong"
    1. **The render fails with "productDomain is not set".** Argo CD shows it on the Application, Helm on the command
       line. Add the line to your values. An upgrade from before 0.75.0 is refused the same way.
    2. **Nothing can reach the core.** The chart denies all ingress and egress; with no `networkPolicy.core.from`, no
       pod can call it. List the callers' namespaces.
    3. **A second core.** Do not scale the core or run a second release on one database: the second core fails on
       the writer lock and exits. There is no `core.replicas` value; high availability is the database's and the
       API's. A restarting core also answers only `/healthz` and `/readyz` while it verifies the chain.

## Go deeper

- [Which settings matter, and when](../install/settings.md)
- [Installing: the chart and its values](../install.md)
- [The Argo CD plugin](../install-argocd-plugin.md)
- [TLS](../tls.md)
- [The product domain](../product-domain.md)
