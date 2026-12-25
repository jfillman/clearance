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

## What it is

Two parts from one image and one Helm chart (`oci://ghcr.io/jfillman/charts/clearance`): the **core**
(always one replica with the `Recreate` strategy, holding Postgres's writer lock) and **clearance-api** (two replicas,
read-only). The Argo CD plugin, which gates your applications, and the OpenShift variant are separate guides.

## When you need it

When you move from the quickstart to a cluster you keep. Kubernetes 1.27 or newer and Postgres are all Clearance needs.

## Preflight

- [ ] Kubernetes 1.27 or newer, with Argo CD (or `helm` 3), and a namespace.
- [ ] A Postgres database of your own, and its DSN in a Secret with key `uri` (`database.existingSecret`). No secret goes into
      Git. The chart can make the database with `cnpg.enabled: true`, but not for an install you keep: removing the release or
      turning the value off [deletes the database and the evidence](https://github.com/jfillman/clearance/issues/682).
- [ ] A `productDomain` line in your values. A new install names `clearancehq.dev`; an install being upgraded names its
      legacy domain.
- [ ] The principals allowed to call the core: `providers` for your gate providers and gateways, `verifiers` for CI jobs
      (`<namespace>/<serviceaccount>` globs, as in the chart's `values.yaml`). Both are empty by default, and an empty
      list means nobody is allowed.
- [ ] The namespaces that call the core, under `networkPolicy.core.from`, and your database's address range under
      `networkPolicy.postgres.to`.

## One install, with Argo CD

This is the main way. Make the namespace and the database Secret:

```shell
kubectl create namespace clearance
# paste postgres://<user>:<password>@<host>:5432/<database>; it is not shown
read -rs DSN && printf %s "$DSN" | kubectl -n clearance create secret generic clearance-db --from-file=uri=/dev/stdin; unset DSN
```

Copy [the example folder](https://github.com/jfillman/clearance/tree/main/docs/examples/argocd/) into your Git repository as
`clearance/`. Replace its placeholders: your repository, your database's address range, your callers, and
`CLEARANCE_VERSION` with `{{ clearance_version }}`. The Application's chart source is then:

```yaml
    - repoURL: ghcr.io/jfillman/charts
      chart: clearance
      targetRevision: {{ clearance_version }}
```

Push it, apply the one bootstrap file, and check:

```shell
kubectl apply -f clearance/bootstrap.yaml
until kubectl -n argocd get application clearance 2>/dev/null; do sleep 5; done     # the parent makes it
kubectl -n argocd wait application/clearance --for=jsonpath='{.status.sync.status}'=Synced --timeout=5m
kubectl -n clearance rollout status deploy/clearance-core --timeout=10m
kubectl -n argocd get application clearance                                    # Synced, Healthy
kubectl -n clearance exec deploy/clearance-core -- /clearance chain verify     # verifies the evidence chain, read-only
```

Argo CD does not run the chart's `helm test`; the last command is the same check. Clearance's own Application is not gated by
Clearance: if the core is down, its repair must not wait for it. The whole files, a Secret from a secret store, and what to add
next are in [Installing with Argo CD](../install/argocd.md).

## The second way, with Helm

The same namespace, Secret and values file, with no Argo CD:

```shell
helm install clearance oci://ghcr.io/jfillman/charts/clearance --version {{ clearance_version }} -n clearance -f clearance/values/clearance-values.yaml
helm test clearance -n clearance --logs     # verifies the evidence chain, read-only
```

**OpenShift** uses the same chart with `podSecurity.ids: platform`, so the restricted-v2 security context constraint
assigns the user IDs (no `runAsUser` is rendered), and a Route instead of an Ingress. It needs OpenShift 4.19 and
OpenShift GitOps 1.21 or later. Its guide is a **draft**: it renders and passes the stand-in tests, but nothing has been
run on an OpenShift cluster. A full values file is `docs/examples/openshift/clearance-values.yaml`.

## Three things that go wrong

!!! warning "Caution: three things that go wrong"
    1. **The render fails with "productDomain is not set".** Argo CD shows it on the Application, Helm on the command
       line. Add the line to your values. The same refusal stops an upgrade from before 0.75.0, and changes nothing.
    2. **Nothing can reach the core.** The chart denies all ingress and egress; with no `networkPolicy.core.from`, no
       pod can call it. List the callers' namespaces.
    3. **A second core.** Do not scale the core or run a second release on one database: the second core fails on
       the writer lock and exits. There is no `core.replicas` value; high availability is the database's and the
       API's. A restarting core also answers only `/healthz` and `/readyz` while it verifies the chain.

## Go deeper

- [Which settings matter, and when](../install/settings.md): six to install, and the rest when you need them
- [Installing with Argo CD](../install/argocd.md): the files, the order, checking, upgrading and rolling back
- [Installing: the chart and its values](../install.md): every value, sizing, the witness chart, the one-writer rule
- [Installing on OpenShift](../install-openshift.md) and [the Argo CD plugin](../install-argocd-plugin.md)
- [Quickstart on kind](../quickstart-kind.md) and [TLS](../tls.md)
- [The product domain](../product-domain.md)
