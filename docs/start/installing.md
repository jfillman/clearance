---
summary: "Install the Clearance core and read API on Kubernetes with the Helm chart, or on OpenShift with platform-assigned IDs: a preflight checklist and one install."
brief: >-
  Clearance needs Kubernetes 1.27 or newer and a Postgres database. The Helm chart runs the core as exactly one
  replica, the single writer of the evidence chain, and the read API as two replicas. Before you install: create the
  database Secret, name a product domain (the chart refuses to render without one), and list which namespaces may
  call the core, because the chart denies all traffic by default. OpenShift uses the same charts with
  podSecurity.ids set to platform; that guide is a draft not yet run on a cluster.
audience: [operate]
depth: 2
component: install
---

# Installing Clearance

<figure class="clr-diagram" markdown>
![Install shapes: the core alone, with the Argo CD plugin, and on OpenShift](../visuals/install-shapes.svg)
<figcaption>Three install shapes: the core alone, with the Argo CD plugin, and OpenShift.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
The core alone: one core replica, the one writer of the evidence chain, and an api of two replicas that only reads, both on Postgres. With the Argo CD plugin: a sidecar of Argo CD's repo-server registers each change, and an agent chart writes grants. OpenShift: the same charts with platform-assigned IDs and a Route.
</details>
</figure>

## What it is

Two charts-worth of parts from one image and one Helm chart (`oci://ghcr.io/jfillman/charts/clearance`): the **core**
(always one replica with the `Recreate` strategy, holding Postgres's writer lock) and **clearance-api** (two replicas,
read-only). The Argo CD plugin and the OpenShift variant are separate guides.

## When you need it

When you move from the quickstart to a cluster you keep. Kubernetes 1.27 or newer and Postgres are all it needs.

## Preflight

- [ ] Kubernetes 1.27 or newer, `helm` 3, and a namespace.
- [ ] A Postgres database, and its DSN in a Secret with key `uri` (or set `cnpg.enabled: true` for CloudNativePG).
- [ ] A `productDomain` line in your values. A new install names `clearancehq.dev`; an install being upgraded names its
      legacy domain.
- [ ] The principals allowed to call the core: `providers` for your gate providers and gateways, `verifiers` for CI jobs
      (`<namespace>/<serviceaccount>` globs, as in the chart's `values.yaml`). Both are empty by default, and an empty
      list means nobody is allowed.
- [ ] The namespaces that call the core, under `networkPolicy.core.from`, and your database's address range under
      `networkPolicy.postgres.to`.

## One install

```shell
kubectl create namespace clearance
kubectl -n clearance create secret generic clearance-db --from-literal=uri='postgres://clearance:...@db:5432/clearance'
cat > values.yaml <<'EOF'
productDomain: clearancehq.dev
database:
  existingSecret: clearance-db
networkPolicy:
  core:
    from:
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ci}}
  postgres:
    to:
      - ipBlock: {cidr: 10.0.12.0/24}
verifiers: ["ci/deploy-gate"]      # your CI job's principal; add providers: [...] for each gateway
EOF
helm install clearance oci://ghcr.io/jfillman/charts/clearance --version {{ clearance_version }} -n clearance -f values.yaml
helm test clearance -n clearance --logs     # verifies the evidence chain, read-only
```

**OpenShift** uses the same chart with `podSecurity.ids: platform`, so the restricted-v2 security context constraint
assigns the user IDs (no `runAsUser` is rendered), and a Route instead of an Ingress. It needs OpenShift 4.19 and
OpenShift GitOps 1.21 or later. Its guide is a **draft**: it renders and passes the stand-in tests, but nothing has been
run on an OpenShift cluster. A full values file is `docs/examples/openshift/clearance-values.yaml`.

## Three things that go wrong

!!! warning "Caution: three things that go wrong"
    1. **`helm install` fails with "productDomain is not set".** Add the line above. The same refusal stops
       `helm upgrade` from 0.75.0, and changes nothing.
    2. **Nothing can reach the core.** The chart denies all ingress and egress; with no `networkPolicy.core.from`, no
       pod can call it. List the callers' namespaces.
    3. **A second core.** Do not scale the core or run a second release on one database: the second core fails on
       the writer lock and exits. There is no `core.replicas` value; high availability is the database's and the
       API's. A restarting core also answers only `/healthz` and `/readyz` while it verifies the chain.

## Go deeper

- [Installing with the image and Helm chart](../install.md): every value, sizing, the witness chart, the one-writer rule
- [Installing on OpenShift](../install-openshift.md) and [the Argo CD plugin](../install-argocd-plugin.md)
- [Quickstart on kind](../quickstart-kind.md) and [TLS](../tls.md)
- [The product domain](../product-domain.md)
