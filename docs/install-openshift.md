---
summary: "Draft guide to installing Clearance on OpenShift. Nothing has run on a real cluster, and the install does not yet work end to end."
brief: >-
  This guide installs Clearance on OpenShift in seven steps: namespace and Postgres, people sign-in with OIDC,
  the core and API with platform-assigned user IDs and a Route, the agent and admission policy, the plugin on
  OpenShift GitOps, protecting Applications, and optionally audit through the cluster log forwarder. It starts
  in an advisory phase and then moves to enforce, with break-glass, a support bundle and notes on sizing on a
  shared GPU node. With podSecurity.ids: platform on the agent chart and CLEARANCE_POD_IDS=platform on the plugin, the PreSync
  wait Job sets no runAsUser, runAsGroup or fsGroup and should run under restricted-v2; that admission is
  untested live. Status is Draft: every step is marked Rendered (run through helm
  template) or Read (taken from the code), and the claims that still need a live cluster are listed under Owed
  live checks.
audience: [operate]
depth: 3
component: install
ids: [OS-6]
---

# Installing Clearance on OpenShift

**Status: Draft. Nothing in this guide has been run on an OpenShift cluster, and the install does not yet work end to end.**
The chart renders, the policy tests and the image tests that stand in for OpenShift run in CI, and every value file in
[`docs/examples/openshift/`](https://github.com/jfillman/clearance/tree/main/docs/examples/openshift/) renders cleanly (`helm template`, exit 0). No pod has been admitted by a
real `restricted-v2` SCC, no Route has been served, and no Argo CD sync has been gated on OpenShift GitOps. Each step below is
marked:

- **Rendered**: the command or file was run through `helm template` for this guide, and the output was checked (for example, no
  `runAsUser` or `fsGroup` in any pod). It was not applied to a cluster.
- **Read**: the step is taken from the code or the other docs of this repository, which are named. It was not run.

[Owed live checks](#owed-live-checks) lists every claim that waits for a cluster. Nothing here counts as passed until it is
struck from that list with its output quoted.

**The PreSync wait Job.** When a change is held for people, the plugin adds a PreSync Job that waits for the decision. With
`podSecurity.ids: platform` on the agent chart and `CLEARANCE_POD_IDS=platform` on the plugin sidecar, that Job sets no
`runAsUser`, `runAsGroup` or `fsGroup`, so it runs under the default `restricted-v2` SCC with no SCC widening, and the admission
policy's exemption for it identifies it by its injected label, the PreSync hook and the pinned image and URL rather than by a
user ID ([The wait Job](#the-wait-job)). **The live check is not done yet:** there is no OpenShift cluster to run it on, so
this is rendered and tested against a Kubernetes API server, not run under `restricted-v2`. It is on the
[owed live checks](#owed-live-checks) list. Record-only mode never creates the Job, which is why the guide starts in the
advisory phase.

## What you get, and in what order

1. The core and the read API, installed from the chart with platform-assigned IDs, a Route for the web UI and a
   default-deny NetworkPolicy ([step 3](#3-the-core-and-the-api)).
2. The Argo CD gate agent and the admission policy, in Warn ([step 4](#4-the-agent-and-the-admission-policy)).
3. The plugin on OpenShift GitOps, in **record-only** mode ([step 5](#5-the-plugin-on-openshift-gitops)).
4. Your OpenShift AI, GPU operator and cluster-configuration Applications opted in ([step 6](#6-protect-the-applications)).
5. An **advisory phase**: every change is registered and recorded with the decision Clearance would have taken, and nothing
   is held, refused or blocked ([The advisory phase](#the-advisory-phase)). A single-node cluster has no high availability,
   so this is the right first state.
6. After a clean Warn window, the move to enforce ([Moving to enforce](#moving-to-enforce)).

## Prerequisites

| You need | Detail |
|---|---|
| **OpenShift 4.19 or later** | Single-node OpenShift is fine. OpenShift AI 3.x needs 4.19. `ValidatingAdmissionPolicy` is generally available in these releases' Kubernetes. |
| **OpenShift GitOps 1.21 or later** | Argo CD 3.4. OpenShift GitOps 1.20 ships Argo CD 3.3, which the plugin does not support: `clearance-cmp doctor` fails its `argocd-version` check ([install-argocd-plugin.md](install-argocd-plugin/sidecar.md#on-openshift-gitops)). |
| **A release with OpenShift support** | The OpenShift work (platform IDs, the Route, the packaged admission policy, record-only mode, the platform kinds, the plugin changes, mirror-ready charts) is in the changelog under **Unreleased** at the time of writing. Use the first release whose notes list it, and put its version where this guide says `<release>`. |
| **Postgres** | Your own, or CloudNativePG from OperatorHub ([step 1](#1-namespace-and-postgres)). |
| **An OIDC issuer for people** | Your identity provider, for example Okta ([step 2](#2-people-sign-in-oidc)). |
| **`cert-manager`** | For the grant-expiry webhook's certificate: the cert-manager Operator from OperatorHub, or a Secret you supply (`grantExpiry.tls.existingSecret` and `caBundle`). |
| **`oc`, `helm` 3.x** | `oc` as a cluster admin for the install. |
| **A group directory, to move to enforce** | The [group directory file](directory.md); see [People who clear changes](#people-who-clear-changes-a-limit). Not needed for the advisory phase. |

Network and image access: the cluster must reach `ghcr.io/jfillman` for the images and charts, or you mirror them first
([verify-images.md](verify-images.md), including the `ImageDigestMirrorSet`). Pin every image by digest.

## 1. Namespace and Postgres

**Read** (the commands are the ones in [install.md](install/chart.md#install)).

```shell
oc new-project clearance
```

The core is the only writer of the evidence chain and takes Postgres's advisory writer lock; the api reads with a read-only
role ([install.md](install/chart.md#the-one-writer-rule)). Choose one database:

**Your own Postgres.** Create a database and a login for the core, and ideally a read-only role for the api, then give the core
its DSN as a Secret (key `uri`; never in a values file). Put the database's address range in
`networkPolicy.postgres.to` of the values file.

```shell
# paste postgres://<user>:<password>@<host>:5432/<database>; it is not shown
read -rs DSN && printf %s "$DSN" | oc -n clearance create secret generic clearance-db --from-file=uri=/dev/stdin; unset DSN
```

**CloudNativePG from OperatorHub.** Install the CloudNativePG operator from OperatorHub, then set `cnpg.enabled: true` in the
values file and delete `database.existingSecret`. The chart renders a CloudNativePG `Cluster` named `<release>-pg`, a
`clearance_reader` role for the api and a NetworkPolicy that admits only the core, the api, the test pod, each other and the
operator (`cnpg.operatorNamespace` names the operator's namespace). Whether the operator's pods and the instances run under
`restricted-v2` on your cluster is an owed live check.

## 2. People sign-in (OIDC)

**Read** ([web.md](web.md), [install.md](install/values.md#people-and-other-identities)).

People clear held changes and open break-glass through the web UI and the `clearance` CLI, signed in with your identity
provider. In the provider (Okta, for example), create one confidential web application for the Clearance web UI:

- authorization-code grant with PKCE, redirect URI `https://clearance.apps.example.test/auth/callback` (your Route's host),
  scopes `openid email profile`, and `auth_time` in the ID token;
- note its client ID and secret, and create the secret in the cluster (never in a values file):

```shell
# paste the client secret; it is not shown
read -rs SECRET && printf %s "$SECRET" | oc -n clearance create secret generic clearance-web-client --from-file=client-secret=/dev/stdin; unset SECRET
```

The web UI forwards the person's ID token to the core, and the core requires its audience to be `oidc.audience`. The example
sets `oidc.audience` to the web client's client ID (`clearance-web`, the value of `web.clientID`), which is the audience an
ID token of that client carries. A provider that mints tokens for another audience through a trust setting (as Dex does,
[web.md](web.md#the-token-the-core-accepts-dex-cross-client-trust)) can use `web.upstreamAudience` instead. Which is right for
your provider, and whether the CLI's device-flow sign-in produces a token the core accepts, are owed live checks.

`oidc.allowedUsers` is required with an issuer and `admins` lists the people who may break glass. Both are in the example.

## 3. The core and the API

The core's signing key (a Secret you create, outside the chart) is [install.md](install/chart.md#the-clearance-token-signing-key):

```shell
openssl ecparam -name prime256v1 -genkey -noout -out signing-key.pem
oc -n clearance create secret generic clearance-signing-key --from-file=signing-key.pem=signing-key.pem
rm signing-key.pem
```

Edit [`docs/examples/openshift/clearance-values.yaml`](examples/openshift/clearance-values.yaml): every host, issuer, CIDR and
cluster name in it is a placeholder.

**With OpenShift GitOps, the main way**: use the Application of [Installing with Argo CD](install/argocd.md), with
`metadata.namespace: openshift-gitops` (in `bootstrap.yaml` too) and this file as the values. Do not add the plugin or the `protect`
annotation to it. **Read**, not run: the instance's controller needs rights in the `clearance` namespace and to create the chart's
ClusterRoleBinding to `system:auth-delegator`, which is an owed live check. After the sync, run
`oc -n clearance exec deploy/clearance-core -- /clearance chain verify`.

**With Helm, the second way:**

```shell
helm install clearance oci://ghcr.io/jfillman/charts/clearance --version <release> -n clearance \
  -f clearance-values.yaml
helm test clearance -n clearance --logs     # chain verify from genesis
```

**Rendered**: `helm template` with the example file exits 0 and renders the core, the api (two replicas and a
PodDisruptionBudget), the web UI, one Route, five NetworkPolicies and no `runAsUser`, `runAsGroup` or `fsGroup` anywhere. The
`helm install` and `helm test` are **Read**.

What the values do on OpenShift:

- **`podSecurity.ids: platform`** omits the fixed 65532 IDs, so `restricted-v2` assigns a UID from the namespace's range and
  group 0. `runAsNonRoot`, the read-only root filesystem, dropped capabilities and `RuntimeDefault` seccomp stay. The images
  run as an arbitrary UID because every path they write is a mounted volume; `tools/image-uid-test.sh` runs each image as a
  random UID in group 0 with a read-only root
  ([charts/clearance/README.md](https://github.com/jfillman/clearance/blob/main/charts/clearance/README.md#openshift-and-platform-assigned-ids)). With the default `fixed`,
  SCC admission refuses the pods.
- **`route.web`** exposes the web UI through an OpenShift `Route` with edge termination. `route.core` and `route.api` exist
  too and are off: the plugin and the agent reach the core inside the cluster. Both HTTPRoute and `Ingress` are still
  available ([charts/clearance/README.md](https://github.com/jfillman/clearance/blob/main/charts/clearance/README.md#exposure)).
- **`gate.unknownClusterScopedTier: 3`**: a changed cluster-scoped object whose kind no table names is tier 3 (the product
  default is 2). OpenShift's configuration is mostly cluster-scoped. The known OpenShift, OpenShift AI, GPU operator and KServe
  kinds are tiered by name ([The gate's platform kinds](gate/subjects.md#openshift-and-kserve-support-platform-kinds-os-4-built-live-check-pending)).
- **NetworkPolicy** is default-deny and the example names OpenShift's peers: the `openshift-gitops` namespace (the repo-server
  calls the core), the router (`network.openshift.io/policy-group: ingress`, calls the web UI), and your issuer and database.
  Narrow `networkPolicy.kubeAPIServer.cidrs` to your API server's addresses (`oc get endpoints kubernetes -n default`).

  **Three kinds of pod call the core**: the Argo CD repo-server (its plugin sidecar registers changes), the Clearance agent, and the
  PreSync **wait Jobs**, which run in the destination namespace of every application that has a change held for people. The first two
  are namespaces you name; the wait Job's namespace is any application's, so the example admits it by pod label from every namespace:

  ```yaml
  networkPolicy:
    core:
      from:
        - namespaceSelector: {}
          podSelector: {matchLabels: {clearancehq.dev/injected: wait}}   # <productDomain>/injected
  ```

  This is reachability only; the core still authenticates the Job's projected service-account token. The label key follows
  `productDomain`. Without this peer the wait Job times out calling the core and a cleared change never syncs.

### DNS egress

The chart's DNS egress rule allows UDP and TCP to the pods selected by `networkPolicy.dns` (default `kube-system`,
`k8s-app: kube-dns`) on the ports in `networkPolicy.dns.ports` (default `[53]`, today's behaviour). On OpenShift, the DNS pods are in
`openshift-dns` with the label `dns.operator.openshift.io/daemonset-dns: default`, and, as far as the platform's documentation
says, they listen on port **5353** behind the Service's 53. A NetworkPolicy matches the destination port after the Service is
translated, so a rule for 53 alone would not admit DNS, and every pod of the release would fail to resolve names.

The OpenShift settings now carry this rule, so no `extraEgress` workaround is needed for DNS. The example values and the CI overlay
`charts/clearance/ci/overlay-openshift.yaml` set `networkPolicy.dns.namespace: openshift-dns`, the pod label above and
`networkPolicy.dns.ports: [53, 5353]`. That renders one egress rule per policy, to the pods of the `openshift-dns` namespace
(selected by `kubernetes.io/metadata.name`), UDP and TCP on 53 and 5353, and opens 5353 to no other namespace. The render is
tested; the claim about the platform's behavior is still a **Read** claim from its documentation.

The four NetworkPolicies in the three other charts (the agent's and the grant-expiry webhook's in `clearance-argocd-agent`, `clearance-observe-k8s`
and `clearance-observe-aws`) have no DNS value: each allows UDP and TCP on both 53 and 5353 to the pods of every namespace, so they
resolve names on OpenShift with the policies on, and there is no need to turn a NetworkPolicy off for DNS. **The live check is still owed**:
there is no OpenShift cluster to run it on (see Owed live check 3).

### Egress to the core

With a policy on in the agent, observe-k8s or observe-aws chart and the core in the same cluster, do not put the core's Service
ClusterIP in `networkPolicy.clearanceCIDRs`: OVN-Kubernetes checks a NetworkPolicy after the Service address is translated to a
pod address, so the /32 never matches and every connection to the core and the api times out. Select the core's pods with
`networkPolicy.clearancePeers`, or list the pod CIDR, and set `networkPolicy.clearancePorts` to the container ports (8080).
See [install.md](install/values-workloads.md#the-other-charts-egress-to-the-core).

## 4. The agent and the admission policy

**Rendered** (the values), **Read** (everything applied).

The agent chart installs three things: the agent (it reads the cleared grants and writes the `ClearanceGrant` of each
protected namespace), the grant-expiry webhook, and the admission policy `clearance-protected-writes` with its binding
([gate.md](gate/argo-design.md#g-argo-2-the-grant-and-the-admission-policy-built)).

The agent chart installs the `ClearanceGrant` CRD itself, under the product domain: `clearancegrants.clearancehq.dev` on a new
install, with `productDomain: clearancehq.dev` and `domainMigration.step: 3` in [`agent-values.yaml`](examples/openshift/agent-values.yaml)
(the chart refuses to render without them). **Do not apply the legacy CRD file** (`providers/argocd/crd/clearancegrant-crd.yaml`):
a new install uses only the new names, and the legacy CRD is for installs that keep the legacy names. The group, label
prefix and annotation prefix are the product domain's names (`clearance product-domain names --domain clearancehq.dev` prints
them; [product-domain.md](product-domain.md)); every `<prefix>` below is the printed `keyPrefix`, the namespace labels
and the Application opt-in annotations included (from 0.76.0, SEP-18; the legacy prefix is still read,
[product-domain.md](product-domain.md#the-labels-and-annotations-sep-18)).

Create each namespace you will protect (the chart creates a Role and RoleBinding in each, so it must exist), then install the
agent over the OpenShift GitOps preset:

```shell
oc create namespace redhat-ods-applications     # skip any that exist
oc create namespace nvidia-gpu-operator
helm install clearance-argocd-agent oci://ghcr.io/jfillman/charts/clearance-argocd-agent --version <release> -n clearance \
  -f values-openshift-gitops.yaml -f agent-values.yaml
```

`values-openshift-gitops.yaml` is [the chart's preset](https://github.com/jfillman/clearance/blob/main/charts/clearance-argocd-agent/values-openshift-gitops.yaml)
(platform-assigned IDs; namespace `openshift-gitops`; controller `openshift-gitops/openshift-gitops-argocd-application-controller`).
[`agent-values.yaml`](examples/openshift/agent-values.yaml) is the advisory-phase layer: `optIn.enabled: true`,
`admission.enabled: true` and `grantExpiry.enabled: true`, with both `gate.enforce` and `grantExpiry.enforce` false.
It also sets `exceptions.ignoreManagers` to the two platform controllers that write into a protected namespace on OpenShift
(`openshift.io/image-registry-pull-secrets_service-account-controller`, which creates the pull secrets of a service account, and
`service-ca-operator`, which writes `openshift-service-ca.crt`). Without it the exception scan reports those writes as out-of-band. The skip applies only to an object with no stamp whose newest write is by a listed manager; a stamped object is still checked against its grant.
The scan counts the objects it skips in its log line. The manager name is supplied by the writing client and is not authenticated, so list one only when write access to the protected objects is limited to that controller. See [the agent's values](gate/argo-agent.md).

**Rendered**: the preset plus `agent-values.yaml` exit 0 and render two Deployments (the agent, and the webhook with two
replicas), a `ValidatingAdmissionPolicy` and binding pair, a `ValidatingWebhookConfiguration`, a Certificate and an Issuer, with
no `runAsUser` or `fsGroup` on any pod, and, with `podSecurity.ids: platform`, no 65532 anywhere in the policy's exemption for the
wait Job.

In this phase the policy is in **Warn**: the binding's `validationActions` is `[Warn, Audit]` and a missing grant is allowed
(`parameterNotFoundAction: Allow`), so a write the policy would refuse is admitted with a warning and an audit annotation. The
webhook is in **audit**: it only allows, and warns on a write enforce would refuse. The admission policy matches **namespaced**
objects in namespaces labelled protected, written by the Argo CD application controller; it does not cover cluster-scoped
objects ([Protecting cluster configuration](#protecting-cluster-configuration)).

**List every other Argo CD instance on the cluster.** OpenShift GitOps can run user-defined instances beside the default one, and
the policies match only the controllers the values name. From 0.77.0, add the others to the agent values; an instance's
controller runs as `<namespace>/<instance>-argocd-application-controller`:

```yaml
argocd:
  additionalApplicationControllers:
    - serviceAccount: team-gitops/team-argocd-application-controller   # instance "team" in the namespace team-gitops
      requireGrant: false
```

Every entry is kept from deleting a protected Namespace, taking its label off, and writing a subresource, Endpoints or
EndpointSlices in one. With `requireGrant: true` its creates and updates there also need a grant, as the gated controller's do.
A listed controller is limited, not gated: its Applications are not registered or cleared. No controller's delete of an ordinary
object is refused. `rules.platformGitops.subjects` in the observer chart is attribution only and is set separately
([install-argocd-plugin.md](install-argocd-plugin/sidecar.md), "More than one Argo CD on the cluster", has what each setting refuses).

Record on the core that the agent may report the cluster's pairs: `providers[].protection` and `api.feedReaders` of the example
values name `clearance/clearance-argocd-agent` and the cluster `ocp-example`; the agent chart's `cluster` must be the same name.

## 5. The plugin on OpenShift GitOps

**Read**, from [install-argocd-plugin.md](install-argocd-plugin/sidecar.md#on-openshift-gitops), which owns the detail.

The plugin is a sidecar of the Argo CD repo-server. OpenShift GitOps owns the repo-server and reverts a patch of its
Deployment, so the sidecar goes in through the `ArgoCD` resource:

1. List the repo-server's service account as a verifier on the core (the example does:
   `openshift-gitops/openshift-gitops-argocd-repo-server`). Confirm its name first:
   `oc -n openshift-gitops get sa | grep repo-server`. The name is the operator's convention and is an owed live check.
2. Edit [`docs/examples/openshift/argocd-clearance-cmp.yaml`](examples/openshift/argocd-clearance-cmp.yaml): the core's URL
   (`http://clearance-core.clearance.svc:8080` in-cluster), `CLEARANCE_CHART_REPOS` (the repositories a chart may be fetched
   from; with none, every chart is refused), and the two image digests. The file has **no `runAsUser`, `runAsGroup` or
   `fsGroup`**, and sets `CLEARANCE_CMP_MODE=record-only`.
3. Add it to the resource. The merge patch below is safe only when the `ArgoCD` resource has no sidecars and no
   repo-server volumes yet (see the note after the block):

```shell
oc -n openshift-gitops patch argocd openshift-gitops --type merge --patch-file argocd-clearance-cmp.yaml
oc -n openshift-gitops rollout status deploy/openshift-gitops-repo-server
oc -n openshift-gitops exec deploy/openshift-gitops-repo-server -c clearance-cmp -- clearance-cmp doctor
```

`doctor` must show no `fail`. In record-only it prints a **warning** for the mode, so a readiness check never reads as an
enforcing install. A merge patch replaces the whole `sidecarContainers` and `volumes` lists: if your `ArgoCD` resource already has sidecars
or repo-server volumes, append these instead (`oc edit`, or `oc patch --type json` with an `add` at
`/spec/repo/sidecarContainers/-` and `/spec/repo/volumes/-`). For a user-defined, namespace-scoped Argo CD instance, set `argocd.namespace` and
`argocd.applicationControllerServiceAccount` in the agent values to that instance's, and patch that instance's own `ArgoCD`
resource. The agent chart also prints this patch after install when `notes.openshiftGitops` is set (the preset sets it).

A user-defined, namespace-scoped Argo CD instance, and a cluster-scoped one whose controller was narrowed, cannot create
KServe `InferenceService` objects until its controller's service account has a Role for them in each namespace the
Application deploys them to (seen in a live check: the sync failed with `inferenceservices.serving.kserve.io is
forbidden`). Bind the controller (`<namespace>/<instance>-argocd-application-controller`) to a Role like this one:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: clearance-gitops-inferenceservices, namespace: redhat-ods-applications}
rules:
  - apiGroups: ["serving.kserve.io"]
    resources: ["inferenceservices"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: clearance-gitops-inferenceservices, namespace: redhat-ods-applications}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: clearance-gitops-inferenceservices}
subjects:
  - {kind: ServiceAccount, name: openshift-gitops-argocd-application-controller, namespace: openshift-gitops}
```

## 6. Protect the Applications

**Read.** An Application opts in with the annotation `<prefix>protect: "true"` (exactly that value) on an Application of a
project listed in `argocd.projects`: the agent switches its source to the plugin, so every render is registered with the core
([gate.md](gate/annotation-opt-in.md#annotation-opt-in-g-argo-10c-built)). An Application created by an app-of-apps or an ApplicationSet needs the
parent's `ignoreDifferences` entry described there, or the parent puts the original source back.


**Refusal starts at a namespace's first clear; reporting starts at the opt-in.** The agent labels a namespace protected only once
its merged grant is active, and the grant exists only after a first change has been cleared for that namespace. Before that, a
direct apply (`oc apply`, not through Argo CD) to the namespace is not refused by the admission policy, but the agent's exception
scan already watches it: from the moment an Application opts in (the annotation or the gate rule), every namespace it targets that
the agent is configured for is scanned, and the direct apply is reported as a `deploy.exception` (`out-of-band`, `result` "no grant
annotation", or "hash listed by no grant" when the object carries a stamp) within a scan interval, its detail saying the namespace is opted in and has no clear yet. Clear one change for the
namespace first; from then on, with `gate.enforce: true`, a write the grant does not list is refused (in the advisory phase, with
`gate.enforce: false`, it is only warned and audited), and it is still reported.

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: openshift-ai
  namespace: openshift-gitops
  annotations:
    <prefix>protect: "true"   # the opt-in annotation under the product domain (the legacy prefix is still read; docs/product-domain.md)
spec:
  project: platform
  destination: {server: https://kubernetes.default.svc, namespace: redhat-ods-applications}
  # source: your gitops repository, as before; the agent switches it to the plugin
```

Do this for the Applications that carry the platform's changes: the OpenShift AI operator and its `DataScienceCluster`, the
KServe `InferenceService` and `ServingRuntime` objects, the GPU operator's `Subscription` and `ClusterPolicy`, and your cluster
configuration. What each is tiered at today is the table in
[the gate's platform kinds](gate/subjects.md#openshift-and-kserve-support-platform-kinds-os-4-built-live-check-pending): the OpenShift AI,
GPU operator, operator-lifecycle, SCC, `MachineConfig`, OAuth and cluster-config kinds are tier 3; the KServe serving kinds,
`Route` and a changed `nvidia.com/gpu` request are tier 2, with the class `model-change` or `availability`. Add kinds of your
own from a repository's `clearance.yaml` ([the same page](gate/subjects.md#openshift-and-kserve-support-platform-kinds-os-4-built-live-check-pending)).

### Protecting cluster configuration

The admission policy matches namespaced objects only (its `scope: Namespaced` in `providers/argocd/crd/admission.yaml`). The
`DataScienceCluster`, `ClusterPolicy`, `SecurityContextConstraints`, `MachineConfig`, `CustomResourceDefinition` and the
`config.openshift.io` objects are cluster-scoped, so **no admission rule stands behind them**: the only control is the plugin's
hold at sync, and a sync that skips hooks (`argocd app sync --strategy apply`) or a write that does not come through the
application controller is not stopped by it. Detecting those is the audit path ([step 7](#7-optional-audit-through-the-cluster-log-forwarder)).
Say this to the people who rely on the gate. Also, do not protect system namespaces (`openshift-*`, `kube-*`) as destinations
when you move to enforce: a Deny binding with no active grant in a namespace refuses every matched write there, from any user
([gate.md](gate/argo-design.md#g-argo-2-the-grant-and-the-admission-policy-built), "Found while testing"). The example protects only
`redhat-ods-applications` and `nvidia-gpu-operator`.

## 7. Optional: audit through the cluster log forwarder

OpenShift lets you set no kube-apiserver flags, so the audit webhook of the collector cannot be configured. The route to the
same events is OpenShift Logging: a `ClusterLogForwarder` with an `audit` input sends the API servers' audit logs to
observe-k8s. The install, the `APIServer` audit profile (`WriteRequestBodies`), the forwarder resource and the research
record are in [observe-k8s.md](observe-k8s/openshift.md#openshift-audit-through-the-cluster-log-forwarder-os-8); the values are
[`observe-k8s-values.yaml`](examples/openshift/observe-k8s-values.yaml) (**Rendered**, exit 0, no fixed ID). That section is
**unverified**: it was written from Red Hat's documentation and is listed in its own owed checks. Two cautions:

- Its observations are marked `sourceVerified: false`, because the collector relays a file; a statement counts them as such.
- The collector's rule defaults still carry names from the platform it was built in (OS-10 removes them). The example sets the
  Argo CD namespace and controller; read `rules` in the chart's `values.yaml` and clear what does not apply before you rely on the
  exception list.

## The advisory phase

**Read.** With the plugin in record-only, the admission policy in Warn and grant expiry in audit, **nothing is blocked**. What
happens ([gate.md](gate/plugin.md#record-only-mode-os-3-built-live-check-pending)):

- Every render of an opted-in Application is registered. The core classifies it exactly as in enforce mode (tier, rule, class)
  and writes one record, `deploy.recorded`, with coverage `recorded-not-gated`, `enforcement: record-only` and
  `would_have: {decision, tier, rule, text, reasons}`, for example `record-only: would hold at tier 2 by rule kind:InferenceService`,
  with `reasons` naming the model (`model is "…/v1"`, then `model changed from "…/v1" to "…/v2"` on the next model).
- No change is opened, nothing holds, no token or grant is issued, and no PreSync wait Job is created. A hold, a denial or an
  unreachable core is one line on the plugin's stderr and the render goes through. A chart that does not render still fails.
- A record-only change is **never counted as cleared**: the packet's coverage statement counts it only as
  `recorded-not-gated`.

Read what it recorded:

```shell
clearance evidence --coverage recorded-not-gated --since 24h
clearance coverage
```

The plugin's log shows each registration, and `argocd app manifests <app>` shows the manifests with no stamp.

**What the Warn window shows is narrow, and this guide cannot yet say how narrow.** Because record-only issues no grant, the
agent has no cleared tree to merge; the agent labels a namespace protected once its merged grant is active
([gate.md](gate/annotation-opt-in.md#annotation-opt-in-g-argo-10c-built)), so on a reading of that rule no namespace is labelled and the
admission policy matches no write. If that holds, the Warn window exercises the policy only on namespaces you label by hand.
This is an owed live check, and an open question for the Clearance architect: what does the advisory phase's Warn window
actually measure?

### What a clean window means

Before moving to enforce, over a window your owners agree (a week of normal change, at least), check:

1. `clearance evidence --coverage recorded-not-gated` lists the changes you expected, and none you did not. A change you expected
   that is missing is an Application not opted in, or a render that failed.
2. Every `would_have` decision is one your owners accept: each tier 3 reason is a change they would have wanted held, and
   none is a routine change that would have stopped the platform's own automation.
3. `clearance coverage` is covered, not degraded or blind (exit 0).
4. The API server's audit log and the Argo CD controller's warnings show no admission warning from `clearance-protected-writes`
   or the grant-expiry webhook for a write you did not expect, on any labelled namespace.
5. `clearance-cmp doctor` has no `fail`, and the grant-expiry webhook's Deployment is Ready.

## Moving to enforce

**With a core before 0.78.0, stay in warn mode.** There, an application that is still running loses its grant seven days after its
change was cleared, by default ([issue 691](https://github.com/jfillman/clearance/issues/691)). In enforce, its namespace can then refuse every
write the policy covers, Argo CD's self-heal and the pod that replaces a lost one included, until its next change is cleared.
After the upgrade, wait until the core has [given the lost grants back](upgrade/notes-by-release.md#running-version-keeps-its-clearance).

**Read.** Before step 3, set `CLEARANCE_POD_IDS=platform` on the sidecar (see [the wait Job](#the-wait-job)); its live check is
still owed. The order matters, because each step is the precondition of the next
([gate.md](gate/plugin.md#record-only-mode-os-3-built-live-check-pending), the agent chart's `gate.enforce` guard):

1. **Grant expiry to enforce.** `grantExpiry.enforce: true` (`helm upgrade` the agent chart). The webhook now refuses a write
   an expired grant lists.
2. **The policy to Deny.** `gate.enforce: true`. The binding flips two fields together: `validationActions` to `[Deny, Audit]`
   and `parameterNotFoundAction` to `Deny`. The chart refuses Deny unless grant expiry enforces (or
   `grantExpiry.acceptResidualRisk` is set). Create the grant, then label the namespace protected, never the reverse: a Deny
   binding with no active grant refuses every matched write in the namespace.
3. **The plugin to enforce.** Delete the `CLEARANCE_CMP_MODE` entry from the sidecar (or set `enforce`) in the `ArgoCD`
   resource. From then on a tree nobody cleared is held for people, and `deploy.recorded` stops while `deploy.request` starts.
   The core does not record the switch as a config record (not built); the records themselves show it.

### The wait Job

When a change is held, the plugin injects a PreSync Job that waits for the decision. By default it runs as UID and GID 65532, which
`restricted-v2` refuses outside a namespace's assigned range. Set the same value in both places:

- the agent chart: `podSecurity.ids: platform` (the admission policy then admits a wait Job that sets none of `runAsUser`,
  `runAsGroup` or `fsGroup` and does not exempt one that sets any, 65532 included, which then falls to the ordinary grant checks:
  refused in Deny, a warning in Warn; the agent's exception scan and the grant-expiry webhook
  skip the same form);
- the plugin sidecar: `CLEARANCE_POD_IDS=platform` in the `ArgoCD` patch (the Job then omits those three fields).

`runAsNonRoot: true`, the read-only root filesystem, dropped capabilities, no privilege escalation and the `RuntimeDefault`
seccomp profile stay in both modes. The Job runs under `restricted-v2` with no SCC widening: nothing is granted to the namespace's
`default` service account. The two settings must agree: a platform-form Job under a fixed-form policy is refused, and the reverse.

**Rendered and tested, not run on OpenShift.** The render has no fixed ID, and the policy's cases pass against a Kubernetes API
server. Whether `restricted-v2` then admits and runs the Job (its `seccomp` setting, and the UID it assigns) is the owed live
check, item 9 below. You may apply both settings in the advisory phase (the example preset and patch do); they have no wait Job to affect until enforce,
because record-only creates none.

### People who clear changes: a limit

A tier 2 or tier 3 change is cleared by people from a group directory: the owner or outside group of the app. An install with no
Backstage names that directory in **one file** ([The group directory file](directory.md), OS-13, status Built, live check pending):
the `directory` values of the chart, or a ConfigMap you manage. Before moving to enforce:

1. Write the file: each group with its members as `user:<login>` (the login your OIDC issuer gives, step 2), and each app with its
   owner group. Use placeholder names only in anything you publish.
2. `helm upgrade` with `directory.groups` and `directory.apps` (or `directory.existingConfigMap`). The values file in
   `docs/examples/openshift/` leaves them empty, which is right for the advisory phase.
3. Run `clearance doctor directory --file directory.yaml --apps <the apps you protect>`: it names an app with no owner and an owner
   group with no members (a change nobody can clear). Fix each before enforce.
4. A change to the file takes effect without a restart and is recorded (`directory.load`, with the file's hash), so the chain shows
   which directory was in force when a change was cleared. An invalid edit is refused: the last good file stays in force and
   `/readyz` shows the `directory` error.

Break-glass (admins only) remains the path when the directory cannot be fixed in time. The advisory phase is unaffected.

## Break-glass

**Read** ([gate.md](gate/exceptions.md#break-glass), [cli.md](cli.md#writes)). An admin (`admins`, or a delegate naming one) opens a window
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
last-known-good setting decide what syncs ([install-argocd-plugin.md](install-argocd-plugin/settings.md#last-known-good-optional-off-by-default)).

## The support bundle

**Built, beta, on `main` and not yet in a release** (v0.75.0 does not have it). `clearance support-bundle` (N-11) writes one
`tar.gz` with the versions, the settings' names (never their values), the `doctor directory` check and the recent error
lines of a log you pipe in ([the CLI](cli.md#clearance-support-bundle-beta), [backup.md](backup.md#the-support-bundle)). It does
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
to lower on a small node (`CLEARANCE_CMP_MAX_RENDERS`, `CLEARANCE_CMP_RENDER_MAX_MEMORY`; [Render limits](install-argocd-plugin/settings.md#render-limits-and-the-filesystem-sandbox)).
Postgres is separate: your own, or CloudNativePG's default of 50m / 128Mi requests and a 512Mi limit, with 2Gi of storage.
These are the defaults and the chart's, not measurements: a measured run on a single-node cluster is an owed live check.

## Uninstall

**Not built as a tool.** A supported uninstall (N-13) does not exist yet. What follows is from the docs of each part, in the
order that keeps the cluster safe, and was not run:

1. If the admission policy is in Deny, remove each Application's protection first (delete `<prefix>protect`, which the agent
   reverses: report the removal, take the label off, put the original sources back), or objects without a stamp are refused
   ([install-argocd-plugin.md](install-argocd-plugin/operating.md#turning-it-off-again)). Set `gate.enforce: false` first if you can.
2. Remove the `clearance-cmp` container and its two volumes from the `ArgoCD` resource's `spec.repo`. An Application that still
   names the plugin shows a `ComparisonError`, never an ungated sync.
3. `helm uninstall clearance-argocd-agent -n clearance`. The chart installs the `ClearanceGrant` CRD with `helm.sh/resource-policy: keep`, so
   `helm uninstall` leaves it and every grant in place; remove it yourself when no grant is wanted (`oc delete crd clearancegrants.<group>`; `clearance product-domain names` prints the group), and any
   namespace label the agent set (its `protected-by` label says which are its).
4. `helm uninstall clearance -n clearance`. **The evidence chain is in Postgres and stays there**: drop the database only when
   you have exported what you must keep (`clearance packet`, [packet.md](packet.md)). With `cnpg.enabled` the chart's
   `Cluster` stays too, and is deleted by name ([chart.md](install/chart.md#removing-the-release-keeps-the-database)). The core's signing key and the web client's
   Secrets are yours to remove.
5. Remove the `ClusterLogForwarder`, the observe-k8s release and the `APIServer` audit profile if you set them.

## Known limits

- The wait Job's live run under `restricted-v2` is not checked yet, above.
- No admission backstop for cluster-scoped kinds, above.
- The collector's default noise rules are not yet neutral (OS-10).
- `oidc.audience` and the CLI's sign-in against a non-Dex issuer, above.

## Owed live checks

None of these has been run. Each is to be struck through, with the command and its output quoted, on a project-owned OpenShift
4.19 or later cluster with OpenShift GitOps 1.21 or later.

1. The core, api, web UI and agent pods are admitted under `restricted-v2` with `podSecurity.ids: platform`, and `helm test`
   verifies the chain.
2. The Route serves the web UI, and sign-in with the issuer works (the audience choice above), from the web UI and from the CLI.
3. The DNS egress rule: with `networkPolicy.dns.ports: [53]` names do not resolve; with `[53, 5353]` (the example) they do.
4. CloudNativePG from OperatorHub: the operator and the `Cluster` run under `restricted-v2`, and the NetworkPolicy lets the core
   and api reach it.
5. The `ArgoCD` patch rolls the repo-server with the sidecar under `restricted-v2`, and `doctor` has no `fail` (the repo-server
   service account's name included).
6. An opted-in Application is switched to the plugin and each sync is registered as `deploy.recorded` with the right tier for an
   `InferenceService`, a `DataScienceCluster`, a GPU operator `ClusterPolicy` and a `MachineConfig`.
7. What the Warn window actually shows, given that record-only issues no grant (the open question above).
8. The admission policy and the grant-expiry webhook render, apply and match on OpenShift's API server.
9. Moving to enforce in the stated order, and the wait Job with `podSecurity.ids: platform` and `CLEARANCE_POD_IDS=platform` under `restricted-v2`, with no SCC change (the Job is admitted, runs and exits on the decision).
10. The group directory file on OpenShift ([directory.md](directory.md)): in enforce, a tier-2 change is cleared by a member of the app's owner group named in the file, and a person in no group is refused (records quoted).
11. Break-glass open, close and the record, from the CLI.
12. The OS-8 forwarder path: its own list in [observe-k8s.md](observe-k8s/openshift.md#openshift-audit-through-the-cluster-log-forwarder-os-8).
13. The mirror and offline checks of [verify-images.md](verify-images.md#owed-live-checks).
14. The sizing table, measured on a single-node cluster.
15. A reader who has not seen Clearance follows this guide on a fresh cluster and reports every step they could not follow.
16. OpenShift GitOps installs the core from the Application of [Installing with Argo CD](install/argocd.md): its controller may create
    the chart's objects in `clearance` and its ClusterRoleBinding, and the Application is Healthy.
