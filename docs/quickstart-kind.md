---
summary: "A ten-minute script that builds a kind cluster with Argo CD, the Clearance core and the plugin, holds one Application's sync, then clears it."
brief: >-
  One script, hack/quickstart-kind.sh, creates a throwaway kind cluster and installs Argo CD, a Postgres, the
  Clearance core and the clearance-cmp plugin. It makes a stand-in OIDC issuer and signs one token for
  alice@example.test, so a laptop needs no real sign-in. It protects one Application, guestbook, which opts in
  with the plugin name and the prod environment. The plugin renders it, hashes the tree and registers it; a tree
  nobody has cleared in a protected environment holds for a person. You clear it as that person and the sync
  goes through. Running the script again resumes where it stopped, and the cleanup argument deletes the cluster.
  It needs kind, kubectl, helm 3.14 or later, openssl, curl, python3 and a container runtime with about 4 CPUs
  and 8 GiB of memory.
audience: [evaluate, operate]
depth: 2
component: install
---

# Quickstart: a protected Argo CD Application on kind

*Following along? Go back to [step 1](start/follow-along.md#step-1).*

<figure class="clr-diagram" markdown>
![The life of a change: describe, tier, hold or clear, apply, report, with a record at every step](visuals/life-of-a-change.svg)
<figcaption>The life of a change, which the quickstart walks: the plugin registers it, it holds, you clear it, and the sync goes through.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
A change is described when the plugin registers it. Clearance gives it a tier from 0 to 3. Tiers 0 and 1 whose checks hold are cleared by policy at once; tiers 2 and 3 hold until the people the tier asks for clear them. A cleared change is applied by Argo CD, its outcome is reported, and the core signs an attestation. Every step is a record in the evidence chain.
</details>
</figure>

About ten minutes, on a laptop, with nothing but containers: a throwaway [kind](https://kind.sigs.k8s.io/) cluster with
Argo CD, the Clearance core and the [`clearance-cmp` plugin](install-argocd-plugin.md). You protect one Argo CD
Application, watch the plugin hold its sync, clear the change as a person, and watch the sync go through.

One script does all of it, and one command removes it. Run it from a checkout of this repository (it reads files next to
it: `docs/examples/` and `tools/chart-install-test/`; the script alone is not enough):

```shell
git clone https://github.com/jfillman/clearance.git && cd clearance
hack/quickstart-kind.sh            # create the cluster and run every step; run it again and it picks up where it is
hack/quickstart-kind.sh cleanup    # delete the cluster and the scratch directory
```

The script is [`hack/quickstart-kind.sh`](https://github.com/jfillman/clearance/blob/main/hack/quickstart-kind.sh).
Read it first if you like: every step below is a few lines of it, and every `kubectl` and `helm` call in it names the
kind cluster's context (`kind-clearance-quickstart`), so it never reads or changes another context of yours. (kind itself makes its new cluster kubectl's *current* context; the
script notes the one you had and `cleanup` puts it back.) The keys and
values it generates go in `~/.local/state/clearance-quickstart-kind` (`$XDG_STATE_HOME` if set; mode 700), which
`cleanup` removes.

## What you need

- `kind`, `kubectl`, `helm` (3.14 or later), `openssl`, `curl` and `python3` on your `PATH`.
- A container runtime kind can use: Docker, or Podman (`export KIND_EXPERIMENTAL_PROVIDER=podman`). About 4 CPUs and
  8 GiB of memory for the runtime, and 5 GiB of disk for the images.
- On Podman 6, kind v0.33.0 or later. With kind v0.32.0 and Podman 6.x, `kind get clusters` fails with an error; it is fixed upstream in
  kind v0.33.0 ([kubernetes-sigs/kind#4203](https://github.com/kubernetes-sigs/kind/pull/4203)). Check with `kind version`.
- Internet access to `ghcr.io`, `quay.io`, `registry-1.docker.io`, `github.com`, `api.github.com` (to find the latest release; set `CLEARANCE_VERSION` to skip it) and
  `argoproj.github.io`.

It installs the **latest published release** of Clearance (the chart `oci://ghcr.io/jfillman/charts/clearance` and the
images `ghcr.io/jfillman/clearance-cmp` and `clearance-wait`). Pin another with `CLEARANCE_VERSION=v0.68.0`. The Argo
CD chart version is `ARGOCD_CHART` (default: one of the combinations CI tests, see
[the guide's prerequisites](install-argocd-plugin/sidecar.md#prerequisites)).

## What happens

1. **The cluster.** `kind create cluster --name clearance-quickstart`. The name is the only one the script ever
   deletes.
2. **A stand-in sign-in.** Changes that need a person are cleared by someone signed in at an OIDC issuer. A laptop has
   none, so the script makes a tiny one: a throwaway key pair and CA, and an nginx that serves the public key set over
   https inside the cluster. It signs one token for `alice@example.test` itself. This is a stand-in for your own issuer
   (Dex, Keycloak, Entra, Okta); only the `oidc.*` values below carry over to a real install.
3. **The core.** A plain Postgres (the chart can also create a CloudNativePG cluster) and `helm install clearance`
   with a small values file. Its first line, `productDomain: clearancehq.dev`, names the product domain, which every
   Clearance chart requires (it refuses to render without one; [product-domain.md](product-domain.md)). The rest: the repo-server's service account may register changes (`verifiers`), the PreSync wait
   Job may read them (a provider with no kinds), `alice@example.test` owns the app (`directory`), and the default-deny
   network policy lets in only the repo-server and the wait Job.
4. **Argo CD and the plugin.** The official `argo-cd` chart with
   [`docs/examples/argo-cd-repo-server-values.yaml`](examples/argo-cd-repo-server-values.yaml) as it is, its
   placeholders filled in. It names the same domain for the sidecar (`CLEARANCE_PRODUCT_DOMAIN: clearancehq.dev`,
   `CLEARANCE_DOMAIN_STEP: "3"`, a new install's step). The script then runs `clearance-cmp doctor` in the sidecar; it ends `0 fail`, and warns
   about the two things a laptop does not have: `https` to the core and a private network namespace for render steps
   (see [the guide](install-argocd-plugin/doctor.md#run-doctor-first)).
5. **One protected Application.** `guestbook`, from Argo CD's public example repository, opts in with
   `spec.source.plugin.name: clearance` and says it is the `prod` environment. Nothing else about it changes.
6. **Held.** The plugin renders the Application, hashes the tree and registers it with the core. A tree nobody has
   cleared in a protected environment holds for a person: Argo CD's operation says
   `waiting for completion of hook batch/Job/clearance-awaiting-approval-<10 hex>` (the hash is of the Application's
   app, environment and cluster, so each Application in a namespace has its own wait Job), the Application stays `OutOfSync` and
   `Missing`, and **no workload exists** in its namespace.
7. **Cleared.** `alice@example.test` approves the change (`POST /v1/clearances/<id>/clear`, with her token). Two to
   four minutes later the Application becomes `Synced` and `Healthy`. The Deployment carries the plugin's stamp (the `rendered` and
   `tree` annotations). The delay is the quickstart's own: a held change has two wait Jobs, one after the other, which give the Argo
   CD agent time to report the grant, and the quickstart installs no agent. With 0.81.0 each waits two minutes, and later releases need
   about two and a half in all ([the second wait Job](gate/second-wait-job.md)). With the agent they end when it reports the grant.
8. **Evidence.** `helm test clearance` verifies the evidence chain from its first record.

In a real install the person clears with the [CLI](cli.md) (`clearance changes clear <id>`) or the web UI, signed in
at your issuer; the script calls the API directly because it has no browser.

## Look around

While it runs, or after it ends (the cluster stays up until you clean up):

```shell
kubectl --context kind-clearance-quickstart -n argocd get applications
kubectl --context kind-clearance-quickstart -n argocd logs deploy/argocd-repo-server -c clearance-cmp --tail=5
kubectl --context kind-clearance-quickstart -n quickstart-guestbook get deploy,svc,job
```

Run the script again and it finds the Application already cleared and synced, and stops. The same tree is the same
change, and that change is cleared. `hack/quickstart-kind.sh cleanup` and a new run show the hold again.

## Limits of the quickstart

- The stand-in issuer, the plain-http core URL and the missing network-namespace sandbox are conveniences of a
  laptop. For anything else follow [Installing Clearance](install.md) and [Installing the Argo CD plugin](install-argocd-plugin.md),
  which have the https, hardening and upgrade steps.
- The plugin does not stop a sync by itself; the admission policy and the Argo CD agent do
  ([the guide](install-argocd-plugin.md)). The quickstart installs the plugin only.
- It renders a public example repository over the internet; a failed `git` fetch from `github.com` shows as
  `CMP-DEP-*` or `CMP-RENDER-FETCH` ([error codes](install-argocd-plugin/troubleshooting.md#error-codes)).

## If it fails

The script stops at the first failure, says which step, and leaves the cluster for you to look at. Run it again
after fixing the cause, or `hack/quickstart-kind.sh cleanup` and start over. `kind get clusters` fails on Podman 6 with
kind v0.32.0 (its template syntax changed); the script does not use it, and kind v0.33.0 or later fixes it.

Common causes: the container runtime has too little memory (Argo CD's repo-server pod stays `Pending` or restarts);
an image pull is rate limited (rerun); `github.com` is not reachable from the cluster. A refused or failed render shows
its stable code in the Application's `ComparisonError`: look it up in the
[error codes table](install-argocd-plugin/troubleshooting.md#error-codes).
