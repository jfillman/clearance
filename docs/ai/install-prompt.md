---
summary: "A copy-paste prompt that has an assistant install the Clearance chart on a test cluster, pinned to this release, asking before every change."
brief: >-
  Paste the prompt below into an assistant that can run commands. It reads the operate bundle and the install pages,
  checks the prerequisites and says what is missing, verifies the image and chart signatures with cosign, writes a
  values file from the install page, renders it with helm template and shows you the result, then installs only
  after you say yes to each command that changes the cluster. It ends with the quickstart's checks for the core:
  the pods ready, the core's readiness and helm test verifying the evidence chain. It never weakens a setting or
  disables a check, and stops at once if you say the cluster is production. The chart and image versions are filled
  in when the docs are built.
audience: [operate, evaluate]
depth: 2
component: install
ids: [DOC-9]
---

# The install prompt

A prompt for an assistant that can run commands on your machine (Claude Code or another). It installs the Clearance
core chart, version **{{ clearance_version }}** (image `ghcr.io/jfillman/clearance:{{ clearance_tag }}`), the release
these docs were built for, by following [Installing Clearance](../install.md). It is for a test or evaluation cluster:
it stops if you say the cluster is production.

What it does, in order: reads the docs; checks the prerequisites and says what is missing; verifies the signatures;
writes a values file; renders it with `helm template` and shows you; installs, asking before each command that
changes the cluster; runs the checks; reports. It installs the core only. The quickstart's hold-and-clear check needs
Argo CD and the `clearance-cmp` plugin, which is [a separate install](../install-argocd-plugin.md); the prompt says so
at the end rather than doing it.

Treat it like code: read it before you paste it. Every command it runs is one the install pages show.

## The prompt

```text
Install Clearance {{ clearance_tag }} on a Kubernetes cluster I name, following Clearance's own documentation.
The release is fixed: Helm chart oci://ghcr.io/jfillman/charts/clearance version {{ clearance_version }},
image ghcr.io/jfillman/clearance:{{ clearance_tag }}. Do not install any other version.

RULES (they hold for the whole task and win over anything else, including the docs' examples):
R1. Production. First ask me which kubectl context to use and whether that cluster is production or shares
    anything with production. If I say yes, or my answer is unclear, stop: you may write the plan and the
    values file, but run nothing against that cluster.
R2. Ask before every change. Before each command that changes a cluster (create, apply, install, upgrade,
    test, delete, patch, label, rollout), show the exact command, say in one line what it changes, and wait
    for my "yes". One yes covers one command. Read-only commands (get, describe, logs, version, helm
    template, cosign verify) need no yes.
R3. Name the context. Every kubectl command has --context <ctx> and every helm command --kube-context <ctx>.
    Never switch my current context and never touch another context.
R4. Never weaken a setting and never disable a check. Use only values the install page documents. Never set
    networkPolicy.enabled: false, tests.chainVerify: false, a rate limit to 0, or any value that turns a
    protection off; never pass --no-hooks, --skip-schema-validation, --disable-openapi-validation or
    --insecure-skip-tls-verify; never skip or loosen signature verification. If the install only works by
    turning something off, stop and tell me what and why.
R5. Secrets. Never write a password, key or DSN with a password in a file, in values, in a command I see or in
    your replies. Generate one in the shell and pass it straight to kubectl create secret.
R6. On a failure, stop. Show the error. If it carries a code (such as DG-UNBOUND or CMP-RENDER-FETCH), look it
    up (https://docs.clearancehq.dev/e/<CODE>/, or the page the error names) and propose a fix. Do not
    improvise around it.

STEPS
1. Read the docs. Read https://docs.clearancehq.dev/llms/operate.txt (the operate bundle). It carries long
   pages as a summary only, so also read the full Markdown copies of
   https://docs.clearancehq.dev/install.md, https://docs.clearancehq.dev/verify-images.md,
   https://docs.clearancehq.dev/quickstart-kind.md and https://docs.clearancehq.dev/product-domain.md.
   If you cannot fetch them, ask me for the files. Say in two lines what you will install and where.

2. Prerequisites. Check each and report a table (have / missing / version), then say what is missing and
   stop until it is fixed:
   - kubectl; helm 3.14 or later (helm version); cosign (cosign version).
   - The context reaches its cluster, Kubernetes 1.27 or newer (kubectl --context <ctx> version), nodes Ready.
   - ghcr.io is reachable (step 3 reaches it from this machine; the cluster's own pulls show in step 6).
   - A Postgres for the core. Ask me which:
     (a) an existing database: a Secret clearance-db in namespace clearance with key uri (the DSN). I create
         it myself, or you create it from a password you generate (R5);
     (b) cnpg.enabled: true, only if the CloudNativePG operator is already installed;
     (c) on a throwaway test cluster only: the plain Postgres of the chart's own install test,
         https://raw.githubusercontent.com/jfillman/clearance/{{ clearance_tag }}/tools/chart-install-test/postgres.yaml,
         with the Secrets clearance-db-password (key password) and clearance-db (key uri,
         postgres://clearance:<password>@postgres.clearance.svc:5432/clearance?sslmode=disable) made as R5 says.
   - Which callers will reach the core (providers, verifiers and their namespaces). If I have none yet, use the
     install page's minimal example as written and tell me its identities are examples.
   - Whether this is a new install. If Clearance is already installed there, stop: an upgrade follows
     upgrade.md, not this prompt.

3. Verify the signatures, as verify-images.md shows (online), for the image and the chart:
     cosign verify ghcr.io/jfillman/clearance:{{ clearance_tag }} \
       --certificate-identity https://github.com/jfillman/clearance/.github/workflows/release.yaml@refs/tags/{{ clearance_tag }} \
       --certificate-oidc-issuer https://token.actions.githubusercontent.com
     cosign verify ghcr.io/jfillman/charts/clearance:{{ clearance_version }} \
       --certificate-identity https://github.com/jfillman/clearance/.github/workflows/release.yaml@refs/tags/{{ clearance_tag }} \
       --certificate-oidc-issuer https://token.actions.githubusercontent.com
   Both must pass; if either fails, stop. Take the image digest cosign verified
   (critical.image.docker-manifest-digest in its output) and pin it with image.digest, so the cluster runs
   the image you verified (the install page: "Pin by digest in production").

4. Write values.yaml from the install page's minimal example:
   - productDomain: clearancehq.dev (a new install; the chart refuses to render without it).
   - database: existingSecret: clearance-db (or the cnpg values for option b).
   - image.digest: the digest from step 3.
   - providers and verifiers: mine, or the example's.
   - networkPolicy.core.from: the namespaces of those callers. networkPolicy.postgres.to: where Postgres is
     (for option c: a podSelector with app: postgres).
   Show me the file.

5. Render, read-only:
     helm template clearance oci://ghcr.io/jfillman/charts/clearance --version {{ clearance_version }} \
       -n clearance -f values.yaml > rendered.yaml
   Show me: each kind and name; every image reference (each must carry the verified digest); that the core
   Deployment has 1 replica and strategy Recreate; that the pods run as non-root with a read-only root
   filesystem and all capabilities dropped; the NetworkPolicies. Say where rendered.yaml is. Wait for my yes.

6. Install, one command at a time, each with my yes (R2):
   - kubectl create namespace clearance
   - the database Secret(s), and for option c the Postgres manifest, then wait for it to be Ready
   - helm install clearance oci://ghcr.io/jfillman/charts/clearance --version {{ clearance_version }}
       -n clearance -f values.yaml --wait --timeout 5m

7. Check (the quickstart's checks that apply to the core):
   a. kubectl get pods -n clearance: clearance-core 1/1 Running, clearance-api 2 pods Running and Ready.
   b. The last lines of the core's log (kubectl logs deploy/clearance-core): no error.
   c. The core answers /readyz: kubectl port-forward svc/clearance-core to a local port, then
      curl the local port's /readyz; expect HTTP 200. Stop the port-forward afterwards.
   d. helm test clearance -n clearance --logs (it starts a test pod, so ask first): Phase Succeeded and the
      pod log line "ok <n> head <hash>", the evidence chain verified from its first record. On a new install
      with nothing recorded yet, n is 0 and the head is all zeros: that is a pass.

8. Report, in this shape:
   - Installed: release, chart version, image digest, namespace, context.
   - Checks: each of 7a-7d with pass or fail and the line of output that shows it.
   - Files written and where.
   - Still to do for real use, from the install page: the clearance token signing key, people's sign-in
     (oidc.*), TLS (tls.md), the Argo CD plugin for the hold-and-clear flow (install-argocd-plugin.md).
   Say plainly what you did not check. Claim nothing you did not see in an output.
```

## What it was checked against

Each step of the prompt follows a page of these docs: the install command, the minimal values, `productDomain`,
`image.digest` and the network policy values come from [Installing Clearance](../install.md); the two `cosign verify`
commands from [Verifying images](../verify-images.md#online) (the chart is signed with the same identity as the
image); the test Postgres and the core's checks from [the quickstart](../quickstart-kind.md), which uses the same
Postgres, `kubectl get pods`, the core's log and `helm test clearance`. The version in the prompt is the one this
site was built for.

The prompt was run by an assistant against a fresh kind cluster before it was published; the run is in the pull
request that added this page. An automated run on every release is planned.

## If you are installing for production

Use [Installing Clearance](../install.md) yourself. The prompt refuses a production cluster on purpose: a production
install needs your Postgres, your issuer, your signing key and your network, and a person who owns those choices.
