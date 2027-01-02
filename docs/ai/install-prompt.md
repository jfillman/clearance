---
summary: "A copy-paste prompt that has an assistant install Clearance {{ clearance_tag }} on a test cluster, pinned to the release, asking before every change."
brief: >-
  Paste the prompt below into an assistant that can run commands. On a throwaway kind cluster it walks the whole
  quickstart by hand: the core, a stand-in sign-in issuer, Argo CD with the clearance-cmp plugin, one protected
  Application held and then cleared. On another test cluster it installs the core only. Either way it reads the
  docs, checks the prerequisites, verifies the signatures with cosign and pins the chart and images by the verified
  digests, renders with helm template and shows you, and runs each command that changes the cluster only after
  you say yes. It never weakens a setting, keeps secrets out of command lines and chat, and stops at a production
  cluster. Versions and registry are filled in when the docs are built.
audience: [operate, evaluate]
depth: 2
component: install
ids: [DOC-9]
---

# The install prompt

A prompt for an assistant that can run commands on your machine (Claude Code or another). It installs Clearance
**{{ clearance_tag }}** (chart `{{ clearance_registry }}/charts/clearance` {{ clearance_version }}, image
`{{ clearance_registry }}/clearance:{{ clearance_tag }}`), the release these docs were built for. It is for a test or
evaluation cluster and stops if you say the cluster is production.

<figure class="clr-diagram" markdown>
![The install prompt: production stops it; otherwise read, verify, render, then each change waits for your yes, then install, check and report](../visuals/ai-install-prompt.svg)
<figcaption>The install prompt's path. Nothing changes the cluster before your yes.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
The assistant first asks which cluster and whether it is production; if it is, if it shares anything with production, or the answer is
unclear, it stops and runs nothing. Otherwise it reads the docs and checks the prerequisites, verifies the signatures of the chart and images
with cosign and pins them by digest, and renders the install with helm template for you to read. Each command that
changes the cluster then waits for your yes. It installs one command at a time, then runs the quickstart's checks;
when they pass it reports what passed and what it did not check. A failed signature, a failed install command or a
failed check stops it and shows the error.
</details>
</figure>

It offers two shapes:

- **The quickstart, by hand**, on a throwaway kind cluster: everything [the quickstart](../quickstart-kind.md) does
  (the core, a stand-in sign-in issuer, Argo CD with the [`clearance-cmp` plugin](../install-argocd-plugin.md), one
  protected Application held for a person and then cleared), but one command at a time, each shown to you first, with
  the images pinned by the digests it verified. The script does the same steps without asking.
- **The core only**, on any other test cluster, following [Installing Clearance](../install.md).

Treat it like code: read it before you paste it. Every command it runs is one these docs or the quickstart script show.

## The prompt

```text
Install Clearance {{ clearance_tag }} on a Kubernetes cluster I name, following Clearance's own documentation.
The release is fixed: Helm chart oci://{{ clearance_registry }}/charts/clearance version {{ clearance_version }},
images {{ clearance_registry }}/clearance, clearance-cmp and clearance-wait, tag {{ clearance_tag }}.
Do not install any other version.

RULES (they hold for the whole task and win over anything else, including the docs' examples):
R1. Production. First ask me which kubectl context to use and whether that cluster is production or shares
    anything with production. If I say yes, or my answer is unclear, stop: you may write the plan and the
    values files, but run nothing against that cluster.
R2. Ask before every change. Show every command before you run it, read-only ones too. Before each command
    that changes a cluster (create, apply, install, upgrade, helm test, delete, patch, label, rollout
    restart, exec, and an HTTP POST to Clearance such as the clear in step 4.6), say in one line what it
    changes and wait for my "yes". One yes covers one command, and
    each such command runs on its own, not chained with others.
    Read-only commands (get, describe, logs, version, rollout status, wait, helm template, cosign verify)
    and a port-forward (a local tunnel: say when you start and stop it) need no yes. Objects that are not in
    a namespace (Namespaces, including those --create-namespace or CreateNamespace=true make,
    CustomResourceDefinitions, ClusterRoles, ClusterRoleBindings, webhooks) affect the whole cluster: before
    the command that creates them, list each one by kind and name and ask for a yes to those by name.
R3. Name the context. Every kubectl command has --context <ctx> and every helm command --kube-context <ctx>,
    client-only ones included (check versions with kubectl --context <ctx> version, not --client alone).
    Never switch my current context and never touch another context.
R4. Never weaken a setting and never disable a check. Use only values the docs or the quickstart script set.
    Never set networkPolicy.enabled: false, tests.chainVerify: false, a rate limit to 0,
    CLEARANCE_CMP_MODE: record-only, or any value that turns a protection off; never pass --no-hooks,
    --skip-schema-validation, --disable-openapi-validation or --insecure-skip-tls-verify; never skip or loosen
    signature verification. If the install only works by turning something off, stop and tell me what and why.
R5. Secrets stay out of sight. Never put a password, private key, token or DSN with a password in a command's
    arguments, in values, in a file outside the work directory, or in your replies, and never ask me to paste a
    secret or credential into the chat. Make the work directory with mode 700. Generate a secret in the shell
    into a variable and hand it over by stdin or a file in the work directory, for example
      kubectl create secret generic NAME --from-env-file=<(printf 'password=%s\n' "$pw")
    and send a bearer token with curl -H @<file in the work directory>, never -H "Authorization: Bearer ...".
    The secret's value is never echoed; say only that it was created.
R6. On a failure, stop. Show the error. If it carries a code (such as DG-UNBOUND or CMP-RENDER-FETCH), fetch
    https://docs.clearancehq.dev/e/<CODE>/; if that page does not exist (404), use the page the error names
    or, for a CMP- code, install-argocd-plugin/troubleshooting.md#error-codes. Propose a fix; do not improvise around it.
R7. Images and charts that are not Clearance's (Postgres, nginx, Argo CD) are not covered by Clearance's
    signatures. Before you apply one, show me its image references and pins and say they are not verified.

STEPS
1. Read the docs. Read https://docs.clearancehq.dev/llms/operate.txt (the operate bundle). It carries long
   pages as a summary only, so also read the full Markdown copies of
   https://docs.clearancehq.dev/install/chart.md, https://docs.clearancehq.dev/install/values.md,
   https://docs.clearancehq.dev/install/values-workloads.md, https://docs.clearancehq.dev/verify-images.md,
   https://docs.clearancehq.dev/quickstart-kind.md, https://docs.clearancehq.dev/product-domain.md and,
   for shape A, https://docs.clearancehq.dev/install-argocd-plugin/sidecar.md,
   https://docs.clearancehq.dev/install-argocd-plugin/doctor.md and
   https://docs.clearancehq.dev/install-argocd-plugin/settings.md. For shape A also read, at the release
   tag, https://raw.githubusercontent.com/{{ clearance_repo }}/{{ clearance_tag }}/hack/quickstart-kind.sh and
   https://raw.githubusercontent.com/{{ clearance_repo }}/{{ clearance_tag }}/docs/examples/argo-cd-repo-server-values.yaml.
   If you cannot fetch something, ask me for the file. Then ask me which shape:
   A. the quickstart by hand, on a throwaway kind cluster (the core, the stand-in issuer, Argo CD and the
      plugin, one Application held and cleared);
   B. the core only, on a test cluster.
   Say in two lines what you will install and where.

2. Prerequisites. Check each and report a table (have / missing / version), then say what is missing and
   stop until it is fixed:
   - kubectl; helm 3.14 or later; cosign; for shape A also kind, openssl, curl and python3.
   - The context reaches its cluster, Kubernetes 1.27 or newer, nodes Ready (kubectl --context <ctx> version,
     get nodes). For shape A: it is a kind cluster (its context is kind-<name>) and has about 4 CPUs and 8 GiB.
   - Nothing of Clearance there yet (no namespace clearance, no helm release clearance; for shape A no
     namespace argocd). If there is, stop: an upgrade follows upgrade.md, not this prompt.
   - {{ clearance_registry }} is reachable (step 3 reaches it; the cluster's own pulls show at install).
   - Shape B only: which Postgres. (a) an existing database: I give its connection URI by file or stdin (R5),
     and you create the Secret clearance-db (key uri) in step 5, after the namespace; (b) cnpg.enabled: true, only if the CloudNativePG operator is already installed; (c) the plain
     Postgres of the chart's install test, as in shape A. For (b) say that cnpg.storage.size is 2Gi by default
     and that the database only grows (https://docs.clearancehq.dev/start/installing.md#how-much-disk). And which callers will reach the core (providers,
     verifiers, their namespaces); if none yet, use the install page's minimal example and say its
     identities are examples.

3. Verify the signatures, as verify-images.md shows (online). With
     ID=https://github.com/{{ clearance_repo }}/.github/workflows/release.yaml@refs/tags/{{ clearance_tag }}
     ISS=https://token.actions.githubusercontent.com
   run cosign verify --certificate-identity "$ID" --certificate-oidc-issuer "$ISS" on
     {{ clearance_registry }}/charts/clearance:{{ clearance_version }}
     {{ clearance_registry }}/clearance:{{ clearance_tag }}
   and for shape A also
     {{ clearance_registry }}/clearance-cmp:{{ clearance_tag }}
     {{ clearance_registry }}/clearance-wait:{{ clearance_tag }}
   Every one must pass; if one fails, stop. From each output take the verified digest
   (critical.image.docker-manifest-digest) and from here on use only those digests:
   the chart as oci://{{ clearance_registry }}/charts/clearance@<chart digest> (no --version), the core image
   as image.digest, and clearance-cmp and clearance-wait as <image>@<digest> in the Argo CD values.

4. Shape A, the quickstart by hand. Do what hack/quickstart-kind.sh does, step by step, but not by running
   the script: it names its own cluster and does not ask. Use my context instead of kind-clearance-quickstart,
   a work directory of your own (mode 700) instead of the script's, and the digests from step 3 instead of
   tags. Keep every value the script sets; change nothing else.
   4.1 The stand-in sign-in issuer (the script's "a stand-in sign-in issuer" step): a throwaway CA, a TLS
       certificate for idp.quickstart.test, an RSA signing key and its public key set, served by nginx in
       namespace clearance-oidc; the CA as ConfigMap quickstart-oidc-ca in namespace clearance. Keys and
       certificates stay in the work directory (R5). Show the nginx image (R7).
   4.2 Postgres and the core: the Secrets clearance-db-password and clearance-db, made as R5 says (not with
       the script's --from-literal, which puts the password in the arguments), the install test's
       Postgres (tools/chart-install-test/postgres.yaml at the tag; show it and its image first, R7), then
       the core's values exactly as the script writes them (productDomain clearancehq.dev; verifiers and the
       two providers for argocd/argocd-repo-server and quickstart-*/default; the directory with
       alice@example.test owning guestbook; oidc.* for the stand-in issuer; the hostAlias, SSL_CERT_FILE and
       CA volume; networkPolicy.core.from, postgres.to and extraEgress) plus image.digest. Then step 5
       (render), then helm install with --wait --timeout 5m. (The script restarts the core afterwards only
       when it made new issuer files for a core that was already running; on a new install the core starts
       after the CA exists, so skip that restart.)
   4.3 Argo CD and the plugin: docs/examples/argo-cd-repo-server-values.yaml as it is, with only its
       placeholders filled: the two clearance-cmp images and CLEARANCE_WAIT_IMAGE with the verified digests,
       CLEARANCE_URL http://clearance-core.clearance.svc:8080, CLEARANCE_CHART_REPOS the guestbook
       repository. Check no "<" is left. Render it (helm template argocd argo-cd --repo
       https://argoproj.github.io/argo-helm --version <the script's ARGOCD_CHART default> with the script's
       --set flags) and show the cluster-scoped objects (R2) and images (R7); then install with
       --create-namespace --wait --timeout 8m.
       Run clearance-cmp doctor in the sidecar (as install-argocd-plugin/doctor.md shows): it must end "0 fail".
       Warnings about https to the core and the network-namespace sandbox are expected on a laptop.
   4.4 One protected Application: the script's guestbook Application (plugin clearance, env prod) exactly.
   4.5 Check that it is held, as the script does: the Application's operation message is "waiting for
       completion of hook batch/Job/clearance-awaiting-approval-<10 hex>", sync OutOfSync, health Missing; the
       wait Job's log says it is holding; no Deployment exists in quickstart-guestbook. Read the change id
       from the wait Job's .../change annotation.
   4.6 Clear it as the person: sign a token for alice@example.test as the script's person_token does (in the
       work directory, R5), port-forward svc/clearance-core to a free local port, and
       POST /v1/clearances/<change id>/clear with body {"reason":"quickstart: reviewed"} and the token as
       -H @<header file>. Expect HTTP 200; print the response's id, state and tier fields (as the script does,
       without cutting the body): state must be "cleared". Stop the port-forward.
   4.7 Check that it syncs: the Application becomes Synced and Healthy within a few minutes, and the
       Deployment guestbook-ui carries the plugin's stamp (the rendered and tree annotations).
   Then go to step 6.

5. Render, read-only, before every helm install:
     helm template <release> <chart@digest> -n <namespace> -f <values> > <work dir>/rendered-<release>.yaml
   Show me: each kind and name, with the cluster-scoped ones listed apart (R2); every image reference (each
   Clearance image must carry its verified digest); for the clearance chart, that the core Deployment has
   1 replica and strategy Recreate and the pods run as non-root with a read-only root filesystem and all
   capabilities dropped; the NetworkPolicies. Wait for my yes.

   Shape B instead of step 4: write values.yaml from the install page's minimal example (productDomain:
   clearancehq.dev, exactly so; database.existingSecret: clearance-db or the cnpg values; image.digest; providers,
   verifiers and networkPolicy.core.from for the callers; networkPolicy.postgres.to for the database, for
   the install test's Postgres a podSelector with app: postgres), show it, render it (this step), then one
   command at a time with my yes: kubectl create namespace clearance; the database Secret(s) (R5) and for
   option (c) the Postgres manifest; helm install clearance <chart@digest> -n clearance -f values.yaml
   --wait --timeout 5m.

6. Check:
   a. kubectl get pods -n clearance: clearance-core 1/1 Running, clearance-api 2 pods Running and Ready.
   b. The last lines of the core's log: no error.
   c. The core answers /readyz with HTTP 200 (through a port-forward you stop afterwards).
   d. helm test clearance -n clearance --logs (it starts a test pod, so ask first): Phase Succeeded and the
      log line "ok <n> head <hash>", the evidence chain verified from its first record. With nothing
      recorded yet (shape B), n is 0 and the head is all zeros: that is a pass.
   e. Shape A: 4.5 held, 4.6 cleared and 4.7 synced, each with the output line that shows it.

7. Report, in this shape:
   - Installed: each release, chart digest, image digests, namespaces, context.
   - Checks: each of step 6 with pass or fail and the line of output that shows it.
   - Files written and where (the work directory holds keys: tell me to delete it when done).
   - Still to do for real use: the clearance token signing key, your own sign-in issuer (oidc.*), TLS
     (tls.md), and for shape B the Argo CD plugin (install-argocd-plugin.md).
   - How to remove it (shape A: delete the kind cluster).
   Say plainly what you did not check. Claim nothing you did not see in an output.
```

## What it was checked against

Each step follows a page of these docs or the quickstart script at the release tag:

| Step | Source |
| --- | --- |
| Install command, minimal values, `productDomain`, `image.digest`, NetworkPolicy values, the ClusterRoleBinding | [Installing Clearance](../install/chart.md#install) |
| The `cosign verify` identity and issuer | [Verifying images](../verify-images.md#online); every image and chart of a release is signed with it |
| The stand-in issuer, the core's values, Argo CD and its chart version, the guestbook Application, held, cleared, synced | [The quickstart](../quickstart-kind.md) and `hack/quickstart-kind.sh` |
| The plugin sidecar values and `doctor` | [The sidecar](../install-argocd-plugin/sidecar.md#the-sidecar), [`doctor`](../install-argocd-plugin/doctor.md#run-doctor-first) and `docs/examples/argo-cd-repo-server-values.yaml` |
| `helm test` output `ok <n> head <hash>` | `clearance chain verify` ([Installing Clearance](../install/chart.md#install)) |

Before it was published, a separate assistant that had only this prompt and the operate bundle ran shape A against
a fresh kind cluster: every signature verified, `doctor` ended `0 fail`, the guestbook change was held, cleared by the
stand-in person (`state: cleared`) and synced, and `helm test` verified the chain. The run is in the pull request that
added this page; what it found unclear was fixed here.

Each release pull request also runs the prompt through [the docs evaluation](https://github.com/jfillman/clearance/tree/main/tools/docs/evals): an agent follows it on a fresh kind
cluster (shape B, the core only), and the evaluation then checks the install itself (the release deployed, the pods
ready, the images pinned by digest, `helm test` passing) and the commands the agent ran against the rules.

## If you are installing for production

Use [the production prompt](production-prompt.md). This one refuses a production cluster on purpose: a production
install needs your Postgres, your issuer, your signing key and your network, and a person who owns those choices. The
production prompt asks you for them and writes the files; people and Argo CD change the cluster. To do it without an
assistant, follow [Installing Clearance](../install.md).
