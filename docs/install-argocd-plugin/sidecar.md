---
summary: "Prerequisites for the clearance-cmp Argo CD plugin, and adding its sidecar to the repo-server."
brief: >-
  The plugin runs as a sidecar of argocd-repo-server. This page lists what it needs (Argo CD 3.4 to 3.6 among it),
  shows the sidecar for the official argo-cd Helm chart, OpenShift GitOps, the Argo CD Operator and plain
  manifests, and covers the optional network namespace and running more than one repo-server. The preflight to run
  before any Application names the plugin, clearance-cmp doctor, has a page of its own.
audience: [operate]
depth: 3
component: gate
---

# Installing the Argo CD plugin: prerequisites and the sidecar

*Following along? Go back to [step 2](../start/follow-along.md#step-2).*


The deployment gate's Argo CD half is a [Config Management Plugin](https://argo-cd.readthedocs.io/en/stable/operator-manual/config-management-plugins/)
that runs as a **sidecar of the `argocd-repo-server` pod**. For an Application that names it, the plugin renders the
manifests, hashes the tree, asks the Clearance core whether that tree is cleared, and stamps the objects it emits (or
holds the sync for people, or refuses). This page installs it on any Argo CD: the official `argo-cd` Helm chart or
plain manifests. Nothing here depends on a particular platform.

What the plugin is and how it decides is in [gate.md](../gate/plugin.md#the-argo-cd-plugin-and-the-presync-wait-g-argo-4-and-g-argo-5-built);
this page is the install, the settings, the checks and the failure modes.

**What it gives you, and the guardrails on it.**

- **Every failure says what kind it is.** The plugin's part of a `ComparisonError` (what follows Argo CD's own
  `rpc error: ... plugin sidecar failed` prefix) starts with one short line that begins with a stable
  `clearance-cmp: <code>:` and is never preceded by a warning; warnings and the run's summary come after it. The code is one of `CMP-FAULT-*` (the plugin failed), `CMP-DEP-*` (git or the chart host is unavailable), `CMP-RENDER-*` (the
  Application's inputs do not render) or `CMP-REFUSED-*` (Clearance said no). A refusal of a change links to it on the
  next line (`hold: <url>`). The codes never change meaning: alert and search on them ([Error codes](troubleshooting.md#error-codes)).
- **Last-known-good, off by default** (`CLEARANCE_CMP_LAST_KNOWN_GOOD=on`). A plugin fault or an unreachable chart host,
  for an Application whose gitops revision, chart and parameters are exactly those of a render already cleared, serves
  that render again instead of turning the app Unknown. It never answers a render error or a refusal, never a new
  revision, a moved tag or a changed parameter, and never without the core confirming the same change (or the outage
  policy allowing it). Every serve is logged and counted ([Last-known-good](settings.md#last-known-good-optional-off-by-default)).
- **No setting is required without a safe default or a preflight that names it.** A test pins the three settings
  with no default (`CLEARANCE_URL`, `CLEARANCE_CHART_REPOS`, `CLEARANCE_WAIT_IMAGE`); `doctor` names each one unset.
  An upgrade that would add a fourth fails CI ([Every setting](settings.md#every-setting)).
- **Metrics and alerts, off by default** (`CLEARANCE_CMP_METRICS_DIR`, `CLEARANCE_CMP_METRICS_ADDR`). Every run counted
  by outcome, by error class and stable code, by duration and by the result of its calls to the core, served as
  Prometheus text by a small container beside the sidecar. Labels are a closed set (the plugin's version, the class, the
  code): no token, URL, Application or message is ever recorded. An example PrometheusRule alerts on the plugin's fault
  rate, its render error rate, an unreachable core and the p95 latency, and the same series gate a canary release
  ([Metrics and alerts](operating.md#metrics-and-alerts-optional-off-by-default)).

**The plugin alone does not stop a sync.** It renders, stamps and registers; a refusal shows as a `ComparisonError`
and a held change as a wait, but [some syncs do not wait](../gate/second-wait-job.md#what-still-does-not-wait) and a cleared render can be
followed by a push. What refuses an object that no cleared grant lists is the admission policy and the Argo CD agent
([gate.md](../gate/argo-design.md#g-argo-2-the-grant-and-the-admission-policy-built)). Install the plugin first, watch it, then
turn enforcement on.

**Installing the admission policy.** The agent chart installs it: set `admission.enabled: true` and
`argocd.applicationControllerServiceAccount` (`<namespace>/<name>` of Argo CD's application controller, for example
`openshift-gitops/openshift-gitops-argocd-application-controller` on OpenShift GitOps). It renders in Warn; `gate.enforce:
true` makes it Deny once the grant-expiry webhook enforces ([gate.md](../gate/argo-design.md#g-argo-2-the-grant-and-the-admission-policy-built)).
No separate installer step renders the policy. In Warn, a change to the application's own Namespace goes live before its approval, because
Argo CD applies the Namespace before the wait Job; Deny refuses it until the change is cleared.

**Server-side diff.** Argo CD can compare an application with a dry run of a server-side apply. It does so when the controller's setting
or the annotation `argocd.argoproj.io/compare-options: ServerSideDiff=true` asks for it, and from Argo CD 3.6 also for every application
with the sync option `ServerSideApply=true`. With `gate.enforce: true` that works from the agent chart 0.81.0. Before that version the
policy refuses the dry run while a change is held, or after it was denied: the application is `Unknown`, no sync starts and no wait Job
comes. Nothing gets through. With an older chart, turn server-side diff off for the application:

```yaml
metadata:
  annotations:
    argocd.argoproj.io/compare-options: ServerSideDiff=false
```

- **A protected namespace with no active grant** refuses the dry run on every version, so an application there can still be `Unknown`.
- **An application with `ServerSideApply=true` has no `last-applied-configuration`**, so the agent cannot compare the content of its live
  objects with the stamp ([the exception scan](../gate/argo-agent.md)). It still checks each stamp against the grant.

**Wait for the agent's report before the next change.** After you label a namespace as protected, wait until the agent has
reported the version that runs before you push the next change. It takes up to 3 minutes.
`GET /v1/clearances/<change id>` then shows `outcome.applied: true`, and the agent's log says `outcome posted` with the
application's name. In the same way, let a sync end before you push the next change. A new change that comes earlier can end the
clearance of the version that runs, and the namespace then has no active grant. Argo CD's writes there are all refused with
`no params found for policy binding`. Approve the waiting change, or push a new commit and have it cleared. Denying the waiting
change does not help.

**More than one Argo CD on the cluster.** The policy matches the controllers it is told about and no other: an Argo CD
instance that is not listed can, with RBAC, delete a protected Namespace, take its label off and write anything in it, even
with `gate.enforce: true`. List every other application controller of the cluster in the agent chart (from 0.77.0; needs
`admission.enabled: true`):

```yaml
argocd:
  applicationControllerServiceAccount: argocd-apps/argocd-application-controller   # the gated one
  additionalApplicationControllers:
    - serviceAccount: argocd/argocd-application-controller   # a platform instance: limited
    - serviceAccount: team-argocd/argocd-application-controller
      requireGrant: true                                     # limited, and held to the grant
```

To find them, list the service accounts the controllers run as; an instance may use another label or name, so check each
Argo CD namespace too:

```shell
kubectl get pods -A -l app.kubernetes.io/name=argocd-application-controller \
  -o custom-columns='NAMESPACE:.metadata.namespace,SERVICEACCOUNT:.spec.serviceAccountName'
```

| Entry | Refused (`gate.enforce: true`), or admitted with a warning (`false`) |
| --- | --- |
| every entry | Deleting a protected Namespace or taking the protected label off it; in a protected namespace, a write to any subresource (`scale`, `status`), to Endpoints or to EndpointSlices (`clearance-argocd-limits`) |
| `requireGrant: true` | Also every create and update in a protected namespace of an object that does not carry the plugin's stamp or that the active grant does not list at that hash (`clearance-protected-writes`), an unlisted change to the protected Namespace itself (`clearance-protected-namespace`), and one listed only in expired entries (the grant-expiry webhook, when `grantExpiry.enabled`) |

- **`requireGrant` is `false` unless you set it**, because a platform instance often owns quotas or RBAC in the same namespace,
  and no grant lists those. Its other writes there are then admitted, as they are today.
- **With `gate.enforce: true`, a protected namespace with no active grant refuses every create and update the policy covers,
  whoever makes it**, a limited or unlisted controller's included. With a core before 0.78.0 a grant can lapse after seven days: see [issue 691](https://github.com/jfillman/clearance/issues/691).
- **A listed controller is limited, not gated.** Its Applications are not registered with Clearance or cleared by it. An instance
  with `requireGrant: true` can write only what a grant of the gated instance's changes lists.
- **No controller's delete of an ordinary object is refused**, listed or not: the policies cover a Namespace's delete, and the
  delete of Endpoints and EndpointSlices.
- **The observer is set separately.** `rules.platformGitops.subjects` in the `clearance-observe-k8s` chart only attributes a
  platform instance's writes in the record; it refuses nothing, and neither value sets the other.
- **The render refuses**, naming the value: a name that is not `<namespace>/<name>`, a duplicate, the gated controller itself,
  the agent's own service account, and any entry while `admission.enabled` is false.
- **The webhook needs the agent image of 0.77.0 or later** once an entry has `requireGrant: true`. An older one reads the list as
  one name, matches no controller, and so checks no expiry, the gated controller's writes included. With `grantExpiry.enabled`
  the render refuses an `image.tag` that is an older version (`v0.76.0`, `0.76`). It cannot judge a tag that is not a version, or
  one with a digest (`v0.76.0@sha256:...`): those render, and the image they name must be 0.77.0 or later. An empty `image.tag`
  is the chart's own release.

**What guards a render.** The chart and the kustomization are tenant input, so every `git`, `helm` and `kustomize` the
plugin runs is fenced in:

- **The token is out of a render step's reach.** Each step runs under Landlock, which lets it read only the system
  directories, its source and its own scratch directory: the mounted clearance token (and anything else under `/var` or
  `/run`) answers "permission denied". This needs no capability and no node change, only a kernel with Landlock (Linux
  5.13+ with Landlock active) and a seccomp profile that allows its three calls (`RuntimeDefault` does).
  Where the kernel has none the default renders without it and warns; `CLEARANCE_CMP_FS_SANDBOX=require` refuses instead.
- **Every render is bounded**: wall time, and per step CPU, memory and output, the render's scratch space, and how many
  renders run at once in the sidecar. Each has a default sized from measured renders; going over one stops that render
  with an error that names the bound and the setting to raise. [Render limits](settings.md#render-limits-and-the-filesystem-sandbox).
- **Render steps are kept off the network**: `helm template`, `helm dependency build` and `kustomize` get proxy settings
  that go nowhere and refuse every git transport, and a private network namespace as well where the kernel allows it
  (`CLEARANCE_CMP_NETNS`; with the default `try` and no namespace they can still reach the pod's loopback). The plugin's
  own fetches (`git`, `helm pull`) run outside the namespace and reach only the allow-listed chart repositories
  ([all settings](settings.md)). No step gets a credential in its environment or reads a symlink out of its repository.

## Outline

1. [Prerequisites](#prerequisites)
2. [The sidecar](#the-sidecar): Helm chart values, a patch of the plain manifests, [OpenShift GitOps](#on-openshift-gitops), or the [Argo CD Operator](#with-the-argo-cd-operator); [more than one
   repo-server](#more-than-one-repo-server-ha-optional) for HA
3. [Run `doctor` first](doctor.md#run-doctor-first)
4. [Every setting](settings.md#every-setting), [last-known-good](settings.md#last-known-good-optional-off-by-default), and
   [metrics and alerts](operating.md#metrics-and-alerts-optional-off-by-default)
5. [Gating one Application](operating.md#gating-one-application), by hand or from an ApplicationSet
6. [Turning it off again](operating.md#turning-it-off-again)
7. [Verifying it works](operating.md#verifying-it-works)
8. [Troubleshooting](troubleshooting.md#troubleshooting), by [error code](troubleshooting.md#error-codes) and by message
9. [Upgrade and rollback](operating.md#upgrade-and-rollback)
10. [What the plugin does not do](operating.md#what-the-plugin-does-not-do)

## Prerequisites

| You need | Detail |
|---|---|
| **Argo CD 3.4 to 3.6** | Use at least the patch 3.4.19 on 3.4, 3.5.13 on 3.5, or 3.6.7 on 3.6: they fix two critical faults of Argo CD ([GHSA-43vj-mr2c-f2gw](https://github.com/argoproj/argo-cd/security/advisories/GHSA-43vj-mr2c-f2gw), [GHSA-32j2-vqvw-hj3m](https://github.com/argoproj/argo-cd/security/advisories/GHSA-32j2-vqvw-hj3m)). Tested on every change under **Argo CD v3.4.19, v3.5.13 and v3.6.7**: CI installs the image with the official `argo-cd` chart (10.2.2 and 10.11.7 with `global.image.tag` set to the patch, and 10.20.14) and [the example values](../examples/argo-cd-repo-server-values.yaml) in a kind cluster, and checks that Helm, Kustomize and directory sources and the chart parameters sync and are Healthy, that a refusal, a plugin fault and a render error each show their own code, and that `/metrics` serves ([the plugin's release gates](../gate/plugin-release-gates.md), `cmp-conformance`). Other Argo CD versions are not tested. The image ships Helm v4.3.3 and kustomize v5.8.3. The three Argo CD versions have the same kustomize; 3.6.7 has the same Helm, 3.5.13 has 4.2.1 and 3.4.19 has 3.19.4 ([what a difference means](../gate/render-any-source.md#the-parity-suite), finding 1). The parity suite ([gate.md](../gate/render-any-source.md#the-parity-suite)) compared its render with the repo-server's own of every Application of four Argo CD 3.5.13 instances of a development lab, with these versions ([result](../gate/render-any-source.md#the-parity-suite)); it has not been run on 3.4.19 or 3.6.7. A render differs between Helm majors (a `null` in a chart's `values.yaml`, for one), between Helm 4.2 and 4.3 (blank lines at the end of a text), and between kustomize patches (5.8.2 changed how a `secretGenerator` merges a Secret's `stringData`). The installs below, except the one for OpenShift GitOps, therefore [copy both programs out of your Argo CD's image](settings.md#helm-and-kustomize-from-argo-cd-optional), and the conformance job compares the plugin's render with Argo CD's own under each version. Still run `clearance-cmp parity` against your Applications before you rely on the stamps for them. |
| **A reachable Clearance core** | `CLEARANCE_URL`, an http(s) URL the repo-server pod can reach, ideally https terminated at a route. The core must run a release that has the deployment gate ([install.md](../install.md)). The core's `NetworkPolicy` (`networkPolicy.core.from`) must allow the repo-server's namespace, and your own egress rules must let the repo-server pod reach the core and the chart repositories. |
| **A verifier token** | The plugin registers changes, which only a **verifier** may do ([core.md](../core/configuration.md#configuration), `CLEARANCE_VERIFIERS`). There is no secret to create: the plugin's identity is the **repo-server's service account**, and its credential is a *projected service-account token* with the audience `clearance` (the core's `CLEARANCE_AUDIENCE`), which the kubelet mints and rotates. The core authenticates it by TokenReview as `<namespace>/<serviceaccount>` ([install.md](../install/chart.md#install), "A caller's pod mounts its token"). So the one thing to do on the core is to list that principal as a verifier, for example `argocd/argocd-repo-server` (the chart names the account `<release>-repo-server`; the plain manifests `argocd-repo-server`). A repo-server on another cluster is a "foreign" caller: set `CLEARANCE_FOREIGN_ISSUER`, `_CLUSTER`, `_SERVICE_ACCOUNTS` and `_JWKS_URL` for one such cluster, or `CLEARANCE_FOREIGN_CLUSTERS` (chart `foreignClusters`) for several: the core trusts each cluster's issuer for only the service accounts that entry lists, and names the caller `<cluster>/<namespace>/<serviceaccount>`, for example `eks-prod/argocd-apps/argocd-apps-repo-server` ([core.md](../core/configuration.md#configuration)). |
| **The gitops repository** | Argo CD fetches it as the plugin's source, with its own credentials. The sidecar mounts **no** repository credential. The AppProject's `sourceRepos` must list it as for any Application. |
| **The images** | `ghcr.io/jfillman/clearance-cmp:vX.Y.Z` (linux/amd64 and arm64, signed, with an SBOM; pin it by digest) and, for the PreSync wait, `ghcr.io/jfillman/clearance-wait:vX.Y.Z`. `doctor` is in the first release after 0.52.2. |
| **A kernel with Landlock (recommended)** | For the filesystem sandbox that keeps the clearance token out of a render step's reach: Linux 5.13 or later with `landlock` among the active LSMs (`cat /sys/kernel/security/lsm` on the node, or `doctor`'s `fs-sandbox` line; Ubuntu's and Fedora's stock kernels enable it, check other node images), and a container seccomp profile that allows `landlock_create_ruleset`, `landlock_add_rule` and `landlock_restrict_self` (containerd's and Docker's `RuntimeDefault` do). Nothing to install. Without it renders still work, unprotected, and `doctor` warns. |
| **Chart repositories the platform trusts** | Behind the gate the **plugin**, not Argo CD, fetches the chart, so the AppProject's `sourceRepos` do not apply to it. You write the allow list yourself (`CLEARANCE_CHART_REPOS`). There is no default and no wildcard. |

Directory `include` and `exclude` patterns: Argo CD 3.6 links a rewritten glob matcher (gobwas/glob v1.0.0) where 3.2 to 3.5 and the plugin use v0.2.3. A test-only module (`internal/argosrc/globparity`) runs 114 patterns and paths through 3.6's matcher and compares them with the plugin's answers; ordinary patterns (`*`, `**`, `?`, braces, character classes, escapes, a leading `./`) match alike, and the differences found are an unclosed `{` or a trailing `\` (a pattern 3.6 rejects, so it matches nothing, where 3.5 and the plugin accept it), `a/**/c.yaml` (matches `a/c.yaml` on 3.5 and the plugin, not on 3.6), and `?` before a literal after a multi-byte character (matches on 3.6 only). The plugin follows 3.5 for these unless you say otherwise: **on an Argo CD 3.6 install, set `CLEARANCE_ARGOCD_GLOB=3.6` on the plugin sidecar**. The agent chart value `argocd.globEngine: "3.6"` renders that variable only into the sidecar patch printed in the chart's notes (the OpenShift GitOps preset), so on any other install the value alone does not change the sidecar: add the variable to the sidecar's `env` yourself (the [sidecar's settings](settings.md#every-setting)), and keep the chart value the same so the two agree. The plugin then matches `include` and `exclude` with a copy of v1.0.0's matcher (`internal/argosrc/globv1`, MIT licence, listed in the NOTICE file), so the gate and Argo CD agree on which files are in the application. The setting is explicit because the plugin cannot reliably read the Argo CD version. `3.5` is the default and changes nothing. The value is trimmed, and an empty or blank value also selects `3.5` without an error, so on Argo CD 3.6 check that the variable reads `3.6`; any other value stops the plugin at start.

## The sidecar

The sidecar is a container of the repo-server pod:

- **image**: `clearance-cmp` (git, helm, kustomize, the static `clearance-cmp` binary, and the plugin's `plugin.yaml`
  baked in, so no `argocd-cmp-cm` ConfigMap is needed), on Red Hat Universal Base Image 9 minimal, which has glibc;
- **command**: `/var/run/argocd/argocd-cmp-server`, the binary the repo-server's `copyutil` init container copies into the
  shared `var-files` volume. It is the repo-server image's own: static in upstream Argo CD, linked against glibc in
  OpenShift GitOps. The image runs both, so this binary needs no init container of yours (CI starts a glibc-linked
  `argocd-cmp-server` in the built image: `tools/cmp-glibc-smoke.sh`);
- **init container** `copy-argocd-tools` (not in the OpenShift GitOps example): copies `helm` and `kustomize` out of your
  Argo CD's image into a volume of its own, `argocd-tools`, and writes that Argo CD's version beside them, so the plugin
  renders with the versions of your Argo CD ([why](settings.md#helm-and-kustomize-from-argo-cd-optional)). It runs without
  root, without capabilities and on a read-only root filesystem. If a program is missing or a copy fails, the pod does not
  start (`Init:Error` or `Init:CrashLoopBackOff`; `kubectl logs <pod> -c copy-argocd-tools` says why), and in a rolling update
  the old pod keeps running. **Use it in every new install.** In an install that already gates Applications a render can
  change, so read [Before you upgrade Argo CD](operating.md#before-you-upgrade-argo-cd) first: the same check fits;
- **user** 999, read-only root filesystem, no capabilities, no privilege escalation;
- **volumes**: `var-files` at `/var/run/argocd` and `plugins` at `/home/argocd/cmp-server/plugins` (both are defined by
  Argo CD's own repo-server; this is how the repo-server finds the plugin's socket), a writable emptyDir at `/tmp`
  (the render's work directory and the cache), the projected token at `/var/run/secrets/tokens` (read-only), and
  `argocd-tools` at `/opt/argocd-tools` (read-only: no render step can replace a program);
- **settings**: environment variables ([all settings](settings.md)).

Only this container mounts the clearance token. The Argo CD containers do not.

### With the official `argo-cd` Helm chart

Add this to the values of the `argo-cd` chart (value names checked against chart 10.x; `repoServer.initContainers`,
`repoServer.extraContainers` and `repoServer.volumes` are the chart's own keys, and the chart already defines the `var-files`
and `plugins` volumes and the `copyutil` init container). Each key is a list, and Helm replaces a list whole: if you have
your own entries, add these to them. The same values with the [metrics container](operating.md#metrics-and-alerts-optional-off-by-default)
are [`docs/examples/argo-cd-repo-server-values.yaml`](../examples/argo-cd-repo-server-values.yaml), the file CI installs
under each tested Argo CD version ([Prerequisites](#prerequisites)):

```yaml
repoServer:
  # Copies helm and kustomize out of Argo CD's own image, so that the plugin renders with the versions of your Argo CD
  # (docs/install-argocd-plugin/settings.md, "Helm and kustomize from Argo CD"). If the copy fails, the pod does not start.
  initContainers:
    - name: copy-argocd-tools
      # The image that the repo-server runs. This is how the chart itself writes it, and the chart fills it in.
      image: '{{ default .Values.global.image.repository .Values.repoServer.image.repository }}:{{ default (include "argo-cd.defaultTag" .) .Values.repoServer.image.tag }}'
      imagePullPolicy: '{{ default .Values.global.image.imagePullPolicy .Values.repoServer.image.imagePullPolicy }}'
      command: [sh, -ec]
      args:
        - |
          cp -f /usr/local/bin/helm /usr/local/bin/kustomize /opt/argocd-tools/
          argocd version --client --short > /opt/argocd-tools/argocd-version
      securityContext:
        runAsNonRoot: true
        runAsUser: 999
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: [ALL]}
        seccompProfile: {type: RuntimeDefault}
      resources:
        # The two programs are 70 to 80 MB. Set no ephemeral-storage limit: it would hold for the whole pod, caches included.
        requests: {cpu: 50m, memory: 64Mi, ephemeral-storage: 100Mi}
        limits: {memory: 256Mi}
      volumeMounts:
        - {name: argocd-tools, mountPath: /opt/argocd-tools}
  extraContainers:
    - name: clearance-cmp
      image: ghcr.io/jfillman/clearance-cmp@sha256:<digest of the release you pin>
      command: [/var/run/argocd/argocd-cmp-server]
      securityContext:
        runAsNonRoot: true
        runAsUser: 999
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: [ALL]}
        seccompProfile: {type: RuntimeDefault}
      env:
        - {name: CLEARANCE_URL, value: "https://clearance.example.test"}
        - {name: CLEARANCE_TOKEN_FILE, value: /var/run/secrets/tokens/clearance}
        - {name: CLEARANCE_PRODUCT_DOMAIN, value: clearancehq.dev}   # required: a new install; an existing one names the legacy domain
        - {name: CLEARANCE_DOMAIN_STEP, value: "3"}
        # The repositories a chart may be fetched from. Required: with none, every chart is refused.
        - {name: CLEARANCE_CHART_REPOS, value: "https://git.example.test/platform/charts.git"}
        # The PreSync wait Job's image: needed the first time a change is held for people.
        - {name: CLEARANCE_WAIT_IMAGE, value: "ghcr.io/jfillman/clearance-wait@sha256:<digest>"}
        - {name: CLEARANCE_CMP_CACHE_DIR, value: /tmp/clearance-cmp-cache}
        # Render with the helm and kustomize of your Argo CD, which copy-argocd-tools copies.
        - {name: CLEARANCE_CMP_TOOLS_DIR, value: /opt/argocd-tools}
      resources:
        requests: {cpu: 50m, memory: 128Mi}
        # 4 renders at once x 512Mi per step, plus 512Mi for the plugin and the cmp-server (Render limits, below)
        limits: {memory: 2560Mi}
      volumeMounts:
        - {name: var-files, mountPath: /var/run/argocd}
        - {name: plugins, mountPath: /home/argocd/cmp-server/plugins}
        - {name: cmp-tmp, mountPath: /tmp}
        - {name: clearance-token, mountPath: /var/run/secrets/tokens, readOnly: true}
        - {name: argocd-tools, mountPath: /opt/argocd-tools, readOnly: true}
  volumes:
    - {name: cmp-tmp, emptyDir: {}}
    - {name: argocd-tools, emptyDir: {}}
    - name: clearance-token
      projected:
        sources:
          - serviceAccountToken: {audience: clearance, expirationSeconds: 3600, path: clearance}
        defaultMode: 0440 # readable by the sidecar's group (fsGroup 999, below), not by everyone
# The pod's fsGroup (the chart has no repo-server-only key: this applies to every Argo CD pod and is merged with the
# chart's own default): the token's group is then the sidecar's, so it reads a token that is not world-readable.
global:
  securityContext:
    fsGroup: 999
```

If the core is reached by a name your DNS does not serve, the chart's `global.hostAliases` adds the same entries to
every Argo CD pod (the chart has no repo-server-only key). `repoServer.volumes` here are pod volumes: the repo-server's
main container does not mount `cmp-tmp`, `argocd-tools` or the token, because `repoServer.volumeMounts` is not set.

The init container's image follows `global.image` and `repoServer.image`, so an upgrade brings the new programs along.

The repo-server is single-purpose; give it a `NetworkPolicy` that allows egress to the core, to DNS, to the gitops
host (Argo CD's own) and to the hosts in `CLEARANCE_CHART_REPOS`, if you restrict egress.

### On OpenShift GitOps

Status: Built; the live check on an OpenShift cluster is pending.

OpenShift GitOps **1.21 or later** (Argo CD 3.4) is supported, on OpenShift 4.19 or later. 1.20 ships Argo CD 3.3,
which the plugin does not support: its repo-server is older than the plugin's minimum, and `doctor` fails the
`argocd-version` check with that reason. Supporting 1.20 would be a package of its own.

- **Add the sidecar through the `ArgoCD` resource.** OpenShift GitOps owns the repo-server Deployment and reverts a
  patch of it. Add the container in `spec.repo.sidecarContainers` and the volumes in `spec.repo.volumes` of
  [`docs/examples/openshift/argocd-clearance-cmp.yaml`](../examples/openshift/argocd-clearance-cmp.yaml) to your `ArgoCD`
  resource. As with the [Argo CD Operator](#with-the-argo-cd-operator), append them (`oc -n openshift-gitops edit argocd
  openshift-gitops`, or `oc -n openshift-gitops patch argocd openshift-gitops --type json` with an `add` at
  `/spec/repo/sidecarContainers/-` and `/spec/repo/volumes/-`): a `--type merge` patch replaces each array whole and
  removes the sidecars and volumes already there. The agent chart prints the sidecar after install when
  `notes.openshiftGitops` is set (the preset below sets it). The projected token has audience `clearance`, as everywhere
  else.
- **OpenShift GitOps' own `argocd-cmp-server`.** Its `argocd-cmp-server` is linked against glibc. The image runs it as it is,
  so the `ArgoCD` patch needs no init container. Plugin images before 0.69.0 were Alpine (musl) and could not start it;
  if you added an init container that copies a static upstream `argocd-cmp-server` into the sidecar, remove it and point
  the sidecar's command back at `/var/run/argocd/argocd-cmp-server`. A patch of `sidecarContainers` leaves
  `spec.repo.initContainers` as it is, so this is a step of its own. Do it after the sidecar has the new image and command: a sidecar
  that still starts the copied file cannot start without it. First see what the field holds, then empty it. For an instance of
  your own, put its namespace and name in place of `openshift-gitops`:

  ```shell
  oc -n openshift-gitops get argocd openshift-gitops -o jsonpath='{.spec.repo.initContainers[*].name}'
  oc -n openshift-gitops patch argocd openshift-gitops --type merge -p '{"spec":{"repo":{"initContainers":null}}}'
  ```

  The patch removes **every** init container in the field. If one of them is yours for another purpose, delete only the old
  entry with `oc edit`.
- **No fixed UID.** The example sets no `runAsUser` and no `fsGroup`. The repo-server's SCC (`restricted-v2`) assigns an
  arbitrary UID in group 0 and an `fsGroup` from the namespace's range. The image is group-0 writable where it must be
  (`/home/argocd`), and the token's `defaultMode: 0440` makes it readable by that group. CI runs the image's smoke
  test as a random UID with group 0 (`tools/cmp-smoke.sh` with `RUN_USER=1000680000:0`).
- **Both kinds of instance.** The values preset
  [`values-openshift-gitops.yaml`](https://github.com/jfillman/clearance/blob/main/charts/clearance-argocd-agent/values-openshift-gitops.yaml) of the
  `clearance-argocd-agent` chart covers the default, cluster-scoped instance: namespace `openshift-gitops`, controller
  `openshift-gitops/openshift-gitops-argocd-application-controller`, platform-assigned IDs. For a user-defined,
  namespace-scoped instance, set `argocd.namespace` to the instance's namespace and
  `argocd.applicationControllerServiceAccount` to `<namespace>/<instance>-argocd-application-controller`, and patch that
  instance's own `ArgoCD` resource. The admission policy gates exactly that controller. List the cluster's other instances,
  the default one included, in `argocd.additionalApplicationControllers` (above, "More than one Argo CD on the cluster").
- **Protecting an Application.** Use the [annotation opt-in](../gate/annotation-opt-in.md#annotation-opt-in-g-argo-10c-built)
  (`optIn.enabled`, `clearance.<domain>/protect`): the agent switches the Application's source to the plugin. Without
  it, switch the Application's source to the plugin by hand, as in [Gating one Application](operating.md#gating-one-application).
- **Run `doctor`** in the sidecar (`oc -n openshift-gitops exec deploy/openshift-gitops-repo-server -c clearance-cmp --
  clearance-cmp doctor`).
- **A Role for `inferenceservices`.** Syncing a KServe `InferenceService` needs the controller's service account to be
  allowed to write it in the target namespace. A user-defined instance has no such right by default, and the sync fails with
  `inferenceservices.serving.kserve.io is forbidden` (seen in a live check). Add a Role and RoleBinding with the
  `serving.kserve.io` group, resource `inferenceservices`, verbs `get`, `list`, `watch`, `create`, `update`, `patch` and
  `delete`, bound to the controller; the YAML is in [install-openshift.md](../install-openshift.md#5-the-plugin-on-openshift-gitops).

The PreSync wait Job the plugin creates for a held change runs as UID and GID 65532 by default. On `restricted-v2` set
`CLEARANCE_POD_IDS=platform` on the sidecar and `podSecurity.ids: platform` on the agent chart: the Job then sets no UID, GID
or `fsGroup`, and runs under the SCC with no widening (rendered and tested; the live check on OpenShift is still owed, see
[install-openshift.md](../install-openshift.md#the-wait-job)).

### With the Argo CD Operator

Status: Built; not yet run on a live cluster.

For an Argo CD installed and managed by the community [Argo CD Operator](https://argocd-operator.readthedocs.io/)
(`argoproj-labs/argocd-operator`, the `ArgoCD` resource).

- **Add the sidecar through the `ArgoCD` resource.** The operator owns the repo-server Deployment and reverts a patch of
  it. Add the init container in `spec.repo.initContainers`, the container in `spec.repo.sidecarContainers` and the volumes in
  `spec.repo.volumes` of
  [`docs/examples/argocd-operator/argocd-clearance-cmp.yaml`](../examples/argocd-operator/argocd-clearance-cmp.yaml) to your
  `ArgoCD` resource (use your resource's name and namespace). The projected token has audience `clearance`, as everywhere
  else.
- **Write the init container's image yourself, and change it with every upgrade.** The operator passes `spec.repo.initContainers`
  on as written and fills in no image. Use the image your repo-server runs:
  `kubectl -n argocd get deployment argocd-repo-server -o jsonpath='{.spec.template.spec.containers[0].image}'`. When you
  change `spec.version` (or an upgrade of the operator changes its default version), change this image too; `doctor` warns
  when the two differ.
- **Append; do not merge-patch.** `kubectl patch --type merge` replaces each array whole, so on a resource that already
  has sidecars or repo-server volumes it removes them. Edit the resource (`kubectl -n argocd edit argocd argocd`), or
  append each entry with a JSON patch `add` at the end of the array:

  ```bash
  kubectl -n argocd patch argocd argocd --type json -p '[
    {"op": "add", "path": "/spec/repo/initContainers/-", "value": { ...the copy-argocd-tools container... }},
    {"op": "add", "path": "/spec/repo/sidecarContainers/-", "value": { ...the clearance-cmp container... }},
    {"op": "add", "path": "/spec/repo/volumes/-", "value": { ...first volume... }},
    {"op": "add", "path": "/spec/repo/volumes/-", "value": { ...second volume... }},
    {"op": "add", "path": "/spec/repo/volumes/-", "value": { ...third volume... }}
  ]'
  ```

  The `/-` form needs the array to exist. Where `spec.repo` has no `initContainers`, `sidecarContainers` or `volumes` yet, add the
  whole array instead (`"path": "/spec/repo/sidecarContainers"` with the list as the value); a merge patch is then
  safe too.
- **Security context.** The example sets no `runAsUser` and no `fsGroup`. Where the cluster assigns IDs (an admission
  policy or a platform such as OpenShift) the sidecar runs as the assigned UID in group 0 and the token's
  `defaultMode: 0440` makes it readable by that group. On a cluster that assigns none, set the pod's `fsGroup` or the
  sidecar's user so that it can read the token. The init container works with either: Argo CD's image names user 999, and any
  other user can read the programs and write to the volume.
- **The wait Job's IDs.** The example leaves `CLEARANCE_POD_IDS` at its default (UID and GID 65532 for the PreSync wait
  Job). Set `CLEARANCE_POD_IDS=platform` on the sidecar and `podSecurity.ids: platform` on the agent chart if your
  cluster assigns the IDs.
- **Protecting an Application.** As on OpenShift GitOps: the [annotation opt-in](../gate/annotation-opt-in.md#annotation-opt-in-g-argo-10c-built)
  or [Gating one Application](operating.md#gating-one-application) by hand.
- **Run `doctor`** in the sidecar (`kubectl -n argocd exec deploy/argocd-repo-server -c clearance-cmp -- clearance-cmp
  doctor`; the operator names the Deployment `<ArgoCD name>-repo-server`).

### With plain manifests or kustomize

For the upstream `install.yaml` (the Deployment `argocd-repo-server` already has the `var-files` and `plugins` emptyDir
volumes; checked against the v3.6.7 `manifests/install.yaml`, whose service account is `argocd-repo-server`), a strategic-merge patch adds the init container, the container and
their three volumes. As a kustomize patch in the overlay that includes the Argo CD manifests:

```yaml
# kustomization.yaml
resources:
  - https://raw.githubusercontent.com/argoproj/argo-cd/v3.6.7/manifests/install.yaml
patches:
  - path: repo-server-clearance-cmp.yaml
    target: {kind: Deployment, name: argocd-repo-server}
# The init container copies the programs out of the image that the repo-server runs.
replacements:
  - source:
      kind: Deployment
      name: argocd-repo-server
      fieldPath: spec.template.spec.containers.[name=argocd-repo-server].image
    targets:
      - select: {kind: Deployment, name: argocd-repo-server}
        fieldPaths: ['spec.template.spec.initContainers.[name=copy-argocd-tools].image']
```

```yaml
# repo-server-clearance-cmp.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: argocd-repo-server
spec:
  template:
    spec:
      # Copies helm and kustomize out of Argo CD's own image, so that the plugin renders with the versions of your Argo CD
      # (docs/install-argocd-plugin/settings.md, "Helm and kustomize from Argo CD"). If the copy fails, the pod does not start.
      initContainers:
        - name: copy-argocd-tools
          # kustomization.yaml above puts the repo-server's own image here.
          image: the-image-of-the-repo-server
          command: [sh, -ec]
          args:
            - |
              cp -f /usr/local/bin/helm /usr/local/bin/kustomize /opt/argocd-tools/
              argocd version --client --short > /opt/argocd-tools/argocd-version
          securityContext:
            runAsNonRoot: true
            runAsUser: 999
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
            seccompProfile: {type: RuntimeDefault}
          resources:
            # The two programs are 70 to 80 MB. Set no ephemeral-storage limit: it would hold for the whole pod, caches included.
            requests: {cpu: 50m, memory: 64Mi, ephemeral-storage: 100Mi}
            limits: {memory: 256Mi}
          volumeMounts:
            - {name: argocd-tools, mountPath: /opt/argocd-tools}
      containers:
        - name: clearance-cmp
          image: ghcr.io/jfillman/clearance-cmp@sha256:<digest of the release you pin>
          command: [/var/run/argocd/argocd-cmp-server]
          securityContext:
            runAsNonRoot: true
            runAsUser: 999
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
            seccompProfile: {type: RuntimeDefault}
          env:
            - {name: CLEARANCE_URL, value: "https://clearance.example.test"}
            - {name: CLEARANCE_TOKEN_FILE, value: /var/run/secrets/tokens/clearance}
            - {name: CLEARANCE_PRODUCT_DOMAIN, value: clearancehq.dev}   # required: a new install; an existing one names the legacy domain
            - {name: CLEARANCE_DOMAIN_STEP, value: "3"}
            - {name: CLEARANCE_CHART_REPOS, value: "https://git.example.test/platform/charts.git"}
            - {name: CLEARANCE_WAIT_IMAGE, value: "ghcr.io/jfillman/clearance-wait@sha256:<digest>"}
            - {name: CLEARANCE_CMP_CACHE_DIR, value: /tmp/clearance-cmp-cache}
            # Render with the helm and kustomize of your Argo CD, which copy-argocd-tools copies.
            - {name: CLEARANCE_CMP_TOOLS_DIR, value: /opt/argocd-tools}
          resources:
            requests: {cpu: 50m, memory: 128Mi}
            # 4 renders at once x 512Mi per step, plus 512Mi for the plugin and the cmp-server (Render limits, below)
            limits: {memory: 2560Mi}
          volumeMounts:
            - {name: var-files, mountPath: /var/run/argocd}
            - {name: plugins, mountPath: /home/argocd/cmp-server/plugins}
            - {name: cmp-tmp, mountPath: /tmp}
            - {name: clearance-token, mountPath: /var/run/secrets/tokens, readOnly: true}
            - {name: argocd-tools, mountPath: /opt/argocd-tools, readOnly: true}
      volumes:
        - {name: cmp-tmp, emptyDir: {}}
        - {name: argocd-tools, emptyDir: {}}
        - name: clearance-token
          projected:
            sources:
              - serviceAccountToken: {audience: clearance, expirationSeconds: 3600, path: clearance}
            defaultMode: 0440 # readable by the sidecar's group (fsGroup 999), not by everyone
      securityContext:
        fsGroup: 999 # the token's group is the sidecar's (uid 999)
```

The repo-server pod's service account (`argocd/argocd-repo-server` in the stock manifests) is the principal the core
sees. Add it to `verifiers` on the core before the first render, or the first Application shows a 403.

### Network namespace for the render steps (optional, recommended)

`helm template`, `helm dependency build` and `kustomize` can run in a private network namespace so that a tenant chart
cannot reach the repo-server pod's loopback ([gate.md](../gate/plugin-settings.md#parameters-and-settings), "Private network
namespace"). It needs a container seccomp profile that allows `unshare`/`clone` with `CLONE_NEWUSER|CLONE_NEWNET`
(`RuntimeDefault` does not). Without it the default (`CLEARANCE_CMP_NETNS=try`) renders without the namespace and says so
once. `doctor` reports which you have.

### More than one repo-server (HA, optional)

Each replica's sidecar renders on its own, so more than one repo-server needs nothing from Clearance. A values file for two
replicas, what the replicas do not share, and what a drain does are on [more than one repo-server](ha.md).

Next, before any Application names the plugin: [run `doctor`](doctor.md#run-doctor-first).
