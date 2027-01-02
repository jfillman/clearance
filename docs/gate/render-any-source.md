---
summary: "How the plugin renders any Application source, its parameter contract and failure modes, the parity suite, and the wiring and checks for a workload cluster."
brief: >-
  The plugin receives the Application's original sources unchanged, as one JSON parameter, and a generic renderer
  builds the manifests. The page gives the parameter contract, what is rendered and how, and what fails closed: an
  unsupported feature exits 1 and names the gap. It describes the parity suite that compares renderings, and the
  items still open, such as Argo CD's manifest cache not seeing the original sources. The last two sections give
  the manager the values-file wiring from workload cluster to core and the steps to check it.
audience: [operate, author]
depth: 3
component: gate
---

# The Argo CD plugin: rendering any source

## Rendering any source (Built; its wiring, the annotation opt-in, is Built) {#rendering-any-source-g-argo-10b-built-wiring-is-g-argo-10c-built}

Status: **Built** in `internal/argosrc` (the renderer) and `providers/argocd/cmp` (the mode switch and the parity
suite), unit-tested, and run read-only against every Application on the clusters of the first installs (below). Whether an install passes
`sources` is not something the repo shows. The [Annotation opt-in](annotation-opt-in.md#annotation-opt-in-g-argo-10c-built) (Built, in v0.49.0 and later, off by default) has
the argocd-agent switch an annotated Application to the plugin and hand it the original sources; the enforcement rollout is a separate step.

The chart-mode parameters above render one thing: a single application chart from a git tag, with the gitops repository's
value files. Most Applications are not that. **Generic mode** renders what the Application already uses, as Argo CD
would, so the gate can clear it without anyone rewriting the Application: Helm from an HTTP repository, an OCI
registry or a git path, with value files, inline values, parameters and multi-source `$ref/` value files; Kustomize;
and a plain directory. Both modes exist side by side. `PARAM_SOURCES` set selects generic mode; the chart parameters
(`chartRepo`, `chartRevision`, `chartPath`, `valueFiles`, `valuesJson`, `kustomizeDir`) set with it is a configuration
error (the plugin would have to pick, and a wrong pick renders a different tree). With `sources` unset nothing changed:
my-app-prod's path, hashes and tests are as they were.

### The parameter contract

The plugin gets the Application's **original sources, unchanged**, as one string parameter, `sources`: a JSON array of
Argo CD `ApplicationSource` objects exactly as they appear in the Application (`spec.sources`, or `spec.source` as a
one-element array). There is no translation to get wrong: the agent copies the field.

```json
[
  {"repoURL": "https://git.example.test/org/chart-repo.git", "path": "charts/app", "targetRevision": "v1.2.3",
   "helm": {"releaseName": "app", "valueFiles": ["$vals/env/dev.yaml"], "ignoreMissingValueFiles": true,
            "parameters": [{"name": "image.tag", "value": "1.2.3"}], "valuesObject": {"replicas": 2},
            "skipCrds": false, "kubeVersion": "", "apiVersions": [], "namespace": ""}},
  {"repoURL": "https://git.example.test/org/gitops.git", "targetRevision": "main", "ref": "vals"}
]
```

| Field of a source | Meaning (all as Argo CD's) |
| --- | --- |
| `repoURL`, `targetRevision` | a git repository and a branch, tag or commit (empty is HEAD); with `chart`, an HTTP(S) chart repository, or an OCI registry written without a scheme (`registry.example.test/org/charts`), and the chart version, which must be exact |
| `path` | the directory in the repository (the repository root when empty) |
| `chart` | a Helm chart in `repoURL` (HTTP or OCI) |
| `ref` | names the source for other sources' `$name/path` value files; a source with a `ref` and no `path` renders nothing when there is more than one source |
| `helm` | `valueFiles`, `parameters` (`name`, `value`, `forceString`), `fileParameters`, `releaseName`, `values`, `valuesObject`, `ignoreMissingValueFiles`, `skipCrds`, `skipTests`, `skipSchemaValidation`, `namespace`, `kubeVersion`, `apiVersions`, `version` (`3` or empty), `passCredentials` (accepted; the sidecar holds no credential) |
| `kustomize` | `namePrefix`, `nameSuffix`, `images`, `replicas`, `commonLabels`, `commonAnnotations`, `forceCommonLabels`, `forceCommonAnnotations`, `commonAnnotationsEnvsubst`, `labelWithoutSelector`, `labelIncludeTemplates`, `namespace`, `components`, `ignoreMissingComponents` |
| `directory` | `recurse`, `include`, `exclude` (a `jsonnet` block is accepted and only matters if a `.jsonnet` file is selected) |

A `kustomize.components` path must stay inside the repository checkout. An absolute path, or one that climbs out of
the checkout (symlinks are resolved), is refused as a source error naming `kustomize.components[i]`, also with
`ignoreMissingComponents` (where Argo CD itself would skip a component it cannot find). A relative path such as
`../../components/x` that climbs out of the application's `path` but stays inside the checkout is allowed. A component
path that does not exist gets only the lexical containment check, so a missing target reached through a link that
points outside the checkout is not refused here; Argo CD then skips it under `ignoreMissingComponents`.

The rest of what a render needs comes from the environment Argo CD itself gives a plugin, never from parameters the
agent could get wrong: `ARGOCD_APP_NAME` (the Helm release name unless a source sets `releaseName`; an
`<namespace>_<name>` name is reduced to the name, as `argo.ParseInstanceName` does), `ARGOCD_APP_NAMESPACE` (the
destination namespace, passed to Helm as `--namespace`), `ARGOCD_APP_PROJECT_NAME`, **`KUBE_VERSION`** and
**`KUBE_API_VERSIONS`** (the destination cluster's version and API versions, comma separated: what Argo CD passes Helm
as `--kube-version` and `--api-versions`; a source's own `helm.kubeVersion` and `helm.apiVersions` win, as in Argo CD),
and `ARGOCD_APP_REVISION` (the plugin's own source commit, which the registration still binds). The identity
parameters `app`, `env` and `cluster` are required as before. Two optional ones: `clusterScopedKinds` (comma
separated; as before, and now also `!Kind` to say that a kind the built-in rules take for cluster-scoped is
namespaced, CloudNativePG's `Cluster` being the one found) and `kustomizeBuildOptions` (argocd-cm's
`kustomize.buildOptions`, which a plugin cannot read; empty on both clusters; only the allow-listed options below are
accepted). An Application with no destination
namespace renders (Helm gets no `--namespace`, as under Argo CD) but the plugin's own configuration still requires
`ARGOCD_APP_NAMESPACE`, so it is refused until the gate decides what stamping a namespace-less object means.

### What it renders, and how

| Source | How it is rendered (Argo CD v3.5.0's code, cited in `internal/argosrc`) |
| --- | --- |
| Helm | `helm template . --name-template <release> --namespace <ns> [--kube-version v] [--set k=v]... [--set-string]... [--set-file]... --values <file>... --values <inline> --api-versions <x>... --include-crds` (unless `skipCrds`) run in the chart directory, in Argo CD's order: value files as listed (a `$ref/` file against the referenced source's checkout, a leading `/` against the repository root, others against the chart; globs expanded in lexical order with an explicitly listed file keeping its listed position; duplicates dropped; an absent file dropped only with `ignoreMissingValueFiles`, otherwise Helm refuses it), then the inline values (`valuesObject` over `values`) as one more file, so parameters win over everything. `$VARS` of the `ARGOCD_APP_*` set are expanded in value file paths and parameters (an unknown one to empty, `$$` to `$`). A missing chart dependency is built once (`helm dependency build`) and the template retried, as Argo CD does |
| Helm chart from a repository | `helm pull` of the exact version (`--repo <url> <chart>`, or `oci://<registry>/<chart>`), unpacked with path and symlink checks (no entry is written through a link that leaves the package, and such a link is refused); the package's sha256 is recorded |
| Kustomize | the same `kustomize edit` commands in the same order that Argo CD runs for the Application's kustomize options, in the plugin's own checkout, then `kustomize build` |
| Directory | the `*.yaml`, `*.yml` and `*.json` files (below the path with `recurse`) that match `include` and not `exclude` (gobwas globs on the path relative to the source's path, `*` crossing `/`), in lexical order; a file with `+argocd:skip-file-rendering` is skipped; a YAML file that does not parse is ignored unless it looks like a manifest; a JSON file must hold one object |
| Type | an explicit `helm`, `kustomize` or `directory` block, else what the path holds (`Chart.yaml` or a `kustomization.yaml` at its root), as Argo CD decides |
| Sources | every source is rendered, in order, and the documents are concatenated; two sources rendering one identity is refused (Argo CD reports it as a comparison error) |

Each git source is fetched once at its target revision and the **peeled commit is recorded**, not the branch; each
chart by the digest of its package. The plugin logs them on stderr (`source 1 Helm <repo>@<commit>`) and the parity
report carries them. They are not part of the tree digest: the tree is the objects, as for the chart mode.

**The Application's own repository comes from Argo CD's checkout.** Argo CD hands the plugin a checkout of the
source that carries it (the Application's gitops repository, at the carrier's `targetRevision`), fetched with Argo CD's
own repository credentials, which the sidecar never sees. In sources mode a git source of that same repository at that
same revision is rendered from a copy of that checkout in the render's scratch, not fetched, and a `$ref/` value file
of such a ref source resolves against the copy. So the Application's own repository **may be private**. The match is:

* the repository: the source's `repoURL` and `ARGOCD_APP_SOURCE_REPO_URL` normalise to the same one (`NormalizeRepo`:
  scheme and host case, a trailing `.git` or `/`, a default port; `https://` and `ssh://` are different repositories);
* the revision: the source's `targetRevision` is the carrier's (`ARGOCD_APP_SOURCE_TARGET_REVISION`) as written, empty and
  `HEAD` being one (no other normalising, whitespace included). A branch is a valid `targetRevision` when it is the
  carrier's; a branch and the commit it is at do not match (the plugin cannot tell they agree without asking the
  remote). The switched Application's carrier copies its first git source's `targetRevision`, so its own ref source matches;
* the commit: `ARGOCD_APP_REVISION` is a full commit, recorded as the source's resolved commit; the plugin's root is found
  from its working directory and `ARGOCD_APP_SOURCE_PATH`.

Anything else (another revision of the same repository, another repository, an `ARGOCD_APP_REVISION` that is not a full
commit) is fetched as before, and fails as before when the repository is private. The copy keeps the fetch's refusals: a `.gitmodules`
file, a link that leaves the repository, the unpack bounds, and the render's scratch limit (`CLEARANCE_CMP_RENDER_MAX_TEMP`, measured after the copy too); it stops at
the render's deadline; a `.git` at the root is not copied, and nothing is written
into Argo CD's checkout. The log line marks such a source `(Argo CD's checkout)` and the provenance has `checkout: true`.
Argo CD sends the plugin the whole repository unless the repo-server is told otherwise: with
`ARGOCD_REPO_SERVER_PLUGIN_USE_MANIFEST_GENERATE_PATHS` or tar exclusions (`reposerver.plugin.tar.exclusions`), a value
file left out of the checkout is absent here too (and dropped with `ignoreMissingValueFiles`), so leave both unset for a
switched Application.

### What fails closed

An unsupported feature is an `UnsupportedError` naming the gap: the plugin exits 1 and Argo CD shows a
`ComparisonError`; nothing renders and nothing is stamped. Never a different render, silently.

| Refused | Why |
| --- | --- |
| a source field the plugin does not know | Argo CD may act on it |
| another plugin (`plugin:`), `jsonnet` (a selected `.jsonnet` file), an `oci://` artifact source | different renderers |
| `kustomize.patches`, `kustomize.version` | Argo CD rewrites `kustomization.yaml` or picks a binary |
| any kustomize build option that is not allow-listed (see below), among them `--enable-helm` and `--helm-*`, `--load-restrictor` other than `LoadRestrictionsRootOnly`, `--enable-alpha-plugins`, `--enable-exec`, `--mount`, `--network`, `--env`, `--output`, and any positional argument | the option string is a parameter the Application's author sets: these fetch charts with their own credentials, read files outside the kustomization (the verifier token), run code in the sidecar, or write files |
| a remote value file URL, `helm.version` other than 3 | a fetch the plugin does not make; a renderer it does not have |
| `.argocd-source.yaml` or `.argocd-source-<app>.yaml` in a source's path | Argo CD merges parameter overrides from them |
| a version constraint (`1.*`, `^1.2`) as a chart version, a git revision that is a semver constraint, `tagPrefix`, an OCI chart with no version | the plugin pins exact revisions; Argo CD resolves a range against the tag list |
| git submodules; a symlink that leaves its repository | the checkout is not what Argo CD's is |
| a chart dependency that `helm dependency build` cannot fetch here | the plugin holds no repository definitions or credentials |
| a repository URL that is not `https`, `http`, `ssh`, `git` or scp-like (`file://`, `ext::`, a local path) | a read of the sidecar's own disk |
| a private repository or registry, other than the Application's own repository at the carrier's revision (rendered from Argo CD's checkout, above) | the sidecar has no credential (see the risks below); git or Helm fails and the error says so |
| a render the stamping reader will not read | see finding 4 below |

**Kustomize build options are an allow list.** `kustomizeBuildOptions` is read from the Application, so the plugin
passes on only options that cannot widen what kustomize reads or runs, in the `--flag`, `--flag=value` or
`--flag value` form: `--reorder legacy|none`, `--enable-managedby-label` (bare, or `=true` / `=false`) and
`--load-restrictor LoadRestrictionsRootOnly` (the default). Any other option, value or argument is refused as
unsupported, by name, before kustomize runs.

### The parity suite

`clearance-cmp parity` renders each Application's original sources with the generic renderer and compares the result
with what **Argo CD's own repo-server renders for the same Application** (`argocd --core app manifests`, which uses the
caller's kube credentials, asks the repo-server and applies nothing), object by object and hash by hash. Both sides go
through the one canonicalisation and hashing the plugin stamps with (`Canonicalize`, which is `internal/gate/render`,
the code `clearance register` shares), so *identical* means the plugin would stamp exactly the objects Argo CD
applies. Per Application it reports **identical**, **differs** (the first difference by object and JSON pointer, and
whether the plugin's own two renders differ from each other), **unsupported** (the plugin refuses; the gap is named),
**not comparable** (the Application is already rendered by a plugin) or **error**. Every source is pinned to the commit
the plugin side resolved and Argo CD is asked for those revisions, so the two sides render the same bytes. Argo CD's
side is adjusted in the three ways its CLI and repo-server adjust it and the plugin does not: the resource-tracking
annotation the repo-server adds is removed; the data of a core Secret, which `argocd app manifests` replaces with
`++++++++` (with `stringData` folded into `data`), is hidden the same way on the plugin's side before comparing (never
in what is stamped); and a revision is always passed (without one the CLI prints the controller's target objects, with
hooks removed). The scope audit (`--scopes`, lines of `Kind true|false` from the cluster's discovery) lists the kinds
whose scope the plugin's built-in rules get wrong for that cluster.

```
kubectl -n argocd get applications.argoproj.io -o json > apps.json
KUBECONFIG=<a kubeconfig whose namespace is the Argo CD's> argocd --core cluster get https://kubernetes.default.svc -o json > cluster.json
kubectl api-resources --no-headers -o wide | awk '{for(i=1;i<=NF;i++) if($i=="true"||$i=="false"){print $(i+1), ($i=="false"?"true":"false"); break}}' > scopes.txt
KUBECONFIG=<same> clearance-cmp parity --apps apps.json --instance <label> --cluster-info cluster.json --scopes scopes.txt --format md
```

`--argo-dir` reads Argo CD's manifests from files captured earlier (`<dir>/<application>.yaml`; `--save-argo` keeps
them), which is how the unit tests run offline; `--save-plugin` keeps the plugin's output, to diff a difference. The
command reads private repositories with the operator's own git credential helper and prints and stores none. It needs
`git` on the PATH, and `helm` and `kustomize` **of the versions your sidecar renders with** (finding 1): on the PATH, or in the
directory that `CLEARANCE_CMP_TOOLS_DIR` names. The report names the ones it used.

**Result, 2026-12-28** (Argo CD v3.5.13, which has helm v4.2.1; renderer helm v4.3.3, kustomize v5.8.3; four Argo CD instances of
a development lab): 165 Applications, 219 sources (95 Helm, 78 directory, 45 ref, 1 kustomize). 154 are **identical** (2,689
objects), 6 **differ** and 2 are **unsupported**, from findings 2 to 4, and 3 are **not comparable**: the plugin already renders
them. Those 11 were also rendered with both Helm versions. Their objects are equal, apart from one chart that renders the clock
and a random password (finding 3).

**Result, 2026-12-27** (Argo CD v3.5.13; helm v4.2.1, kustomize v5.8.3; two Argo CD instances of a development lab): 109
Applications, 157 sources (69 Helm, 49 directory, 38 ref, 1 kustomize). 103 are **identical** (2,091 objects), 5
**differ** and 1 is **unsupported**, from findings 2 to 4.

**Result, 2026-11-11** (Argo CD v3.5.0; renderer helm v4.2.1, kustomize v5.8.1; every Application of the Argo CD instances of the first installs; 186 sources rendered: 83 Helm, 65 directory, 37 ref, 1 kustomize found by its
`kustomization.yaml`): 143 Applications, of which 133 were **identical** (2,130 objects hash-identical), 6 **differ**, 3 are **unsupported** and
1 is **not comparable**. The slowest plugin-side render (fetching included, from a laptop) took 8.3 s, against the sidecar's 80 s. The six that
differ and the three that are unsupported are the causes in findings 2 to 4; the one that is not comparable was already rendered by the plugin in chart mode,
and its original sources are not in the cluster.

**Findings.**

1. **Another Helm can render another object.** The image has Helm v4.3.3 and kustomize v5.8.3 (checksum-verified, both
   architectures). It follows the newest Helm 4 with its fixes, so its Helm can be newer than your Argo CD's:

   | | Helm | kustomize |
   |---|---|---|
   | The plugin image | 4.3.3 | 5.8.3 |
   | Argo CD v3.4.19 | 3.19.4 | 5.8.3 |
   | Argo CD v3.5.13 | 4.2.1 | 5.8.3 |
   | Argo CD v3.6.7 | 4.3.3 | 5.8.3 |

   (Argo CD's versions are in its `hack/tool-versions.sh`.) What a difference means: Argo CD applies what the plugin rendered,
   so nothing that was not cleared gets through. But an Application can render differently when you move it to the
   plugin, or when the image's Helm moves, and then it needs a new clearance. Two such differences are known. When the chart's
   own `values.yaml` has a key with no value (`null`), Helm 3 keeps the key and Helm 4 leaves it out: in the first run that was
   `opencensus: null` in the rendered config of the tempo chart. When the Application also sets that key to `null`, it is the
   other way round for Helm 3.19.4, which leaves it out, while Helm 4 keeps it. A `null` that removes one of the chart's values
   does the same in both. Helm 4.3 keeps the blank lines at the end of a text where 4.2 cuts them
   ([when](../upgrade/notes-0-80-to-0-81.md#plugin-kustomize)). Re-run the parity suite when a version moves.

   The [documented installs](../install-argocd-plugin/sidecar.md#the-sidecar), except the one for OpenShift GitOps, copy both
   programs out of your Argo CD's image, so there is no such difference on the day an Application moves to the plugin. A
   render can then change with an upgrade of Argo CD:
   [Before you upgrade Argo CD](../install-argocd-plugin/operating.md#before-you-upgrade-argo-cd) shows it beforehand.
2. **`annotations: null`.** A chart that renders `annotations:` with no value hashes with a null there (so does the
   Tekton check). Argo CD's repo-server replaces it with a map when it adds the tracking annotation, and the agent
   recomputes a hash from the live object with an empty annotations map deleted, so the stamp of such an
   object cannot equal the agent's recomputation. The shared hashing is untouched here (changing it moves the Tekton
   check's trees too): it is a decision for `internal/gate/render`, the agent and `register.py` together. Until then
   an Application with such an object cannot be enforced reliably.
3. **A chart that is not deterministic** (a clock or a random value in its output; one chart renders `updatedAt` from the clock) renders a new tree on every refresh:
   every refresh would register a new change and hold. Such an Application cannot be gated until its chart is fixed or
   it is exempted.
4. **Two readers.** The stamping reader is the PyYAML-compatible one `clearance register` uses (YAML 1.1: a bare `=`
   is the `value` tag, which PyYAML's safe loader refuses), checked against a second, YAML 1.2, reader. Argo CD's
   reader is laxer: it renders `- =` and a mapping that repeats a key (the last wins). The plugin refuses both, as the
   Tekton check would. Fixing the source (quote the `=`, remove the duplicate key) clears them.
5. **Scope.** Argo CD asks the cluster whether a kind is namespaced; the plugin has a list. The audit found, on the
   clusters audited, cluster-scoped kinds the list does not have (`CompositeResourceDefinition`, `Composition`,
   `DeploymentRuntimeConfig`, `Function`, `ManagedResourceActivationPolicy`, `Provider`, `ImageValidatingPolicy`,
   `TektonConfig`: the plugin would give them the destination namespace) and one it has wrong (CloudNativePG's
   `Cluster` is namespaced). Both sides of the comparison use the plugin's rules, so these Applications read
   *identical*, but the stamped objects would carry a namespace the live objects do not (or lack one they have). The
   `clusterScopedKinds` parameter fixes it (`Composition`, `!Cluster`) and the opt-in agent fills it from the
   cluster's discovery (Built: [Annotation opt-in](annotation-opt-in.md#annotation-opt-in-g-argo-10c-built); the scope rules moved to `internal/argosrc` so the
   agent and the plugin apply the same ones).

What the comparison is not: it compares the repo-server's render, not what a sync applies (hook ordering,
server-side apply, `ignoreDifferences`, pruning), and not the live objects, whose state is not the desired state
(`argocd app manifests --source live` shows those and was not used). It is as of one moment: a branch-tracking source
(131 of the git sources track `main`) renders what its branch is then.

### Open for the switch and enforcement {#open-for-g-argo-10c-and-g-argo-10e}

* **Argo CD's manifest cache does not see the original sources.** Argo CD caches a plugin's output by the plugin
  source's own revision and the parameters. A change on `main` of the chart repository or of a `$ref` repository
  changes neither, so the Application is not re-rendered until the cache expires or someone hard-refreshes. Mitigate by
  putting the resolved commits into the `sources` the agent writes (and re-writing them when they move). **Not built in the opt-in**: the
  agent takes the plugin source's repository and revision from the first git source (so a change there re-renders) and does not
  resolve commits, which needs the credential and egress below.
* **No credential, and the network.** The sidecar holds no git or registry credential. The Application's own
  repository at the carrier's revision needs none (it is rendered from Argo CD's checkout, above), and may be private;
  every other source must be reachable without one. A private chart or `$ref` repository would need a credential per
  call (mint, do not cache) and egress from the repo-server pod to the git host, the chart repositories and the registry.
* **Tool versions.** Without `CLEARANCE_CMP_TOOLS_DIR` the image's and Argo CD's can differ (finding 1): re-run the parity suite when one of them moves, ideally as
  a drift check against the live Argo CD.
* **The generic mode fetches every time.** The chart fetch cache and the pre-render cache serve the chart mode
  (`chartRepo`). The generic mode's git and Helm fetches (8 s at the slowest; the 80 s budget is shared with a core call)
  are not cached yet: they need the same by-commit keying in `internal/argosrc`, and a chart version has no commit, so a
  Helm or OCI source would be keyed by its package digest after the pull.
* **The hash and the agent disagree on `annotations: null` and on mis-scoped kinds** (findings 2 and 5): settle them
  before an Application that has either is enforced. The mis-scoped kinds are filled by the opt-in agent; `annotations: null` is not.
* **Not built:** a private chart repository's credential, `helm.passCredentials`, a version range as a revision,
  `.argocd-source.yaml`, kustomize `patches`, jsonnet, a registry that needs `helm registry login`, and Applications
  with no destination namespace.

## Wiring for the manager (workload cluster to core cluster) {#wiring-for-the-manager-workload-cluster-to-core-cluster-d29}

The code does none of this; each line is a change to a values file or a manifest. Commands and values in this section are illustrative unless noted.

**Core and clearance-api (on the core cluster):**

| What | Value |
| --- | --- |
| `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` (core) | `argocd-apps/argocd-apps-repo-server` (the plugin's identity: `prod/argocd-apps/argocd-apps-repo-server`); and the wait Job's account (below) |
| `CLEARANCE_VERIFIERS` | `prod/argocd-apps/argocd-apps-repo-server`: the plugin registers changes (`POST /v1/clearances`) |
| `CLEARANCE_PROVIDERS` | one entry for the wait Job, e.g. `argocd-wait`, principals `prod/app-*/default` and `prod/infra-*/default` (the Job runs in the destination namespace as its default account: the CMP sets no `serviceAccountName`, and the admission policy refuses one), **no kinds**: the wait route admits a registered provider or the verifier that registered the change, and a Job pod is neither the repo-server nor listed. Confirm a provider with no kinds is accepted, else a read-only variant is a core change |
| route allowlist (the HTTPRoute that exposes the core) | `Exact /v1/clearances` (POST, already reaching the core) and **`PathPrefix /v1/clearances/`** for `GET /v1/clearances/{id}` and `/wait` |

**The workload cluster (the Clearance gate settings, and the repo-server and tenant namespaces):**

| What | Value |
| --- | --- |
| installer values | the gate switched on with the core's URL (e.g. `http://clearance.example.com`, with a host alias if it does not resolve from the cluster), the protected environments (e.g. `[prod/prod]`), and the `clearance-cmp` and `clearance-wait` images by digest |
| repo-server pod | a host alias for the core's name if needed (the sidecar shares the pod's) and an egress NetworkPolicy to the core |
| tenant namespaces (`app-*-prod`) | egress for the wait Job's pod to the core (a host alias is set on the Job by `CLEARANCE_WAIT_HOST_ALIAS`) |
| admission (the policy) | exempt Jobs labelled `clearance.hangar.io/injected: wait` from "no stamp, refused": the injected Job is not in the tree and carries no grant entry; without the exemption the PreSync hook is refused |
| the images | `clearance-cmp` and `clearance-wait` published and pinned (a release workflow step, not in this change) |

## Checking it on the workload cluster (steps for the manager)

Prerequisites: the wiring above applied, the images published, the core on a release with this change, a
protected tenant (my-app, `prod/prod`) whose Application has become `plugin: clearance` (the ApplicationSet
regenerates it). Nothing below mutates the workload cluster beyond what Argo CD itself does; run reads from an operator workstation.

1. **The sidecar is up and registered.** `kubectl -n argocd-apps get pod -l app.kubernetes.io/name=argocd-apps-repo-server`
   shows the extra container `clearance-cmp` ready; `kubectl -n argocd-apps logs <pod> -c clearance-cmp` shows the
   plugin server listening. The Application `my-app-prod` (in its Argo CD namespace)
   has `spec.sources[0].plugin.name: clearance` and no other generating source.
2. **Tier 1 syncs with annotations.** Land a release change for my-app that only bumps the image in
   `prod/release.yaml`; the CI check that registers the change clears it by policy (tier 1). Merge it. On the next
   refresh `argocd app get my-app-prod` shows the new revision, and a render from the plugin logged
   `rendered 6 objects, tree <12 hex>`. Expect **Synced**, then:
   `kubectl -n app-my-app-prod get rollout,svc,sa,networkpolicy -o json | jq '.items[].metadata.annotations | with_entries(select(.key|startswith("clearance.hangar.io/")))'`
   shows `rendered`, `tree` and `grant` on every object, `grant` equal to the PR's change id
   (`GET /v1/clearances/<id>` on clearance-api: `state: cleared`, `tree_digest` equal to the annotation). This needs the
   release-name fix (parity item 1); until then the plugin registers the tree itself and the sync **holds** (step 3's
   shape): that outcome is the finding.
3. **Held for people (tier 2).** Merge a change that edits replicas. The Application syncs: PreSync Job
   `clearance-awaiting-approval-<10 hex>` runs (`kubectl -n app-my-app-prod get job,pod`), history reads
   "PreSync: clearance awaiting approval"; clear the change in your approval UI (or `POST /v1/clearances/<id>/clear` as a
   delegate); the Job exits 0, the sync proceeds, the next render adds `grant`.
4. **Tier 3 denial is a ComparisonError.** Open a change that puts a Secret reference or RBAC object into the
   tree with a `clearance.yaml` that loosens the baseline (`DG-POLICY`, denied by policy), merge it, and
   `argocd app get my-app-prod` shows **ComparisonError** with `change ch-... is denied (tier 3): DG-POLICY ...;
   nothing syncs`, and no object of the Application changed (`kubectl get ... -o jsonpath='{.metadata.resourceVersion}'`
   before and after). A tier 3 change held for two people is not a denial: it waits like step 3. Revert the commit
   afterwards.
5. **Outage hold.** (Optional, on a test core only; do not do this on a production core.) Scale `clearance-core` to 0; a refresh of an unchanged, cleared tree keeps its sync
   (served from the cache while its tier is allow-and-record) and a changed tree shows ComparisonError
   `clearance outage hold`. Scale it back.
6. **Skipping the wait.** On a held change, `argocd app sync my-app-prod --strategy apply` skips the hook and
   applies the manifests: with the gate's admission policy enforcing, the apply is refused for want of a grant (Warn mode:
   logged). This is the documented bypass the admission policy backstops.
