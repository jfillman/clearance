---
summary: "The CI jobs that the Argo CD plugin must pass before a release: what each one runs, and when it fails."
brief: >-
  The page lists the jobs of .github/workflows/cmp.yaml, which run on every pull request and again on the tag of a
  release: the smoke test of the image, the upgrade, fuzzing, the soak test, more than one replica, a real Argo CD of
  each supported version, and a new application held from its first version. It also describes the check of the image
  that a release has pushed.
audience: [operate, author]
depth: 3
component: gate
---

# The Argo CD plugin's release gates

Unit tests fake git, helm and the core and run one render at a time, so they cannot see what a real upgrade, hostile
parameters or a long-lived sidecar do. `.github/workflows/cmp.yaml` runs seven jobs on every pull request and on every push to `main` or a release line (and an eighth, [`cmp-bench`](plugin-settings.md#benchmarks-w-34-p4), on pull requests only), and
`release.yaml` calls the same workflow (`cmp-gates`) on the tagged commit before it builds anything: the core image and
the provider images need it, and every chart, the install test and the GitHub Release come after those, so **a tag whose
plugin fails one publishes nothing**. Main's other CI (the `go` and `chart` workflows) is called the same way
(`go-gates`, `chart-gates`), so a tag whose Go tests or chart checks fail publishes nothing either.

| Job | What it runs | It fails when |
| --- | --- | --- |
| `cmp-image-smoke` | the built image, as Argo CD runs it (`tools/cmp-smoke.sh`, [the smoke test](plugin.md#the-smoke-test-of-the-built-image)), one leg per published architecture: amd64, and arm64 on the hosted arm64 runner | any check of the smoke test fails on either architecture, including the Landlock checks (`fs-sandbox=on`, and a sandboxed step refused the token with EACCES), which hold on arm64 exactly as on amd64 |
| `cmp-upgrade` | the previous release's binary (the newest `v*` tag not on this commit, built from that tag) and this build's, on one cache directory and metrics store (`tools/cmp-upgrade.sh`) | the new binary fails on the old caches, emits other manifests than the old one, serves the old binary's pre-render entry (its key holds the plugin version), resets the metrics store, cannot serve the old last-known-good entry with the chart host down, or the old binary fails on what the new one wrote (rollback). A changed chart cache format is allowed (a miss, reported). `ALLOW_OUTPUT_CHANGE=1` makes a changed output a warning, for a release that changes it on purpose. |
| `cmp-fuzz` | Go fuzzing, 30 s per target, of `safeRel`, `ParseConfig` (every `PARAM_*` a tenant writes, then `Canonical`, the cache keys and the sources parameter), the paths `Render` hands helm and kustomize on a checkout with links that leave it, `NormalizeRepo`, and argosrc's `resolveFileOrDirectory`, `resolveValueFile`, `sourcePath`, `checkBuildOptions` and `ParseSources` | any input panics, an absolute or `..` path is accepted, an accepted path leaves its repository, a chart comes from a repository the platform did not list, or a build option off the allow list is passed on |
| `cmp-soak` | 200 renders of the fixtures by the real binary, each its own process, over three chart commits and four sets of values with a two-entry chart cache and the metrics server running throughout; then 8 renders at once five times, and renders killed with SIGKILL mid-run (`tools/cmp-soak.sh`); and 2000 in one process under the race detector (`TestSoakGenerateInProcess`) | a render fails or emits other bytes than the first render of the same inputs; a scratch directory, a temporary file or a render step's process is left; the chart or pre-render cache passes its bound, or the cache directory still grows once every input has been seen; the metrics server's open files or threads grow; goroutines or open files grow in one process; a killed run's scratch is not swept |
| `cmp-ha` | the documented two-replica, PDB values for the `argo-cd` chart rendered by that chart, and the HA tests ([install guide](../install-argocd-plugin/ha.md)); every documented install for the chart and the plain manifests, rendered with several images (`tools/cmp-installs-check.sh`) | the render is not two replicas with a PDB selecting them and the sidecar on a per-pod emptyDir, or a cold or restarted replica emits other manifests, or renders sharing one cache directory are not safe; or the init container that copies `helm` and `kustomize` does not have the repo-server's own image or has more rights than it needs, or the sidecar can write to their volume |
| `cmp-conformance` (W-34 F3) | the built image as a Config Management Plugin sidecar of a real Argo CD, one leg per tested version (v3.4.19, v3.5.13, v3.6.7) on amd64, the current minor (v3.6.7) again on the hosted arm64 runner, and v3.5.13 once more without `CLEARANCE_CMP_TOOLS_DIR`, in a kind cluster: the official `argo-cd` chart with [`docs/examples/argo-cd-repo-server-values.yaml`](../examples/argo-cd-repo-server-values.yaml) (the sidecar and the metrics container; only the placeholders replaced), the image `kind load`ed, and `tools/cmpsmoke` in the cluster as the core and as the git host (smart HTTP) of a gitops repository and a chart repository (`tools/cmp-conformance.sh`); last, the real core and agent with the admission policy in Deny | a Helm, a Kustomize or a plain directory source (the `sources` parameter) or the chart-parameter mode does not sync to Healthy with its objects stamped; a denied change does not show `CMP-REFUSED-DENIED` (with its `hold:` link), a core answer the plugin cannot read `CMP-FAULT-CORE-RESPONSE`, or a chart repository off the allow list `CMP-RENDER-REFUSED` in the Application's `ComparisonError`, or one shows another class's code or syncs; `doctor` in the sidecar has a fail; the metrics container does not serve those runs on `/metrics`; the sidecar's `helm` and `kustomize` are not the files of the repo-server's image, or a chart can write to them; the plugin's render of a source is not Argo CD's own render of it (nine sources, which together use every `helm` and `kustomize` command of the plugin; without the setting, exactly the one that the two Helm versions render differently must differ); on v3.5.13, the recipe in [Before you upgrade Argo CD](../install-argocd-plugin/operating.md#before-you-upgrade-argo-cd), run as it stands there, does not find exactly that one; a version that runs loses its grant to a newer held change: its sync does not end, drift is not corrected, or the held change's wait Job does not run. On a failure the cluster's state and every container's log are uploaded as an artifact. |
| `adopt` | a new application is held from its first version (`tools/chart-install-test/adopt.sh`): the built core, api, agent, plugin and wait images with a real Argo CD in a kind cluster, one leg per tested version on amd64. Applications are created on the plugin with the parameters `adopt` and `sources`, with automated sync and self-heal on: directly, through an ApplicationSet, through an app-of-apps, and selected by the gate rule. Before a new Argo CD minor is named as supported, somebody starts the workflow by hand with `adopt_recorded` on (`gh workflow run cmp.yaml -f adopt_recorded=true`): a last leg then records, without judging, [the first sync in a namespace that is labelled before it](annotation-opt-in.md#a-new-application-held-from-its-first-version) | an object is in the cluster before its change is cleared (also while the agent or the core is down), the source is rewritten before the core holds the pair or to something else than a normal switch writes, a cleared application does not sync by itself, `adopt` beside `app`, `env` and `cluster` is taken, or an opt-out does not give the real source back |

**Each architecture, natively.** The release publishes `clearance-cmp` for linux/amd64 and linux/arm64, and the parts
of the plugin most sensitive to the architecture (the sandbox shim's Landlock and resource-limit system calls, the
process-group and subreaper cleanup) only run for real in the built image. GitHub's hosted arm64 runners are free for
public repositories, so the arm64 legs run on one (`ubuntu-24.04-arm`) rather than under QEMU: under user-mode
emulation the Landlock and prctl calls are the emulator's, not the kernel's, and the sandbox checks would prove
nothing. Every leg first checks that its runner is the architecture it names (`tools/runner-arch.sh`), and the smoke
leg that the image it built is too. The other jobs (upgrade, fuzz, soak, HA) run the Go binary or Go tests, and stay on
amd64.

**The published image itself (I-74).** These gates test an image CI builds for the run and never pushes; the
release's `provider-images` job then builds the multi-arch index that is pushed. So `release.yaml` tests what it
pushed too: once `provider-images` has pushed `clearance-cmp`, the `cmp-published` job
(`.github/workflows/cmp-published.yaml`) takes the pushed index's digest, picks out its linux/amd64 and linux/arm64
images, pulls each by its own digest on a runner of that architecture, checks the image is that platform and carries
the release's version label, and runs `tools/cmp-smoke.sh` on it (`cmp-published-smoke (amd64)` and
`cmp-published-smoke (arm64)`). The `release` job, which publishes the GitHub Release, needs it. **The image is already
in the registry when this runs, and a failure cannot un-push it: what a failure stops is the GitHub Release**, so the
tag never becomes a release, its notes never list the digest, and the failure is in the release run for anyone who
looks. The charts pushed in the same run (they need `provider-images`, not this job) stay pushed as well. Recover by
fixing the cause and cutting the next patch version; deleting the failed tag's image and charts from the registry is a
manual step for the maintainer. To run the check against any pushed index by hand (a past release's, to check the
workflow itself), dispatch `cmp-published` with the image repository, the index digest and the version label.

Building once, testing the per-arch images, then pushing those same bytes was the other way to close the gap. It was
not taken: the push step would have to carry the index, its SBOM and provenance attestations and the keyless signature
from a locally exported OCI layout to the registry without rebuilding, which is more moving parts than the build-and-push
action it replaces, and it would still not test the registry round trip a user's pull goes through. Testing the pushed
digest tests exactly what `docker pull` of the release returns.

The upgrade and soak fixture (`tools/cmp-fixture.sh`) is a real git checkout with three value files and a kustomize
directory, a chart repository with three tags served by `git daemon`, the fake core (`tools/cmpsmoke`) and the helm and
kustomize the image ships. The go job's own fuzz step leaves these two packages to `cmp-fuzz`.

Two bounds came out of the soak work: the cleared-tree cache had none (every new tree added a file for the pod's life;
now at most 4096, the oldest written going first), and a run killed before its cleanup (SIGKILL: Argo CD's exec timeout,
an OOM kill) left its render scratch on the `/tmp` emptyDir, which outlives the container, until the pod was replaced
(now a later render removes any `clearance-render-*` or `clearance-lookup-*` directory older than 10 minutes, past any
live run's 80 s).
