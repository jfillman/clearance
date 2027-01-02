---
summary: "The Argo CD plugin's parameters and settings, its caches and last-known-good store, the benchmarks CI runs, and parity with the Tekton check."
brief: >-
  The tenant-onboarding ApplicationSet sets the plugin's parameters as strings, and the page lists each with its
  default and effect. The plugin keeps three caches and a last-known-good store under one cache directory, whose
  behaviour on a read-only root is described in detail. A benchmark job runs on pull requests only. The closing
  section compares the plugin with the Tekton check on a recorded sample application and states what is not yet
  the same.
audience: [operate, author]
depth: 3
component: gate
---

# The Argo CD plugin: settings, benchmarks and parity

## Parameters and settings

The tenant-onboarding ApplicationSet sets the plugin's parameters (all strings; Argo CD gives them to the plugin as
`PARAM_<NAME>`): `app`, `env`, `cluster`, `chartRepo`, `chartRevision`, `chartPath`, `valueFiles` (comma-separated,
paths in the gitops repo), `valuesJson`, `kustomizeDir`, and optionally `clusterScopedKinds`. The sidecar's
environment: `CLEARANCE_URL`, `CLEARANCE_TOKEN_FILE` (default `/var/run/secrets/tokens/clearance`, read on every call),
`CLEARANCE_WAIT_IMAGE`, `CLEARANCE_WAIT_HOST_ALIAS` (`ip=host`, for the Job's pod when the core is on another cluster),
`CLEARANCE_WAIT_TIMEOUT`, `CLEARANCE_CMP_CALL_TIMEOUT` (how long one call to the core may take, default 20 s),
`CLEARANCE_CMP_NETNS`, `CLEARANCE_CMP_CACHE_DIR`, `CLEARANCE_CMP_CACHE_TTL`, `CLEARANCE_CHART_REPOS` and the cache
settings [below](#caches). The install guide has every setting in one table: [install-argocd-plugin.md](../install-argocd-plugin/settings.md#every-setting).

**`app`, `env` and `cluster` are trusted input.** The plugin registers the change under exactly these values, and the core decides from
them whether the change needs a check at all. Nothing in the rendered tree can set them, but whoever can write the Application's
`spec` can: in an app-of-apps, that is everybody who can merge to the parent's repository. Review those edits as you review a change
to production, and limit who may update an Application in the cluster. The agent is a second check: in a protected namespace it writes
no grant from a clearance that [does not fit the namespace](argo-agent.md#a-clearance-must-fit-the-namespace).

### Caches

Three caches, and the last-known-good store, live under `CLEARANCE_CMP_CACHE_DIR` (default `/tmp/clearance-cmp-cache`; the sidecar's root is read-only
and `/tmp` is writable). Each is a speed-up that can only lose a hit, never change what is emitted: a damaged or
doubtful entry is discarded and the work is done again.

| Cache | Skips | Keyed by | Lives |
| --- | --- | --- | --- |
| **Chart fetch** (`charts/`) | the `git clone` (about nine tenths of a render) | the allow list's spelling of the repository and the **commit the tag resolves to now** | until evicted (bounds below) |
| **Pre-render** (`renders/`) | the fetch, `helm` and `kustomize` (never the decision) | a hash of every input of the output (below) | the rendered bytes are reused until the clearance's `expiresAt`, and at most `CLEARANCE_CMP_RENDER_CACHE_TTL` |
| **Cleared tree** (`*.json`) | the core call, after a render | app, environment, cluster and tree digest | `CLEARANCE_CMP_CACHE_TTL` (2 min), and the outage policy above; at most 4096 entries, the oldest written going first |
| **Last-known-good** (`lkg/`, off by default) | a failed render, after a plugin fault or an unavailable dependency only; never the decision | the pre-render key less the plugin's version, its tools' and the sandbox mode | until evicted (1024 entries, 256 MiB) or a hold or denial of the tree |

**Chart fetch cache.** Every render asks the remote what the pinned revision is (`git ls-remote`, one round trip), so a tag
that moved is a different key and is fetched; the tag's name is never a key. An entry is the checked-out tree (no `.git`)
plus `meta.json` (repository, commit, a digest of every file with its executable bit, every link target, and the tree's
size). It is written once into a temporary directory beside the cache and renamed to its key; two renders of one commit
take a file lock, so it is fetched once. The clone goes into the render's own scratch directory and is then copied into the cache (a cache that cannot be written never fails a render); publishing, discarding and eviction happen under one directory lock, and a rename onto an entry that exists loses to it. It is never edited. On use
the render copies the tree into its own scratch directory and hashes the bytes in the same pass: a digest that is not
`meta.json`'s, a `meta.json` that is not the key's repository and commit, or any read error discards the entry and
fetches again. Helm therefore reads a private copy of exactly the verified bytes, which neither an eviction nor Helm can
alter in the cache. The checks that Helm and kustomize only read inside the repository (symlinks, value files) still run
on every render, on the copy. Bounds: `CLEARANCE_CMP_CHART_CACHE_MAX_BYTES` (default 512 MiB, the trees' total) and
`CLEARANCE_CMP_CHART_CACHE_MAX_ENTRIES` (default 32); past either the entry used longest ago goes first. Either set to 0
turns the chart cache off. If the lookup fails or says nothing, the render clones as before and stores what it got under
the commit it really has. A checkout larger than the byte bound is used for that render and not kept; a cache that cannot
be written (read-only, full) never fails a render, which then clones for itself as before. The 256 lock files
(`lock-xx`) are stable and never removed.

**Pre-render cache.** The key is a hash of the Application (name, destination namespace, project, app, environment,
cluster), `ARGOCD_APP_REVISION`, the resolved chart commit (the same lookup), every plugin parameter, the destination's
Kubernetes version and API versions, the core's URL and the plugin's version (with
`CLEARANCE_CMP_TOOLS_DIR` also the state of the
[tools directory](../install-argocd-plugin/settings.md#helm-and-kustomize-from-argo-cd-optional)). The value is the emitted stream, already
stamped, the change id, and **the registration request** a fresh render of these inputs sends. The cache skips the clone,
Helm and kustomize; **it never decides**. A hit is handled like this:

| On a hit | The plugin | Core call |
| --- | --- | --- |
| the tree cache says cleared, same change, within `CLEARANCE_CMP_CACHE_TTL` (2 min) | serves the stored stream | none (as before the cache) |
| otherwise, the core answers `cleared` with the change the stream is stamped with | refreshes the tree cache, serves the stored stream | one, with the stored request |
| `cleared` as another change, `holding`, `denied`, or any other state | drops every render of the tree and renders in full: a hold emits the wait Job, a denial refuses | one, then the full render's own |
| the core is unreachable | the outage policy above: served only for a tree whose cached tier is `allow-and-record`, otherwise an outage hold | one (failed) |

Net effect: an unchanged, cleared app skips the clone, Helm and kustomize. **The core is asked exactly as often as before
this change for an app whose clearance holds** (not at all inside `CLEARANCE_CMP_CACHE_TTL`, once after it), and **no
decision is cached longer than before** (`CLEARANCE_CMP_CACHE_TTL` still bounds it). When the core does not confirm the
entry (another change, a hold, a denial) the confirmation is followed by the full render's own registration: two calls
that render, as without the cache, would have made one. The sandbox mode (`CLEARANCE_CMP_NETNS`) is part of the key.
`CLEARANCE_CMP_RENDER_CACHE_TTL` (default 15 minutes; 0 turns it off) bounds only how long rendered bytes are reused, and
never past the clearance's `expiresAt`. A hold or a denial is never stored; one also drops every entry of the same app,
environment, cluster and tree (whatever its key) and refuses a cleared answer that was already in flight when the
decision was recorded. The stream is checked against its recorded SHA-256 on every read. At most 256 entries are kept
(least recently used first) and one stream may be at most 8 MiB. **Not cached:** the generic mode (`PARAM_SOURCES`),
whose sources have no resolved commit without fetching them, and any run whose `ARGOCD_APP_REVISION` is not a full
commit or whose chart tag did not resolve.

**Last-known-good (hardening F5).** Off by default (`CLEARANCE_CMP_LAST_KNOWN_GOOD=on`). A plugin fault or an
unavailable dependency before the decision, for an Application whose inputs are exactly those of a render already
cleared, is answered with that render once the core confirms the same change (the pre-render cache's `serveRender`, so
exactly the same decision path: the tree cache within its TTL, else one call with the stored request, the outage
policy when the core is down); a render error or a refusal never falls back, and a run with no entry fails closed.
The key leaves out the plugin's own version on purpose: a plugin upgrade that breaks rendering is the case it is for.
When git or the chart host cannot be reached at all, the tag cannot be resolved; the entry used is then the one for
the commit this tag last resolved to when these exact inputs were cleared (a pointer the cleared render writes,
checked by rehashing), so a tag moved during the outage is seen when the host is back. Its store has its own bounds,
separate from the pre-render cache's 256 entries and 15 minutes, and a pre-render hit marks the entry used. Every
serve is logged (`LAST-KNOWN-GOOD served`, with the fault's code) and counted (`lkg/served`, reported by `doctor`). On
the default `/tmp` emptyDir the store is lost when the pod restarts. Full rules:
[install-argocd-plugin.md](../install-argocd-plugin/settings.md#last-known-good-optional-off-by-default).

**What a warm render still costs.** Every render asks the remote what the tag is (`git ls-remote`), because that is how a
moved tag is seen. Measured from a laptop against GitHub (a typical chart): an uncached render 1.4 s, a warm one 0.8 to
1.0 s, `ls-remote` alone about 0.85 s, so the lookup is now most of a warm render. Caching the tag-to-commit answer is a
separate decision (it trades the moved-tag guarantee for time) and is not done here. The summary line on stderr reports
`chart-cache=hit|miss|off` for the render.

**Where a chart may come from.** Behind the gate Argo CD does not fetch the chart, the plugin does, so the AppProject's
`sourceRepos` no longer apply to it. `CLEARANCE_CHART_REPOS` (repository URLs, comma or white-space separated) is the
platform's list, and the plugin refuses, before it fetches anything, a `chartRepo` (or, in the generic mode, any source
repository) that is not on it. It is an environment variable of the sidecar, set per cluster by the platform, and
deliberately not a plugin parameter: the parameters are built from values the tenant writes, and
this list is the check on them. URLs are compared after normalising: scheme and host lowercased, user and default
port dropped, `git@host:o/r` read as ssh, one trailing `/` and `.git` dropped; the path keeps its case. A local path,
`file://`, `ext::`, an option, a query, or a `..` / `.` / empty path segment is refused whatever the list says. The
Application's own source repository (`ARGOCD_APP_SOURCE_REPO_URL`, which Argo CD already matched against the project)
counts as listed once a list is set; with no list nothing is fetched, that repository included, so there is one rule.
There is no wildcard and no default: a sidecar with no list fetches no chart (the Application shows a comparison error
naming `CLEARANCE_CHART_REPOS`), and an entry that is not a repository URL stops the plugin at start. IPv6 literals keep
their brackets in the comparison; `.git` is dropped for git URLs only (it is part of an OCI name); a Helm repository at a
host root (`https://charts.example.test`) is allowed when listed. An OCI registry is listed as `oci://host/path` and
only the generic mode fetches one. What git or Helm is given is the list's own string for the matched repository, never
the app's spelling of it, so a difference between this comparison and git's reading of a URL cannot reach an unlisted host.

The list covers the plugin's own fetches. Everything after them runs with the network off, by the environment and not
by parsing: a Chart.yaml, Chart.lock or kustomization inside an allowed source can name any repository or base, and
Helm and Kustomize read those files in their own ways, so the plugin does not try to. Each `helm template`,
`helm dependency build --skip-refresh` and `kustomize` command gets `GIT_ALLOW_PROTOCOL=none` (git, which kustomize
runs for a remote base, refuses every transport), `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (both cases) set to a
closed local port with `NO_PROXY` empty (Helm's repository, index, package and OCI requests and Kustomize's HTTP
resources cannot connect), and `HELM_REPOSITORY_CONFIG`, `HELM_REPOSITORY_CACHE` and `HELM_REGISTRY_CONFIG` pointing at
empty files (no stored repository or credential). A dependency or base that is not on disk fails the render, which Argo
CD shows as a comparison error: vendor the chart under `charts/`. In the generic mode only, a `file://` dependency inside the source is also
accepted: it is packaged into `charts/` offline (so it mixes with vendored ones) after its version is checked against the
constraint in Chart.yaml. The chart-parameter path (`chartRepo`) does not stage anything: its chart's dependencies must be
vendored under `charts/`. Helm and Kustomize follow symlinks (verified for
`helm template`), so before any of them runs every tree they read (the cloned chart, a `file://` dependency about to be
packaged, the kustomize directory, each value file) must resolve inside the repository it came from; a link to a host
file is refused. Not covered: a
fetch the plugin makes itself is as wide as the repository the platform listed (a Helm index may name a package URL on
another host), and a tool that ignores the proxy variables (the namespace below closes that for
the render steps). The first gap also exists on the plain Argo CD path (the repo-server) for apps not behind the gate;
the plugin does not close it for gated apps either: the namespace restricts render traffic only, and `git` and `helm pull` stay outside it.

**Private network namespace.** The proxy settings do not stop a render from reaching loopback: Go clients (Helm,
Kustomize) never proxy `localhost` or `127.0.0.1`, so a chart or kustomization could still reach Argo CD repo-server
ports and any other service on the pod's loopback. So each `helm template`, `helm dependency build` and `kustomize` command
(every command `argosrc.NetworkOffFor` selects) can be started with `CLONE_NEWUSER|CLONE_NEWNET`, the current uid and
gid mapped to themselves: the process sees one interface, a loopback that is down, and nothing else, so no address is
reachable, the pod's own 127.0.0.1 included. The plugin itself keeps the network (it reaches the core and clones the
allow-listed chart outside the namespace; `git` and `helm pull` are not sandboxed). It needs no capability, which is
why it is a user namespace and not `CAP_SYS_ADMIN`. The loopback is left down on purpose: Helm and Kustomize need no
local service. A network namespace isolates IP networking and abstract UNIX sockets, not pathname UNIX sockets: the
cmp-server socket (under `/home/argocd/cmp-server/plugins`) stays reachable by a render running as the same uid, and
needs its own access control.

`CLEARANCE_CMP_NETNS` sets the policy; the values are exact and anything else stops the plugin at start:

| Value | Namespace can be created | Namespace refused |
| --- | --- | --- |
| `try` (default, also unset) | renders inside it | renders without it; one warning line on stderr at the first fallback in the process, naming what was refused and how to get isolation |
| `require` | renders inside it | refuses to render (fails closed), naming the missing capability; the tool never runs |
| `off` | never attempted | never attempted |

The kernel is probed once per process and the answer remembered, so a refused kernel is not retried per subprocess.
The state is in the summary line on stderr, `clearance: <app>/<env> rendered ..., netns=on|unavailable|off`: `on` is
isolated, `unavailable` is `try` that fell back, `off` is the setting. On a platform without namespaces (the parity
tool on a laptop, the unit tests on macOS) the state is `unavailable`; the sidecar image is Linux only.

*Sidecar requirements.* The default needs nothing from the node: where the namespace is refused the render runs as
it did before. To be isolated, and to be sure of it with `require`, creating the namespace needs unprivileged user
namespaces: the container's seccomp profile must permit `unshare`/`clone` with `CLONE_NEWUSER` and `CLONE_NEWNET`, and
the node kernel must allow them (`user.max_user_namespaces` above 0; on Ubuntu 24.04 and later,
`kernel.apparmor_restrict_unprivileged_userns` must not block the container). The runtimes' `RuntimeDefault` seccomp
profile blocks these calls without `CAP_SYS_ADMIN`, so the `clearance-cmp` container needs a seccomp profile that
allows them (a `Localhost` profile that adds those two calls to the default; `Unconfined` also works but drops every
other filter). Nothing else changes: it still runs non-root, with all capabilities dropped and privilege escalation
off. A cluster that has done this sets `CLEARANCE_CMP_NETNS=require`, so a node that stops allowing it fails the render
instead of silently losing the isolation.

**Filesystem sandbox and render limits (S3, X6, X7).** A bare environment keeps the clearance token out of a step's
variables, but not out of its reach: the token is a file the sidecar's user can read, and every `git`, `helm` and
`kustomize` runs as that user. So every step is started through the binary's own shim, which applies, before the tool's
first instruction:

- **Landlock** (unprivileged; Linux 5.13+ with Landlock active; containerd's and Docker's `RuntimeDefault` seccomp profiles
  allow its calls): the step reads only `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/proc`, `/sys`, `/dev`, `HOME`, its tool's
  directory and the plugin's source directory, and reads and writes only its render's scratch directory. The token's
  directory, the service-account directory and everything else under `/var` and `/run` answer `EACCES`, for the step and
  everything it starts; Landlock also refuses it `ptrace` access to the plugin (`/proc/<plugin>/mem`, `environ`). A root that
  would contain the token is never granted, and a `CLEARANCE_TOKEN_FILE` under one of the fixed roots stops the plugin at
  start. `CLEARANCE_CMP_FS_SANDBOX` is `try` (default: use it when the kernel has it, else render without it and warn
  once), `require` (refuse to render without it) or `off`. The summary line ends `fs-sandbox=on|unavailable|off`.
- **Limits**: a wall time for the whole render phase (`CLEARANCE_CMP_RENDER_TIMEOUT`, 30 s, slot wait included; the chart tag lookup before it has 5 s), per step
  CPU (`RLIMIT_CPU`, 30 s), memory (`RLIMIT_DATA`, 512 MiB, and `GOMEMLIMIT` at three quarters of it for the Go tools),
  stdout (32 MiB, also the bound on the rendered manifests), the render's scratch directory (512 MiB, measured after
  every step; one file is bounded by `RLIMIT_FSIZE`), and renders at once in the sidecar (`CLEARANCE_CMP_MAX_RENDERS`, 4,
  file-lock slots under the cache directory, waited for with a jittered backoff). Going over one stops the render with
  an error code that names the bound and the setting that raises it: `CMP-RENDER-LIMIT-CPU`, `-MEMORY`, `-OUTPUT` and
  `-TEMP` are render errors (the same inputs reach them again, so last-known-good never answers them);
  `CMP-FAULT-TIMEOUT` (the wall time) and `CMP-FAULT-BUSY` (no slot in time) are faults: nothing syncs, unless
  last-known-good is on and serves the same, already cleared render after the core confirms it.
- **Calls to the core** are retried once after a failure that is safe to repeat, after a jittered wait (125 to 250 ms).
  The startup check reserves the lookup, the render's wall time and both attempts inside the plugin's 80 s, and the
  render's deadline always leaves the final call that whole budget (a render that starts late, after a slow
  pre-render confirmation, is cut short instead), so an unreachable core is an outage (and the outage policy's cache
  applies), never a deadline.
- **Containment of the step's processes**: each step is a process group of its own, killed when the step returns or
  is stopped, and the plugin is a child subreaper that runs its steps one at a time and kills and reaps every child
  after each, so a descendant that calls `setsid` (with any environment) is re-parented to it and killed after the step
  as well. The `parity` tool does not sweep. Whether a step is retried without Landlock is decided only by the shim's setup channel (a pipe it closes
  before exec), never by the tool's output or exit status. Landlock ABI 3+ (Linux 6.2+) also refuses truncation outside
  the scratch directory; `doctor` warns on an older ABI.

The defaults, how they were sized and what is real or best-effort are in the install guide's
[render limits](../install-argocd-plugin/settings.md#render-limits-and-the-filesystem-sandbox).

Paths and the chart tag are validated (relative, no `..` segment, no leading `-`).

Images: `providers/argocd/cmp/Dockerfile` (Red Hat UBI 9 minimal, pinned by digest, with git from its packages and helm and kustomize pinned and checksum-verified, the static
binary, `plugin.yaml` and `plugin-canary.yaml`; uid 999) and `providers/argocd/wait/Dockerfile` (distroless static). Both build from the
repository root; the release workflow publishes both (`ghcr.io/<owner>/clearance-cmp` and `clearance-wait`, where `<owner>` is the
repository owner in lower case).

**Install guide and preflight.** [Installing the Argo CD plugin](../install-argocd-plugin.md) is the step-by-step install for any
Argo CD (the sidecar's Helm values and manifest patch, every setting and parameter, an ApplicationSet pattern, turning it
off, troubleshooting by error message, upgrade and rollback). `clearance-cmp doctor` is its preflight: run in the
sidecar (`kubectl -n argocd exec deploy/argocd-repo-server -c clearance-cmp -- clearance-cmp doctor`) or anywhere with the
same environment, it prints one line per check (`ok`, `warn` or `fail`, with the fix) and exits 1 if any fails. It reports
every settings problem at once (the rules are `ParseConfig`'s; the per-run `ARGOCD_APP_*` and `PARAM_*` variables are not
required), the token file (exists, readable, non-empty, mode; the content is never printed), the core (`GET /healthz`, then
an authenticated read of a change that does not exist, `GET /v1/clearances/{id}`: 404 is an accepted token, 401 a rejected
one; it cannot register anything, and it cannot show the principal is a verifier, which the core checks at registration),
the chart allow list (non-empty, each entry through `NormalizeRepo`), the cache directory (one probe file, removed), git,
helm and kustomize with their versions, the network namespace (`on`, `off` or `unavailable`; `unavailable` fails only under
`CLEARANCE_CMP_NETNS=require`) the chart cache (on or off, its bounds, and a warning when the cache volume's free space is below the byte bound), the pre-render cache's TTL, and the plugin socket directory and cmp-server binary (a warning outside the sidecar). It
writes nothing outside the cache directory. The smoke test runs it in the built image (below).

## Benchmarks {#benchmarks-w-34-p4}

`.github/workflows/cmp.yaml` has a seventh job, `cmp-bench`, that runs only on pull requests (`release.yaml`'s call of
the workflow skips it, so it is **not a release gate**). It runs the plugin's benchmarks on the pull request's head and
on its merge base, on the same runner in one job, and compares them with
[benchstat](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat) (pinned by version in the workflow). The comparison is
in the job summary and uploaded as the `cmp-bench` artifact (the raw output of both sides, benchstat's table and csv,
the verdict).

| Benchmark | What it times |
| --- | --- |
| `BenchmarkGenerateWarm` | a whole run answered by the pre-render cache: `Canonical`, the tag lookup, the cache key, the cached entry and the stamped stream |
| `BenchmarkGenerateCold` | a whole run that renders, from empty caches: a chart the fake clone writes, the recorded helm output, `Canonicalize`, the core's answer, the stamped stream |
| `BenchmarkGenerateHeld` (hook, both) | a run whose change is held, with the PreSync wait Job alone and with [the second one](second-wait-job.md); `out-B` is the size of the output |
| `BenchmarkGenerateGeneric` | the same for the generic mode (`sources` parameter) |
| `BenchmarkClearedTreeCacheLookup` | `Cache.Get`, the cleared-tree cache lookup every run makes before it asks the core |
| `BenchmarkParseConfig`, `BenchmarkCanonical`, `BenchmarkCanonicalize` | the parameters read into a `Config`; the repository check before anything is fetched; the tree and per-object digests of a recorded render |
| `BenchmarkRenderChartParameters`, `BenchmarkRenderKustomizeDir` | `Render` in the chart-parameter mode, without and with a kustomize directory |
| `BenchmarkRenderSourcesHelm` | the generic mode's resolution of a Helm chart with `$ref` value files |
| `BenchmarkRenderHelmSource`, `BenchmarkRenderKustomizeSource`, `BenchmarkRenderDirectorySource`, `BenchmarkParseSources` | `internal/argosrc`: one source of each type resolved, and the `sources` parameter parsed |
| `BenchmarkRender` (cold, chart-cached, unchanged), `BenchmarkOSRunStep` | the existing ones: the chart cache's three cases, and one real process start |

They use the parity fixtures and the fakes the unit tests use for git, helm, kustomize and the core, so there is no
network and no tool process: what they time is the plugin's own work (parsing, hashing, the cache files, the stamping),
and `BenchmarkOSRunStep` is the one that starts a process. They are in `bench_test.go` of each package; run them with
`go test -run '^$' -bench . -benchmem ./providers/argocd/cmp ./internal/argosrc`, and compare two builds the way the job
does with `tools/cmp-bench.sh BASE_REF OUT_DIR`.

**How the comparison is made.** `tools/cmp-bench.sh` checks out the merge base in a worktree and copies the head's test
files over it, so both sides run the same benchmark code and only the product code differs (a benchmark a pull request
adds is compared too; if the head's tests do not compile against the merge base the job warns and compares only what the
base has). It builds each side's test binary once and runs the two alternately six times (`-test.count 1`, `-benchmem`,
`-test.benchtime 300ms`), so a drift in the runner's speed lands on both sides, and gives benchstat six samples of each.

**The threshold: +25% on time/op or allocs/op, p < 0.01, and again on a second measurement.** A benchmark is past the
bar when benchstat reports it significantly different (its Mann-Whitney U test, alpha 0.01) and more than 25% worse in
`sec/op` or `allocs/op`. B/op is shown but does not fail the job (it follows allocs/op). A benchmark past the bar is then
measured again, alone, with twelve samples of each side instead of six, and the job fails only if it is past the bar
again. The three conditions are there because of the runner: on a shared one a neighbour's load moves single samples by
tens of percent or more, so a large delta that is not significant is noise and is ignored; a significant delta of a few
percent is real but too small to tell from a runner that is a little faster or slower between the two halves of the job,
so it is shown and not failed; and with about thirty comparisons a run, a bar at p < 0.05 fails by chance every few
runs. The first run of this job on the pull request that added it, with the same product code on both sides and
alpha 0.05, did exactly that (`Render/unchanged`, +43% at p = 0.04, a spread of 430% in the head's six samples); hence
alpha 0.01 and the second measurement. 25% is wide on purpose: the benchmarks are in microseconds to milliseconds, and
the benchmarks that touch the file system (the cache and the cold ones) vary the most. Allocation counts do not depend on
the runner at all, so an allocs/op regression is reliable evidence even at a smaller delta; tighten that threshold
separately when the history shows it never flakes. The job's first weeks should tell whether 25% is right: lower it in
the workflow (`THRESHOLD`) when the table shows the noise well under it, or make the job a release gate only after it
has gone a while without a false failure. `THRESHOLD` is one value for every benchmark, so raising it for one that
cries wolf would loosen the check for all of them: an exception for one benchmark is a change to `tools/cmp-bench.sh`,
or the removal of that benchmark.

**What the noise looked like.** Two runs of the job on `ubuntu-latest` runners (4 vCPU Xeon), on this pull request, where
head and merge base have the same product code, so every difference between the two sides is noise. In both, the
allocation counts of the two sides were identical, and the medians of the two sides differed by at most 6% on the
benchmarks benchstat could compare. The spread within a side differed a great deal between the runs: in the first, up to
+-50% for the benchmarks that touch the file system (`RenderHelmSource`, `GenerateGeneric`, `RenderKustomizeDir`) and
+-87% in the worst case (one benchmark, `Render/unchanged`, passed the bar by chance there, which is why the job now has
alpha 0.01 and the second measurement); in the later one, +-1% to +-12% for nearly all and +-31% for the worst two. The
absolute times differ between runners as well: `ParseConfig` was 190 us on one and 378 us on the other. That is why a
stored baseline would be useless and the job compares the two sides of one run. Six samples of a spread like the first
run's cannot show a 25% difference as significant, which is the point of the bar, and it also means the job will not
notice a real 25% regression of a file-system-bound benchmark until the change is bigger; the pure-CPU benchmarks and the
allocation counts are the sharp ones.

Baseline of the first run (`ubuntu-latest`, median of six, merge base side):

| Benchmark | time/op | allocs/op |
| --- | --- | --- |
| `ParseConfig` | 190 us | 869 |
| `Canonical` | 1.85 us | 12 |
| `Canonicalize` | 1.36 ms | 8511 |
| `ClearedTreeCacheLookup` | 7.7 us | 18 |
| `GenerateWarm` | 166 us | 194 |
| `GenerateCold` | 2.43 ms | 9757 |
| `GenerateGeneric` | 2.74 ms | 11970 |
| `RenderChartParameters` | 595 us | 426 |
| `RenderKustomizeDir` | 630 us | 476 |
| `RenderSourcesHelm` | 995 us | 2731 |
| `RenderHelmSource` (argosrc) | 324 us | 457 |
| `RenderKustomizeSource` (argosrc) | 206 us | 339 |
| `RenderDirectorySource` (argosrc) | 310 us | 914 |
| `ParseSources` (argosrc) | 4.8 us | 28 |
| `OSRunStep` | 20.2 ms | 152 |

These are for orientation, not limits: the job compares the two sides of each run and never reads a stored number.

## Parity with the Tekton check, and what is not yet the same

`providers/argocd/cmp/testdata/parity-gate-api` holds a sample application's `prod` values, a recorded `helm template`
and the digests a CI render check's own Python code (`tekton_digest.py`, verbatim from the task) computes
for it. `TestParityWithTheTektonGateRender` holds the plugin's tree and all six object hashes to them. Three
differences remain, none in this repository to close:

1. **The release name.** The Tekton task renders with `helm template "${APP_NAME}"` (`my-app`); Argo CD, and the
   plugin, use the Application's name (`my-app-prod`), and the chart stamps `app.kubernetes.io/instance` from it.
   The trees differ (`TestTheTektonTaskTodayRendersADifferentTree` pins this). Until the task renders with
   `<app>-<env>`, a PR's clearance is not found by tree at sync time. G-ARGO-8 (the CI check's task).
2. **The platform values.** The ApplicationSet gives the chart `observability` (namespace, instrumentation, runtime);
   the task's injected values do not. A tenant with those set renders differently in the two. Same fix.
3. **Only the diff is registered.** A PR registration lists the changed objects; `ClearanceGrant.spec.objects` is to
   hold every object of the cleared tree. The plugin's own registration lists all of them (every object is `added`),
   so a tree first seen by the plugin is complete; a tree the Tekton task cleared is not, and the grant's other
   objects need the full list (G-ARGO-2/3/6: the grant feed or a `GET` for the tree's objects).

Not built: `release.id` on the registration (the request has no such field until C-10's release work lands; the plugin
could read it from the Rollout's release-id annotation), an OCI chart (the chart is a git repository), a private
chart repository's credential, and `--include-crds` and cluster capabilities (`KUBE_VERSION`, `--api-versions`) on
the render, which Argo CD's own Helm passes and the Tekton task does not. The chart parameters keep these
limits; generic mode, below ("Rendering any source"), has all four.
