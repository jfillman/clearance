---
summary: "Every environment variable of the Argo CD plugin sidecar, the optional last-known-good fallback, render limits and the filesystem sandbox."
brief: >-
  Settings are environment variables of the sidecar container, set by whoever runs the platform. This page has the
  table of every setting with its default, then last-known-good (off by default), which can answer a plugin fault
  or an unavailable dependency from a render the core had cleared, and the limits and filesystem sandbox that
  every git, helm and kustomize step runs under.
audience: [operate]
depth: 3
component: gate
---

# The Argo CD plugin: settings, last-known-good and render limits

## Every setting

Settings are environment variables of the **sidecar container**. They are set by whoever runs the platform: a plugin
parameter would not do, because parameters come from values a tenant writes.

| Name | Required? | Default | What it does |
|---|---|---|---|
| `CLEARANCE_URL` | **yes** | none | The core's http(s) URL, with no credentials, query or fragment. |
| `CLEARANCE_TOKEN_FILE` | no | `/var/run/secrets/tokens/clearance` | The projected token, read on **every** call, so a rotated token is used at once. |
| `CLEARANCE_CHART_REPOS` | **yes, in practice** | none | Repository URLs a chart may be fetched from, separated by commas or white space: `https://`, `http://`, `ssh://`, `git://`, `git@host:o/r`, or `oci://host/path` for a registry. No wildcard and no default: unset, **every chart is refused** (a comparison error names this variable). An entry that is not a repository URL stops the plugin at start. The Application's own source repository counts as listed once a list is set. |
| `CLEARANCE_WAIT_IMAGE` | when a change can be held | none | The image of the injected PreSync wait Job (`clearance-wait`). Unset, a held change is refused with a message naming it. |
| `CLEARANCE_WAIT_HOST_ALIAS` | no | none | `ip=host[,host]`: a `hostAlias` for the wait Job's pod, when the core's name does not resolve in the destination cluster. |
| `CLEARANCE_POD_IDS` | no | `fixed` | The wait Job's user and group IDs, the same two values as the charts' `podSecurity.ids`. `fixed`: uid and gid 65532. `platform`: `runAsUser`, `runAsGroup` and `fsGroup` are omitted so the platform assigns them (OpenShift `restricted-v2`); every other hardening setting stays. Set it with the agent chart's `podSecurity.ids`: the admission policy and the agent's scan expect the same form. Any other value stops the plugin at start. |
| `CLEARANCE_WAIT_SYNC_JOB` | no | `on` | `on` gives a held change [a second wait Job](../gate/second-wait-job.md) that is no hook, for the syncs that run no hooks, such as self-heal. It needs the `clearance-argocd-agent` chart 0.81.0 or later. `off` leaves only the PreSync Job, for an older agent chart: then only the admission policy in Deny stops such a sync. Hard-refresh the Applications after a change of the setting. Any other value stops the plugin at start. |
| `CLEARANCE_WAIT_TIMEOUT` | no | `24h` | How long the wait Job waits for a person (a Go duration). |
| `CLEARANCE_CMP_CACHE_DIR` | no | `/tmp/clearance-cmp-cache` | The root of all three caches: the cleared-tree files (`*.json`), `charts/` and `renders/`. Must be writable. See the sizing note below. |
| `CLEARANCE_CMP_CACHE_TTL` | no | `2m` | How long a cleared, unchanged render is answered from the cache before the core is asked again. Never served past the clearance's own expiry, or for the version that runs longer than that, past its token. |
| `CLEARANCE_CMP_RENDER_CACHE_TTL` | no | `15m` | How long a rendered, stamped stream is reused without cloning or running helm and kustomize (the pre-render cache, under `renders/`). Never past the clearance's own expiry, and a hold or denial is never stored. `0` (or `0s`) turns it off. Chart mode only: the generic `sources` mode is not cached. |
| `CLEARANCE_CMP_CHART_CACHE_MAX_BYTES` | no | `512Mi` (536870912) | Total size bound of the chart fetch cache (`charts/` under the cache dir). The entry used longest ago is evicted first. `0` turns the chart cache off. A single chart larger than the bound is used for that render and not kept. |
| `CLEARANCE_CMP_CHART_CACHE_MAX_ENTRIES` | no | `32` | Number of charts kept. `0` turns the chart cache off. |
| `CLEARANCE_CMP_CALL_TIMEOUT` | no | `20s` | How long one call to the core may take. A failure that is safe to repeat is retried once, after a jittered wait (125 to 250 ms). Both attempts must fit inside the plugin's time with the render (see `CLEARANCE_CMP_RENDER_TIMEOUT`), so an unreachable core is reported as an outage, and the outage policy's cache applies, not as a deadline. The whole `generate` has 80 s: Argo CD kills a plugin at 90 s (`ARGOCD_EXEC_TIMEOUT`). |
| `CLEARANCE_CMP_FS_SANDBOX` | no | `try` | The filesystem sandbox of the render steps (Landlock). `try`: use it when the kernel has it, else render without it and warn once. `require`: refuse to render without it. `off`: never. Anything else stops the plugin at start. The summary line ends `fs-sandbox=on\|unavailable\|off`. With it on, a `CLEARANCE_TOKEN_FILE` under `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/proc`, `/sys`, `/dev` or `HOME` stops the plugin at start (those are readable by every step). |
| `CLEARANCE_CMP_TOOLS_DIR` | no | none | An absolute path: the directory `helm` and `kustomize` come from, instead of the image's own, so that the plugin renders with the versions of your Argo CD. Beta. Unset, both are the image's. Set, both come from there **only**: when one is missing or cannot be started, the render fails with `CMP-FAULT-TOOL`. A path that is not absolute, or a directory that holds the token file, stops the plugin at start. See [Helm and kustomize from Argo CD](#helm-and-kustomize-from-argo-cd-optional). |
| `CLEARANCE_CMP_RENDER_TIMEOUT` | no | `30s` | Wall time of the whole render phase: waiting for a slot, fetching the chart, helm, kustomize. The chart tag lookup before it has 5 s of its own (an optimisation: no answer in time means the render fetches). The lookup, this, 2 s for the plugin's own work after the render (hashing, the caches, the request), and two attempts of `CLEARANCE_CMP_CALL_TIMEOUT` with the wait between them must stay under 80 s, or the plugin stops at start: with the default 20 s call timeout, at most `32s`. The render's deadline keeps that time free; a render that would start with less left (after a slow pre-render confirmation) is not started and fails as `CMP-FAULT-TIMEOUT`. The 2 s is a margin, not a bound: whatever the work before it took, a call to the core still unanswered 250 ms before the run ends is treated as an outage, so the outage policy decides, never the run's deadline. |
| `CLEARANCE_CMP_RENDER_MAX_CPU` | no | `30s` | CPU time of one step (`RLIMIT_CPU`). At least `1s`. |
| `CLEARANCE_CMP_RENDER_MAX_MEMORY` | no | `512Mi` | Memory of one step: its data segment (`RLIMIT_DATA`), and `GOMEMLIMIT` at three quarters of it for helm and kustomize. At least `128Mi` (helm's Go runtime needs about 96 MiB to start). Bytes, or with `Ki`, `Mi`, `Gi`. |
| `CLEARANCE_CMP_RENDER_MAX_OUTPUT` | no | `32Mi` | Bytes one step may write to stdout, and the size of the rendered manifests. At least `1Mi`. |
| `CLEARANCE_CMP_RENDER_MAX_TEMP` | no | `512Mi` | The render's scratch directory (the chart checkout, generic sources, helm's work). During a step the kernel bounds each file at this size (`RLIMIT_FSIZE`); the directory's total is measured after every step, so a step writing many files can fill the volume before that check stops the render: size the `/tmp` volume for it. At least `16Mi`. |
| `CLEARANCE_CMP_MAX_RENDERS` | no | `4` | Renders at once in this sidecar (1 to 64). Others wait for a slot, inside their wall time. A render answered by the pre-render cache takes no slot. The slots are lock files under `CLEARANCE_CMP_CACHE_DIR/slots`; if that cannot be written the bound is lost with a warning and the render goes on. |
| `CLEARANCE_TRUSTED_KEY_FILE` | no | none | The core's public signing keys, PEM or JWKS (`clearance keys thumbprint --out`), mounted read-only. With a trusted key the plugin acts on a cleared change only with a clearance token signed by it. A file that cannot be read stops the plugin. See [the trust model](../gate/trust-model.md). |
| `CLEARANCE_TRUSTED_KEY_THUMBPRINTS` | no | none | The same, by RFC 7638 thumbprint (`clearance keys thumbprint`), comma separated. The key itself is then read from the core. |
| `CLEARANCE_REQUIRE_TOKEN` | no | `false` | `true` requires a token without a trusted key: it is checked with the keys the core serves, which proves nothing about who answered. A trusted key implies it. |
| `CLEARANCE_TOKEN_ISSUER` | no | `clearance` | The issuer the token must name: the core's `CLEARANCE_TOKEN_ISSUER`. |
| `CLEARANCE_CA_FILE` | no | none | A PEM file of extra root certificates (besides the system roots) for an `https` `CLEARANCE_URL` signed by a private CA. A missing or empty file stops the plugin at start. See [tls.md](../tls.md#client-side). |
| `CLEARANCE_WAIT_CA_CONFIGMAP` | no | none | A ConfigMap (key `ca.crt`) in each destination namespace that the wait Job mounts at `/etc/clearance-ca/ca.crt` as its CA. Unset, the Job trusts the system roots only. |
| `CLEARANCE_STATUS_URL` | no | none | The base URL the wait Job reads the core's `/readyz` from: the core's `<core name>-status` Service, which keeps its endpoints while the core is not ready, so the wait can stop at once with the chain-suspect reason ([gate.md](../gate/plugin.md#the-presync-wait)). Passed to the wait Job as `CLEARANCE_STATUS_URL`. An http(s) URL; set the agent chart's `waitJob.statusURL` to the same value so the admission policy admits it. Unset, the wait reads `/readyz` through `CLEARANCE_URL`. |
| `CLEARANCE_CMP_LAST_KNOWN_GOOD` | no | `off` | `on` turns on the [last-known-good](#last-known-good-optional-off-by-default) fallback for a plugin fault or an unreachable chart host. Exactly `off` or `on`; anything else stops the plugin at start. |
| `CLEARANCE_ARGOCD_GLOB` | no | `3.5` | The glob matcher of a Directory source's `include` and `exclude`: `3.5` for Argo CD 3.2 to 3.5 (gobwas/glob v0.2.3), `3.6` for Argo CD 3.6 (v1.0.0). Set `3.6` when the plugin runs under Argo CD 3.6; the agent chart's `argocd.globEngine` renders it. `3.5` or `3.6`, trimmed; unset, empty or blank selects `3.5`; anything else stops the plugin at start. See [the differences](sidecar.md#prerequisites) above. |
| `CLEARANCE_CMP_MODE` | no | `enforce` | `record-only` registers every render with the core and records the decision it would have taken (coverage `recorded-not-gated`), and never refuses a render or adds the PreSync wait Job; nothing is counted as cleared. Exactly `enforce` or `record-only`; anything else stops the plugin at start. `doctor` reports it as a warning while it is `record-only`. See [gate.md](../gate/plugin.md#record-only-mode-os-3-built-live-check-pending). |
| `CLEARANCE_CMP_LINK_BASE` | no | none | The web UI's base URL: a refusal links `<base>/changes/<id>`. Unset, it links the core's record, `CLEARANCE_URL/v1/clearances/<id>`. An http(s) URL with no credentials, query or fragment. |
| `CLEARANCE_PRODUCT_DOMAIN` | **yes** | none | The product domain (N-7, [product-domain.md](../product-domain.md)). **Required, no default**: unset or blank, the plugin refuses every render (`CMP-FAULT-CONFIG`, exit 2) with the lines to add, serves no last-known-good render in its place, and stays up; `doctor` fails the setting. A new install: `clearancehq.dev` with `CLEARANCE_DOMAIN_STEP=3`. An existing install: the legacy domain by name, which writes the stamp under the legacy prefix only, as before ([upgrade.md](../upgrade/notes-0-69-to-0-75.md#0750-name-the-product-domain-on-every-install)). Set, the stamp's prefixes follow `CLEARANCE_DOMAIN_STEP`. The same value as the agent's `productDomain`. |
| `CLEARANCE_DOMAIN_STEP` | with a new domain | none | The migration step, `1`, `2` or `3` (unset: `1`; ignored with the legacy domain): `1` stamps the legacy prefix, `2` both, `3` the product domain's only. A new install writes `3`, as the agent chart's `domainMigration.step`. |
| `CLEARANCE_APP_LABEL` | no | none | The Application label that names the app a change is registered under, for example `example.com/app`. Unset, the app in a record is the Application's own name, which must then be a DNS label (at most 63 characters; the core requires it): an Application whose name is not one is reported as blocked, with this reason, and is not switched until this names the app. Set, it is that label's value when the Application carries it (the Application's name otherwise). The same setting as the agent chart's `applicationLabels.app`. Resolving the app from the Application's label or name is the agent's behaviour: the plugin registers the `PARAM_APP` it is given and never derives the app, and only accepts and checks this name. On an Application the agent switched, the agent rewrites `PARAM_APP` to the resolved app; on one set up by hand (which the agent leaves alone) the parameter you set is the app, and you update it yourself if the derived name changes. A Kubernetes qualified name; anything else stops the plugin at start. |
| `CLEARANCE_ENV_LABEL` | no | none | The Application label that names the environment, for example `example.com/env`. Unset, there is no environment label: the environment in a record is the destination namespace's (`clearance.hangar.io/environment`), else the agent's `environment`. Set, an Application's label value is its environment, and an opted-in Application whose label disagrees with its namespace's environment is blocked. The same setting as the agent chart's `applicationLabels.env`; resolving the environment from the label or the namespace is the agent's behaviour: the plugin registers the `PARAM_ENV` it is given and never derives it, and only checks the name. On an Application the agent switched, the agent rewrites `PARAM_ENV` to the resolved environment; on one set up by hand (which the agent leaves alone) the parameter you set is the environment, and you update it yourself if the derived one changes. A Kubernetes qualified name; anything else stops the plugin at start. |
| `CLEARANCE_RELEASE_ANNOTATION` | no | none | The annotation a chart renders its release id under, for example `example.com/release-id`. Unset, no rendered object is read for a release id: the release id in a record is the plugin's own stamp (`clearance.hangar.io/release`), which the plugin takes from the value files' `releaseTracking.releaseId` when there is one, and a record has no release otherwise. Set, the plugin reads it from each rendered object's `metadata.annotations` only (never a label): every object that carries it must agree (two different values are no release), and the value is stamped on every object. The agent reads the same annotation and no label either (it reads the plugin's stamp first); a release id that is only a label is not a release id. The two still read different object sets (the agent's scan skips kinds such as Secrets), so a chart that gives different objects different release ids can be recorded differently by each. The key must be the chart's own: a key under `clearance.hangar.io/`, or under the product domain when one is set, is refused at start (the plugin strips those before it reads the chart's annotation). The same setting as the agent chart's `applicationAnnotations.releaseId`. A Kubernetes qualified name (prefix at most 253 characters, name at most 63); anything else stops the plugin at start. |
| `CLEARANCE_CMP_METRICS_DIR` | no | none | The directory each run adds its counts to (`cmp-metrics.json`, under a lock). Unset, nothing is recorded. Set it on the plugin sidecar (and the canary sidecar) and on the metrics container, all mounting one emptyDir. See [Metrics and alerts](operating.md#metrics-and-alerts-optional-off-by-default). |
| `CLEARANCE_CMP_METRICS_ADDR` | no | none | `host:port` that `clearance-cmp metrics` listens on (`/metrics`, `/healthz`). Read by the metrics container only. Unset, the command refuses to start: nothing listens. |
| `CLEARANCE_CMP_NETNS` | no | `try` | `try`: isolate renders in a private network namespace when the kernel allows it, else render without it and warn once. `require`: refuse to render without it. `off`: never attempt it. Anything else stops the plugin at start. The render summary on stderr ends `netns=on\|unavailable\|off`. |

**Sizing the cache.** The chart cache lives under `CLEARANCE_CMP_CACHE_DIR`, which by default is on the `/tmp` emptyDir, so
the volume must fit the bound. The default is 512 MiB of charts plus the pre-render cache (at most 256 streams of at most
8 MiB each) plus the work directory of a render in progress. An emptyDir without a `sizeLimit` is bounded by the node's
disk; with one, set it above `CLEARANCE_CMP_CHART_CACHE_MAX_BYTES` with room to spare, or lower the bound. A full or
read-only cache never fails a render (it clones for itself, as without the cache) but it stops giving hits, and an
emptyDir that goes over its `sizeLimit` evicts the pod. `doctor` warns when the volume's free space is below the byte
bound. The cache is lost when the pod is replaced (an emptyDir outlives a container restart, not the pod); nothing
depends on it. With more than one repo-server replica each pod has its own cache and its own bounds
([more than one repo-server](ha.md)).

**The rule for settings (F8).** No setting is required without a safe default, or a preflight refusal that names it:
0.52.0 added `CLEARANCE_CHART_REPOS` with neither, and every chart behind a sidecar upgraded without it was refused.
`providers/argocd/cmp/settings.go` lists every setting with what it does unset, and `settings_test.go` enforces it:
every `CLEARANCE_*` name the plugin reads is listed and has a row above; a setting with a default parses exactly the
same set to that default as unset (so this table cannot drift from the code); `doctor` names each setting with no
default when it is unset; and the settings with no default are pinned to `CLEARANCE_URL`, `CLEARANCE_CHART_REPOS` and
`CLEARANCE_WAIT_IMAGE`. The audit for this rule found two settings missing from this table (`CLEARANCE_CA_FILE`,
`CLEARANCE_WAIT_CA_CONFIGMAP`, both optional); they are above now.

### Last-known-good (optional, off by default)

`CLEARANCE_CMP_LAST_KNOWN_GOOD=on`. Without it, any failure of the plugin turns every Application it renders from
Synced to Unknown with a `ComparisonError`, even when nothing about the app changed. With it:

| The run | What happens |
|---|---|
| A **plugin fault** (`CMP-FAULT-*`: a panic, a tool that cannot start or is killed, its own I/O, the render's deadline, the sandbox under `require`) or an **unavailable dependency** (`CMP-DEP-*`: git or the chart host cannot be reached, or the clone fails after the tag resolved), before the decision | looks up the render last **cleared** for exactly these inputs |
| an entry exists, and the tree cache says cleared for the same change within `CLEARANCE_CMP_CACHE_TTL` | serves it, no core call |
| an entry exists, and the core answers the stored registration `cleared` as the **same** change | serves it |
| the core is unreachable | the outage policy: served only at tier 0 or 1 with `allow-and-record`, otherwise `CMP-REFUSED-OUTAGE-HOLD` |
| the core says anything else (another change, held, denied) | drops the entry; the fault stands |
| a **render error** (`CMP-RENDER-*`) or a **refusal** (`CMP-REFUSED-*`) | never falls back |
| no entry for these exact inputs | the fault stands (fail closed) |

"These inputs" is everything the output depends on: the Application, the gitops revision (`ARGOCD_APP_REVISION`, a full
commit), the commit the chart's tag resolves to on this run (looked up on the remote, never the tag's name), every
plugin parameter, the destination's Kubernetes and API versions, and the core's URL. Not the plugin's own version: a
plugin upgrade that breaks rendering still serves what the previous one rendered and was cleared, which is the case
this is for. A new revision, a moved tag, a changed parameter, a tag the remote says it does not have, generic mode
(`sources`), or a revision that is not a commit has no entry. When the chart's host **cannot be reached at all**, the
commit is the one this tag last resolved to when these exact inputs were cleared: what is running now, so a tag moved
during the outage is seen when the host is back, not before. A hold or denial of the tree drops its entries.

Every serve prints `clearance: LAST-KNOWN-GOOD served: <app>/<env> hit <code> (...)` on stderr with the fault's code,
the revision, chart commit, change and a running count `lkg-serves=N`, kept in `lkg/served` under the cache directory;
`doctor` reports the count and warns when it is above zero. Every miss prints why (`last-known-good not served ...;
failing closed`). The render's deadline is always the run's less the core call's whole budget (both attempts of
`CLEARANCE_CMP_CALL_TIMEOUT` and the wait between them), and the tag lookup is bounded at 5 s, so a slow fault still
leaves time to confirm.

The store is `lkg/` under `CLEARANCE_CMP_CACHE_DIR`, separate from the pre-render cache and its bounds: at most 1024
entries and 256 MiB, the entry used longest ago going first, and no lifetime of its own (the core's confirmation is the
lifetime). A cleared full render rewrites its entry and a pre-render hit marks it used. **It is on the cache volume:**
on the default `/tmp` emptyDir it is empty after the pod restarts, so it covers faults within a pod's life (a tool
crash, a full disk, a flaky chart host) but not the first renders after an upgrade restarts the pod. To cover an
upgrade, put `CLEARANCE_CMP_CACHE_DIR` on a volume that outlives the pod, writable only by the sidecar.

**Why off by default.** It changes what a failure looks like: an Application stays Synced on bytes the running plugin did
not produce, so a broken plugin is visible only in the log line, the counter and `doctor`. Turn it on where Unknown apps
cost more than that, and alert on `LAST-KNOWN-GOOD served`.

### Helm and kustomize from Argo CD (optional)

The plugin's image has one Helm and one kustomize. Argo CD ships its own, and two versions can render the same chart a
little differently, so an Application can change in a small way on the day it becomes gated. What a person clears is what is
applied either way. With `CLEARANCE_CMP_TOOLS_DIR` the plugin takes both programs from a directory that is filled from your
Argo CD's image. The setting is **beta**: it can still change before 1.0.

**The documented installs do this**, except the one for OpenShift GitOps: an init container copies the two programs into a
volume of its own when the pod starts, and the sidecar mounts it read-only ([the sidecar](sidecar.md#the-sidecar)). Use it in
every new install. Without the setting everything works as before, with the image's programs.

**Not proven on OpenShift GitOps yet.** The programs of the upstream Argo CD 3.4.19, 3.5.13 and 3.6.7 run in the plugin's
image. Those that OpenShift GitOps ships have not been tried: they can need libraries that the plugin's image does not have, and
then every render fails with `CMP-FAULT-TOOL`.

The directory holds:

| File | What it is |
|---|---|
| `helm`, `kustomize` | The two programs, copied out of the image of the Argo CD that runs (`/usr/local/bin` in the upstream image), for the node's architecture, executable by the sidecar's user. A link is followed only when it stays inside the directory. |
| `argocd-version` | One line of text, at most 256 bytes: the version of that Argo CD, as Argo CD prints it (`v3.5.13`, or `argocd: v3.5.13+1a2b3c4`). The first `x.y.z` in it counts, with `-rcN` when it has one. |

Mount it **read-only** in the sidecar, and keep nothing else in it: every render step may read it, and a step that could write
there could replace the program that the next one runs. It must not be `/var/run/argocd` (`var-files`), which the sidecar can
write. The three files must be those of the Argo CD that runs. The init container copies them again whenever the pod is
replaced, so with the Helm chart and the plain manifests an upgrade of Argo CD needs no extra step; with the Argo CD Operator
you change the init container's image yourself. An upgrade can change renders:
[Before you upgrade Argo CD](operating.md#before-you-upgrade-argo-cd).

The setting covers every step that uses the two programs, `clearance-cmp parity` and `doctor`. `git` stays the image's. An
Application cannot set it: what Argo CD passes on from an Application has the prefix `ARGOCD_ENV_` or `PARAM_`.

| The directory | What happens |
|---|---|
| holds both programs | They are used, and never the image's own. |
| does not exist, is a file, or lacks the program a step needs | That render fails: `CMP-FAULT-TOOL`, and the message names the file. |
| has a program that may not be executed, is for another architecture, or is a link that leads out of the directory | The same. |
| is not an absolute path, or holds the token file | The plugin stops at start: `CMP-FAULT-CONFIG`. |
| has no `argocd-version`, or one of another Argo CD | Renders work; `doctor` warns. |
| can be written by the sidecar's user, or one of the programs can | The same: mount it read-only. |
| has an `argocd-version` that cannot be read or is over 256 bytes | Renders work, but none is answered from the pre-render cache; `doctor` warns. |

With [last-known-good](#last-known-good-optional-off-by-default) on, `CMP-FAULT-TOOL` can be answered by the render last
cleared for the same inputs, as every fault: those are bytes that were cleared, never a render by the image's own tool.

The pre-render cache's key holds the text of `argocd-version` and the size and modification time of both programs, so a cached
render is not used after one of them changed. Argo CD's own manifest cache knows nothing of them: after you turn the setting
on, or change the programs, do a hard refresh of the Applications to see the effect at once.

### Render limits and the filesystem sandbox

Every `git`, `helm` and `kustomize` the plugin runs is started through the plugin binary's own shim, which sets the
step's limits and its Landlock rules and then execs the tool, so both are in force from the tool's first instruction and
are inherited by anything it starts. The plugin's own bounds (the wall time, stdout, the scratch directory, the slots)
hold everywhere; the kernel's (CPU, memory, file size, Landlock) on Linux, which is where the sidecar runs.

**The defaults and why.** Measured on the parity fixture (`providers/argocd/cmp/testdata/parity-gate-api`, a real
Application's render: 5.7 KB of manifests from the Airframe application chart) with helm v4.2.1 and kustomize v5.8.1, the
image's versions then:

| Bound | Default | Measured | Why this default |
|---|---|---|---|
| Wall time, whole render | 30 s | helm 0.06 s; a chart clone a few seconds | 500x the render. With the 5 s chart lookup, 2 s for the plugin's own work after the render, and both 20 s attempts of the core call (77.25 s) it fits the plugin's 80 s, under Argo CD's 90 s, so a core that does not answer is an outage, not a deadline. The existing 80 s deadline is unchanged. |
| CPU, per step | 30 s | helm 0.05 s | Only a runaway template or a tight loop reaches it; wall time alone would let a multi-threaded step burn many cores' worth. |
| Memory, per step | 512 MiB | helm 45 MB peak RSS, but needs about 96 MiB of data segment to start; kustomize about 48 MiB | 5x helm's floor. It bounds one step; with several steps at once the container's own limit can be reached first, and then the kernel's OOM killer acts instead of this bound (see below). |
| Stdout per step, and the manifests | 32 MiB | 5.7 KB | Over 5000x the fixture; 4x the pre-render cache's 8 MiB stream cap. |
| Scratch per render | 512 MiB | a shallow checkout of the chart repository, about 50 MB | 10x the checkout; the same order as the chart cache's own 512 MiB bound. Measured after each step, and per file during it (above). |
| Renders at once | 4 | | Above the `reposerver.parallelism.limit` many installs set (2), so it never queues them; on an unlimited repo-server it stops a refresh storm from running every render at once. |

`doctor`'s `render-limits` line prints the bounds in force and warns when `CLEARANCE_CMP_MAX_RENDERS` times
`CLEARANCE_CMP_RENDER_MAX_MEMORY` is above the container's memory limit (4 x 512 MiB is 2 GiB; the documented values set
2560Mi, which leaves 512 MiB for the plugin itself and the cmp-server). The data
segment counts address space the Go runtime reserves, well above what a step uses (96 MiB against 45 MB resident for the
fixture), so this is a worst case: raise the container's limit, lower one of the two, or accept that a pathological step
may meet the kernel's OOM killer (a `signal: killed` error) rather than the plugin's bound.

**A render that goes over** stops with one of the [error codes](troubleshooting.md#error-codes), naming the bound and the setting, for example:

```text
CMP-RENDER-LIMIT-MEMORY: helm template went over its memory bound (CLEARANCE_CMP_RENDER_MAX_MEMORY=512Mi)
detail: render limit exceeded: helm template ran out of memory (bound CLEARANCE_CMP_RENDER_MAX_MEMORY=512Mi); the render was stopped; nothing it rendered syncs. ...
```

The CPU, memory, output and scratch bounds are render errors (`CMP-RENDER-LIMIT-*`): the same inputs reach them again,
so last-known-good never answers them. The wall time (`CMP-FAULT-TIMEOUT`) and a render that waited its whole wall time
for a slot (`CMP-FAULT-BUSY`) are faults: a slow network or a busy sidecar can cause them.

**What the filesystem sandbox is, and is not.** With `fs-sandbox=on` the isolation is enforced by the kernel: a step
cannot open the token file or anything else outside the directories listed under `CLEARANCE_CMP_FS_SANDBOX`, cannot
read the plugin's memory or environment, and cannot lift the rules (no capability, `no_new_privs`). The step and everything it starts are one process group, killed when the step returns or is stopped; the plugin is also a child subreaper (`PR_SET_CHILD_SUBREAPER`, unprivileged), so a descendant that detaches into a session of its own (`setsid`), whatever it does to its environment, is re-parented to the plugin. The plugin runs its steps one at a time and, after each, kills and reaps every child it has (a chain of them, each in its own session, is followed to its end; the sweep succeeds only when no child is left at all, and a leftover that cannot be stopped within 5 s fails the step; if the kernel refuses to make the plugin a subreaper, or `/proc` cannot be read, the plugin refuses to start, `CMP-FAULT-SANDBOX`): at that moment each one is a leftover of the step that just ended, because the plugin starts processes only through its steps. (The `parity` tool, which runs steps beside its own `argocd` commands on an operator's machine, does not sweep, so there a descendant that detaches is not followed.) Whether a step is retried without the sandbox (in `try`, when the kernel refuses the rules) is decided only by a setup channel the shim closes before the tool runs, never by what the tool prints or how it exits. On a kernel whose Landlock ABI is below 3 (before Linux 6.2) a step can still truncate a file its user may write outside its scratch, such as one in the source directory (reads are refused all the same); `doctor` warns with the ABI. `doctor` reports `on` only after a probe has installed a ruleset in a child process (the plugin binary itself, so nothing else need be on `PATH`), so a seccomp profile that allows creating rules but not applying them shows as `unavailable`. The tests show a fake
step, the real `kustomize` and the real `helm` (through a symlinked template) each reading the token without the sandbox and
failing to with it, and CI's image smoke test shows the same in the built image under Docker's default seccomp profile. It
does not hide what every step may read (the system directories, `HOME`, the source directory: nothing secret is kept
there), and it does not restrict network access (the network namespace, `CLEARANCE_CMP_NETNS`, does that). With
`fs-sandbox=unavailable` (a kernel without Landlock, or a seccomp profile that refuses it) there is no filesystem
isolation at all: the token is readable by every step, as it was before this release. Run `doctor` to see which you have,
and set `CLEARANCE_CMP_FS_SANDBOX=require` once it says `on`, so a node that loses it fails renders instead of silently
losing the protection.

Set by Argo CD for every render (not yours to set): `ARGOCD_APP_NAME` (the Helm release name),
`ARGOCD_APP_NAMESPACE` (the destination namespace), `ARGOCD_APP_REVISION` (the commit synced; must be a full commit
id), `ARGOCD_APP_SOURCE_REPO_URL`, `ARGOCD_APP_SOURCE_PATH`, `ARGOCD_APP_PROJECT_NAME`, `KUBE_VERSION` and
`KUBE_API_VERSIONS`.

**The Application's plugin parameters** (strings; Argo CD gives them to the plugin as `PARAM_<NAME>`):

| Parameter | Required? | What it is |
|---|---|---|
| `app`, `env`, `cluster` | **yes** | The change's identity, each a DNS-1123 label. They key the cache and the registration. |
| `chartRepo` | no | The chart's git repository. Empty: the chart is in the Application's source directory. Must be on `CLEARANCE_CHART_REPOS`. |
| `chartRevision` | with `chartRepo` | The chart's tag (a pinned tag, never a branch); the peeled commit is what is recorded. |
| `chartPath` | no | The chart's directory in that repository. |
| `valueFiles` | no | Comma-separated paths in the gitops repository, in order; a missing one is skipped. |
| `valuesJson` | no | Extra values as JSON, applied last (what an ApplicationSet injects). |
| `kustomizeDir` | no | A kustomize directory in the gitops repository, rendered beside the chart. |
| `clusterScopedKinds` | no | Comma-separated extra cluster-scoped kinds (`!Kind` marks a kind namespaced). |
| `sources` | no | Generic mode: the Application's original `spec.sources` as a JSON array, rendered as Argo CD would. Set it and none of the chart parameters above except `app`, `env`, `cluster` may be set. |
| `kustomizeBuildOptions` | no | Generic mode only; an allow list (`--reorder`, `--enable-managedby-label`, `--load-restrictor LoadRestrictionsRootOnly`). |

Every path must be relative and stay inside its repository (no `..`, no leading `/`).
