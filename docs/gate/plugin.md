---
summary: "The Argo CD plugin and PreSync wait: what generate does, its three outcomes, record-only mode, the lookup by tree and rolling out a release."
brief: >-
  The clearance-cmp plugin runs in a sidecar of Argo CD's repo server: it renders the Application, registers the
  change with the core and stamps the objects with the grant it finds, with three outcomes. Record-only mode
  registers every render and never acts. The clearance-wait Job holds a PreSync until the grant is active. The
  page also covers the lookup by tree in the core, how to roll out a plugin release safely, the smoke test of the
  built image and the plugin's release gates.
audience: [operate, author]
depth: 3
component: gate
---

# The Argo CD plugin and the PreSync wait

## The Argo CD plugin and the PreSync wait (G-ARGO-4 and G-ARGO-5, Built)

Status: **Built** in `providers/argocd/cmp` and `providers/argocd/wait`, with unit tests, a parity test against a
recorded gate-api render, and the provider conformance suite (G-ARGO-9: the plugin's `Generate` with the agent behind a
fake Argo CD, `TestArgoConformance`: it holds a tree nobody cleared with the PreSync wait Job and applies nothing, stamps
and syncs once a person clears it, finds a tree a pull request's check cleared by policy, and refuses a denied or an
expired one); the lookup it needs is in the core (`gate.Service.clearedByTree`). The conformance run does not start the
Job's container (`clearance-wait` has its own tests). The live check of the gate in Warn mode has not been run for this
change and stays **Unverified** here. The plugin writes no evidence record of its own: it registers changes as a verifier
(`proposer: system:argocd-cmp`), so the records that name the gate are the agent's.
The platform's half (the sidecar and the ApplicationSet's plugin source, off by default) is installed as in
[install-argocd-plugin.md](../install-argocd-plugin.md). The shape is the Phase 2 design pass's (D26, (a) above): the
plugin replaces the Helm source.

### What `generate` does

`providers/argocd/cmp` is the `clearance-cmp` binary, run by Argo CD's CMP server in a sidecar of Argo CD's
repo-server (`plugin.yaml`; an Application opts in with `spec.source.plugin.name: clearance`). For one Application:

1. **Render.** The chart is fetched at its pinned tag (`git clone --depth 1 --branch <tag>`, or the chart cache,
   [below](plugin-settings.md#caches)) and the peeled commit is recorded, not the tag. Then `helm template <Application name> <chart> --namespace <destination>` with the
   gitops repository's value files (a missing one is skipped) and the platform-injected values last (`valuesJson`,
   what the Helm source's `valuesObject` was). A kustomize directory (`kustomizeDir`, the tenant's `configmap/`) is
   rendered with `kustomize build` beside it. The release name is the Application and the namespace is the destination.
2. **Canonicalise and hash.** Objects are read and hashed exactly as [The manifest-tree digest](subjects.md#the-manifest-tree-digest-built)
   defines it (the same `internal/gate/render` code `clearance register` uses), after the destination namespace is
   set on every namespaced object that lacks one (Argo CD adds it on apply; the agent must be able to reproduce the
   stamp). Cluster-scoped kinds are a fixed list plus any kind named `Cluster*` plus the Application's
   `clusterScopedKinds` parameter (a plugin cannot ask the cluster's discovery).
3. **Cache.** A cleared tree is remembered for two minutes (per app, environment, cluster and tree) so a refresh of an
   unchanged render does not call the core. Two more caches sit before the render, [below](plugin-settings.md#caches): the fetched chart
   and the whole cleared render.
4. **Register.** `POST /v1/clearances` as a verifier, the object shape a CI check posts, for a
   pushed commit: `pr: 0`, `head` the commit Argo CD syncs (`ARGOCD_APP_REVISION`), `repo` the gitops repository,
   `proposer: system:argocd-cmp`, every object `added` (there is no base render to diff), checks `ci`, `provenance`
   and `admission` unknown and `render` ok. A tree nobody has cleared is therefore never cleared by policy at tier 1
   (its checks are missing): it holds for people. The core answers with the **cleared change for the same app,
   environment, cluster and tree** when there is one (below), and otherwise registers a new one.

### The three outcomes

| The change is | The plugin | Argo CD shows |
| --- | --- | --- |
| `cleared` | emits every object stamped with `clearance.hangar.io/rendered` (the object's hash, bare hex), `clearance.hangar.io/tree` (the tree root) and `clearance.hangar.io/grant` (the change id) | a normal sync. For 10 minutes after a hold ended, the render still carries the wait Job (below) |
| `holding` | emits the objects stamped `rendered` and `tree` (no `grant`) **plus a PreSync Job**, `clearance-awaiting-approval-<h>`, carrying the change id (`<h>` is the first 10 hex characters of the SHA-256 of the Application's app, environment and cluster: the hook's delete policy is `BeforeHookCreation`, so with one shared name two Applications in one namespace deleted each other's wait Job; releases up to 0.70 named it `clearance-awaiting-approval` for every Application) | the sync waits at "PreSync: clearance awaiting approval" until a person clears it; the next render, now cleared, adds the grant annotation (Argo CD keeps a render for up to 24 hours by default, so this can be after the sync) |
| `denied` (tier 3 policy, a person), `expired`, `superseded`, `exception`, `degraded`; or the core unreachable with no cleared allow-and-record entry (an outage hold); or a render that fails | exits 1 with the reason on stderr | `ComparisonError` on the Application; nothing syncs |

**The wait Job after the clear.** A render of a change that was held and is now cleared still carries the wait Job for 10 minutes after
the clear. Argo CD can render again before the Job has ended (a hard refresh, an emptied manifest cache), and a running sync follows only
the hooks that are in the render: without the Job it would leave it behind with a finalizer. The plugin compares the core's `decided_at`
with its own clock; a change that was cleared as it was registered never has the Job, nor has a render served while the core cannot be
reached. Argo CD keeps a render for up to 24 hours by default, so a later full sync of the same revision can start the Job again. It ends
at once, but it needs the core. A hard refresh after the 10 minutes takes the Job out of the kept render.

**Error classes and codes (hardening F4, U1).** Every failure is one of four classes with a stable code, and its
message starts with one short line `<code>: <summary>`, then `hold: <link to the change>` for a refused or held change,
then the detail: a **fault** (`CMP-FAULT-*`, the plugin failed: a panic, a tool that cannot start or was killed, its own
I/O, a timeout, a sidecar setting), an **unavailable dependency** (`CMP-DEP-*`, git or the chart host cannot be
reached, or the fetch fails after the tag resolved), a **render error** (`CMP-RENDER-*`, the Application's inputs do not
render) and a **refusal** (`CMP-REFUSED-*`, Clearance said no). The codes are listed in
[install-argocd-plugin.md](../install-argocd-plugin/troubleshooting.md#error-codes) (a test keeps the list and the code equal). An error
the plugin cannot place in the render phase is a fault: render errors are recognised by what they are (Helm's or
kustomize's exit status, a refusal of a path or source, a tree that cannot be hashed), so an unknown one is the
plugin's. The class matters for one thing beyond the message: only a fault or a dependency may fall back to the
last-known-good render, below.

The outage policy is C-6's: while the core is unreachable a tree that was cleared (within its own expiry) and whose
tier's action is `allow-and-record` is served from the cache, at tiers 0 and 1 only and for at most 24 hours after the core
last confirmed it; anything else holds, because an unknown tier is never allowed. With a
[trusted key](trust-model.md#argo-cd-the-plugin-the-wait-job-and-the-agent) it is served only while its clearance token is valid. **Not built:** posting the `deploy.degraded` record for what was let through during an outage (the plugin
keeps no outbox).

The stamp is a content hash, not a secret; admission (G-ARGO-2's policy) matches it against the namespace's
`ClearanceGrant`. The plugin never trusts a `grant` annotation a tenant's chart wrote: it is replaced or removed. The three gate annotations a chart wrote are also removed before hashing (and an annotations map left empty), exactly as the agent (G-ARGO-3) strips them from a last-applied configuration, so `rendered` is `render.ObjectDigest` of what the agent recomputes (`TestTheStampIsWhatTheAgentRecomputesFromLastApplied`).

### Record-only mode (OS-3, Built; live check pending)

Seen on OpenShift Local on 2026-12-23: two changes were recorded and not held. The checks that this package still owes are not all done.

`CLEARANCE_CMP_MODE=record-only` (default `enforce`) makes the plugin **register every render and never act on the
answer**. It gets the tier and the decision, writes the manifests with no stamp and **no PreSync wait Job**, and never
refuses a render: a hold, a denial and an unreachable core are each a line on stderr, and the render goes through. (A render
that fails before the decision, such as a chart that does not render, still fails, as in enforce mode.) With the admission
policy in Warn (`gate.enforce: false`) and grant expiry in `audit`, a whole install then blocks nothing.

The registration carries `"enforcement": "record-only"` (`schemas/change-request.schema.json`). The core classifies the
change exactly as it would in enforce mode and always writes one `deploy.recorded` record (and, on the principal's first registration or when its enforcement mode changed, one `deploy.config` record,
below), and nothing else: no change is
opened, so nothing holds, nothing can be approved or cleared, no token or grant is issued, and a later enforce registration
of the same commit is a new change that is held or cleared on its merits. The record carries:

| Field | Value |
| --- | --- |
| `coverage` | `recorded-not-gated` (schema `clearance.evidence/v1.1`) |
| `enforcement` | `record-only` (verified: the core's) |
| `would_have` | `{decision, tier, rule, text, reasons}` (verified), for example `"record-only: would hold at tier 2 by rule kind:InferenceService"`; `reasons` (CF-43) are the classification's reason texts at the change's tier, so the record says which model it would hold (`InferenceService ns/name: model changed from "…/v1" to "…/v2" (…)`) |
| `serving_models` | per `InferenceService` of the change, its key and each model field's new value, redacted (CF-43, evidence revision 14, [subjects.md](subjects.md)); the next plugin registration of the same target reads it to name the model it replaces |
| `change.state` | `record-only`: the change was never opened |

**Honesty.** A change synced in record-only mode is **never counted as cleared**. The packet's coverage statement lists
`recorded-not-gated` as its own state, beside `authorized-and-verified`, and counts a record-only change only there
(`TestARecordOnlyChangeThatWouldClearIsNeverCleared`, and the packet's per-state recount). The answer the plugin gets
carries `enforcement: record-only` and, in `state` and `tier`, the decision the change would have had.

`clearance-cmp doctor` reports the mode as a warning while it is `record-only`, so a readiness check never reads as an
enforcing install. Moving to enforce is one value change (`CLEARANCE_CMP_MODE=enforce`, or remove it), done after the
admission policy is in Deny and grant expiry is `enforce` (the order the agent chart already enforces). With a core
before 0.78.0, stay in warn mode: there, an application that is still running loses its grant seven days after its change was cleared,
by default, and in enforce its namespace can then refuse writes ([issue 691](https://github.com/jfillman/clearance/issues/691)).

**The config record.** The core writes one `deploy.config` record on the **first registration it sees from any principal
that registers a change** (the plugin's, a CI check's, a Terraform gate's or an SDK client's), whatever the mode: `enforcement` (the mode, verified), no `previous_enforcement`, and a result line
"enforcement is enforce (first registration from this principal)" (or `record-only`). After that it writes one on the first
registration whose enforcement differs from the last enforcement recorded for that principal: `enforcement` (the new mode)
and `previous_enforcement`, both verified, and a result line "enforcement changed from record-only to enforce". The same mode
twice writes nothing, so every principal's mode, and every switch, is on the chain. The record is written at the
registration, not at the moment the value changes (there is no endpoint for the mode). An install upgraded from a core
without this record gets one first-registration record per registering principal at its next registration. A stored config record with no `enforcement` string counts as no record. The record opens no change, and the packet lists it under
policy changes of an unscoped packet, so a reader sees when the mode changed. The record names a principal, not an app, so a packet
scoped to an app, environment or cluster does not list it (`gateMatch` keeps only records of that place; `TestAFirstRegistrationInEnforceWritesAConfigRecord`,
`TestAFirstRegistrationInRecordOnlyWritesOneConfigRecord`, `TestSwitchFromRecordOnlyToEnforceWritesExactlyOneConfigRecord`,
`TestPacketShowsTheEnforcementConfigRecord`, `TestAScopedPacketDoesNotListTheConfigRecord`).

### The lookup by tree (core)

Argo CD syncs the merge commit, not the PR head the CI check registered, so `POST /v1/clearances`
with `pr: 0` and a bound manifest-tree digest first looks for a **cleared change of the same app,
environment, cluster, repository and tree** and answers it, recording nothing. The change counts for as long as its token lives: until its
[horizon](../core/tokens.md#nonce-replay-and-a-new-head), and past it while it is the version that the target runs; otherwise the registration proceeds as before (a
new change, superseding older pushed commits of the same app, environment and cluster). A registration with a PR is
never answered by tree. One consequence for the existing rule that a new pushed head supersedes the older ones: a
push whose tree is already cleared no longer supersedes anything (the same tree is the same change). Memory and
Postgres stores gain `ChangesCleared(app, env)`.

### The PreSync wait

`providers/argocd/wait` is `clearance-wait`, the injected Job's container (distroless, nonroot, no shell). It reads
the change (`GET /v1/clearances/{id}`), then long-polls the generic wait route (`GET /v1/clearances/{id}/wait?state=holding`,
30 s at a time, C-10) until the state moves:

| Exit | When |
| --- | --- |
| 0 | `cleared`, and the agent has reported that an active grant lists the change (`granted: true`); or `cleared` for `--granted-timeout` (default 2 minutes) with no such report, with a warning on the last line |
| 1 | `denied`, `expired`, `superseded` or any other state that will not clear; or the core refused the call (403, 404: not retried) |
| 2 | still `holding` after `--timeout` (default 24 h; the Job's `activeDeadlineSeconds` is that plus 5 minutes); or the core is in chain-suspect and the wait can read its `/readyz` (through `--status-url`, or directly), in which case it stops at once (below); with neither, a chain-suspect core is out of the core Service's endpoints and the wait times out without that reason |
| 3 | a usage error |

**Cleared is not yet granted (CF-38).** The admission policy refuses a write the active grant does not list, and the agent writes the
grant on its grant pass, so a sync that starts the moment the change clears can arrive first and fail. The agent therefore reports,
after each grant pass, the changes an active grant lists (`PUT /v1/grant-reports/{cluster}`, which the provider's `protection` entry
for the cluster allows), and the core answers `granted: true` for them on `GET /v1/clearances/{id}` and its wait route. On `cleared`
with `granted: false`, the wait reads the change every 2 seconds until it is granted, then exits 0, so Argo CD syncs only once the
grant is in the cluster. It gives up waiting at `--granted-timeout` (`CLEARANCE_GRANTED_TIMEOUT`; negative: do not wait for the grant):
it exits 0 with a warning, because the admission policy, not the wait, is the control. If `--timeout` ends first while the
grant is awaited, the wait reads the change once more and exits 0 only if it is still `cleared` (a change revoked in the last
interval exits 1). A core that answers no `granted` field (one
older than this) is not waited on. While the core holds a change for people or has a cleared change not yet granted, the agent runs
its grant pass every `--grant-fast-interval` (default 5 s) instead of every `--grant-interval` (30 s), so a clear becomes a grant
within seconds. The flag is the agent's only new setting; the chart needs no value for it. Upgrade the core and the agent before the
wait image: a new wait image with an agent that does not report waits out `--granted-timeout` on every held change.

While it waits, at most once every 30 s, it also reads the same core's `GET /readyz`. If the core answers 503 with
`"state":"chain-suspect"`, it records no decision and none can follow until an operator clears it, so the wait stops at once
with exit 2 instead of running out its timeout, and prints one line to stderr: `clearance-wait: the core is in chain-suspect (first bad
record seq N: <reason>); no decision can be recorded until an operator clears it. See docs/upgrade.md, chain-suspect recovery.`
An error from `/readyz`, any other status or any other body changes nothing.

Through the chart's core Service a chain-suspect core is out of the endpoints (its `/readyz` answers 503), so a wait that
reads `/readyz` only through `--url` cannot read it there and times out (exit 2) without the chain-suspect reason. For that, the
`clearance` chart renders a second Service, `<core name>-status` (the core's selector and ports, `publishNotReadyAddresses: true`;
always rendered, no value), meant for readiness reads only; ordinary clients keep using the core Service. The wait's flag
`--status-url` (environment `CLEARANCE_STATUS_URL`) is the base URL of that Service: when set, the `/readyz` read goes there
and every other request still goes to `--url`, with the same CA and token handling and the same validation as `--url` (an
http(s) URL with a host and no credentials, query or fragment). Unset, the wait behaves as before. The plugin passes its own
`CLEARANCE_STATUS_URL` setting on to the wait Job as that variable, when set ([install-argocd-plugin.md](../install-argocd-plugin.md)),
and the agent chart's `waitJob.statusURL` pins the same value in the admission policy, the exception scan and the webhook.

An unreachable core (5xx, timeout) is retried until the deadline, never read as a decision. The last line is also the
container's termination message (`clearance awaiting approval: ...`, `clearance denied: ...`), which is what Argo CD
history and `kubectl describe` show for the hook. The Job runs as uid 65532 with a read-only root filesystem, mounts a
projected service-account token (audience `clearance`) and nothing else, and is deleted on success
(`BeforeHookCreation,HookSucceeded`).

The Job is in sync wave `-1000000000`, so Argo CD starts the application's own PreSync hooks (Helm's `pre-install` and `pre-upgrade`
hooks too) after it has ended. A hook in the same wave or a lower one would not wait for the Job: give every hook a higher wave.

What the Job itself needs must be in the namespace before the sync: the CA ConfigMap, when one is set, a NetworkPolicy that
lets it reach the core, and the pull secret for its image. A PreSync hook of the application cannot create them: the Job would wait
for them until its deadline, and the sync would then fail.

**It is not a control.** `argocd app sync --strategy apply` skips hooks, and so skips the wait; the sync still meets
admission, which refuses every object the namespace's grant does not list. The wait makes the sync readable and
keeps Argo CD from applying while a person is deciding; admission is what refuses.

### Rolling out a plugin release

Every Application that names `plugin.name: clearance` goes through one sidecar, so one bad `clearance-cmp` release stops
every gated Application at once (2026-11-18, 0.52.0). To try a release on one Application first, run two sidecars from
two images and name the second plugin from the Applications that should try it.

**What Argo CD does (v3.5.0, `docs/operator-manual/config-management-plugins.md`; `cmpserver/plugin/config.go`,
`cmd/argocd-cmp-server`, `reposerver/repository`).** A `ConfigManagementPlugin` has `metadata.name` and an optional
`spec.version`. With a version, the plugin is addressed as `<metadata.name>-<spec.version>` in
`spec.source.plugin.name`, and its CMP server listens on `/home/argocd/cmp-server/plugins/<name>-<version>.sock`
(`<name>.sock` without one). The repo-server finds a plugin by the socket's file name, so **the bare name does not
resolve when a version is set**: `clearance` reaches only the sidecar whose socket is `clearance.sock`. This plugin has no
`discover` block, so nothing is picked by file name and an Application always names it. The CMP server reads
`plugin.yaml` from `--config-dir-path` (default `/home/argocd/cmp-server/config`).

**What the image ships.** `config/plugin.yaml` is name `clearance`, no version: the default sidecar is unchanged.
`config-canary/plugin.yaml` is the same file with `version: canary`, so a sidecar started with
`--config-dir-path /home/argocd/cmp-server/config-canary` registers as `clearance-canary`. A test holds the two files
identical apart from the version. (Another name or version: mount your own `plugin.yaml` from a ConfigMap at the
config directory, as Argo CD documents.)

**Two sidecars must not share state.** Give the second its own `/tmp` volume (the render cache,
`CLEARANCE_CMP_CACHE_DIR`, defaults to `/tmp/clearance-cmp-cache`, and a render's work directory is there too), never the
other sidecar's `cmp-tmp` or the repo-server's. Both share the `plugins` socket volume (that is how the repo-server
finds them) and `var-files`, and, when the plugin's metrics are on, the metrics store's volume
(`CLEARANCE_CMP_METRICS_DIR`: locked, and every series labelled by version, so the two releases stay apart). Both may mount the same projected token: the canary calls the core as the same verifier,
so a release that registers wrongly does so under that identity.

1. **Canary one Application.** Run the new image as the canary sidecar and list one low-risk app (a dev environment's):
   its Application now names `clearance-canary`, every other Application still names `clearance`. **Hard-refresh the
   app once the canary sidecar is ready, every time**: when it moves to the canary name, and when the canary image
   changes later. Argo CD's manifest cache key covers the source and its commit but not the sidecar image (see "Open for
   G-ARGO-10c and G-ARGO-10e"), so a render cached from an earlier canary image (an app moving back to
   `clearance-canary` at the same commit, or the same name with a new image) can hide a failing new image. Do not
   take a quiet canary as passed until the app has been hard-refreshed after the image changed.
2. **Watch.** The Application's sync, the plugin's `generate` log in the `clearance-cmp-canary` container, and the
   changes it registers (`proposer: system:argocd-cmp`). A render that fails shows as a ComparisonError on that
   Application alone. With the plugin's metrics on, the canary's runs carry its own `version` label: promote only when
   the canary gate in [install-argocd-plugin.md](../install-argocd-plugin/operating.md#metrics-and-alerts-optional-off-by-default)
   ("Gating a canary on the alerts") holds: it rendered, no plugin fault, no more render errors and no slower than the
   default sidecar's release. The metrics store (`CLEARANCE_CMP_METRICS_DIR`) is the one volume the two sidecars may
   share.
3. **Promote.** Pin the new image as the default sidecar's, then remove the canary block (the app returns to
   `clearance`). Once the default sidecar is ready, **hard-refresh every Application that names `clearance`**: the
   cache key is the same as before the image changed, so without it an Application keeps the old image's render until
   the cache expires.
4. **Roll back.** For a bad canary, remove the app from the canary list (the last one: delete the whole canary block, an empty list is
   refused): the app names `clearance` again; hard-refresh it so a cached canary render is not what it shows. For a bad
   release already promoted, re-pin the previous image digest as the default sidecar's, then hard-refresh the
   affected Applications once it is ready (a restart of the repo-server does not clear cached output or cached
   plugin errors in Redis). There is no per-app step then;
   which is why a release goes through a canary first.

The default and canary sidecars may run different images at once, so a canary can also be the *old* release held for
one app while the default moves ahead.

### The smoke test of the built image

The unit tests fake git and helm and pass the plugin an absolute directory, so they cannot see how the plugin behaves
as Argo CD runs it: 0.52.0 passed all of them and refused every value file on its first real run (I-38), because Argo CD
runs `clearance-cmp` with the source directory `.`. CI therefore builds the image from `providers/argocd/cmp/Dockerfile`
once per published architecture, each natively on a runner of that architecture (linux/amd64 on `ubuntu-latest`,
linux/arm64 on GitHub's hosted `ubuntu-24.04-arm` runner; never pushed), and runs `tools/cmp-smoke.sh IMAGE` (the
`cmp-image-smoke (amd64)` and `cmp-image-smoke (arm64)` legs of the `cmp-image-smoke` job in
`.github/workflows/cmp.yaml`, which the release also runs: [the plugin's release gates](#the-plugins-release-gates-w-34-f7)). The script creates a gitops checkout on disk with real value files and a kustomize
directory, a chart repository served by `git daemon` and listed in `CLEARANCE_CHART_REPOS`, and a fake core
(`tools/cmpsmoke`) that answers the register call as cleared. It runs the image's `clearance-cmp` with the checkout as
the working directory, the `ARGOCD_APP_*`, `PARAM_*` and `KUBE_*` environment Argo CD sets, uid 999, a read-only root
filesystem, a tmpfs `/tmp` and no capabilities, as the install guide's values render the sidecar. It asserts that the good checkout exits 0
with the rendered objects (value files from all three layers, the platform's injected values, the kustomize directory,
the change's stamp) after one register call; that a checkout whose value file is a symlink out of the repository is
refused with `refused: value file ... resolves outside the repository`, writing nothing and registering nothing; and that
the image's `helm` and `kustomize` are `/usr/local/bin` binaries at the versions its Dockerfile pins. It fails against
the 0.52.0 image. It also prints the `netns=` state from the summary line (reported, not required): the job runs the
image under docker's default seccomp profile, so it shows what a `RuntimeDefault`-like profile does to the default `try` mode
on the runner. To run it locally, build the image and run the script with the engine and the address the container
reaches the host on (see the header of `tools/cmp-smoke.sh`).

It also runs `clearance-cmp doctor` in the built image with the sidecar's environment and no `PARAM_*` (exit 0, every check line, the token never printed, nothing registered), and again with `CLEARANCE_CHART_REPOS` empty (exit non-zero, `fail  chart-repos`); the fake core answers `/healthz` and the authenticated read doctor makes. It also checks the canary plugin config in the built image ("Rolling out a plugin release"): `config-canary/plugin.yaml` exists, is name `clearance` with version `canary` and the same generate command, differs from `config/plugin.yaml` only by the version, and the default file still has no version.

The other CI jobs install the same pinned helm and kustomize (`tools/install-cmp-tools.sh`, which reads the versions and
checksums from the Dockerfile), so the tests that run the real binaries run, and a step fails the job if they skip.

### The plugin's release gates (W-34 F7)

Unit tests fake git, helm and the core and run one render at a time, so they cannot see what a real upgrade, hostile
parameters or a long-lived sidecar do. `.github/workflows/cmp.yaml` runs seven jobs on every pull request and on every push to `main` or a release line (and an eighth, [`cmp-bench`](plugin-settings.md#benchmarks-w-34-p4), on pull requests only), and
`release.yaml` calls the same workflow (`cmp-gates`) on the tagged commit before it builds anything: the core image and
the provider images need it, and every chart, the install test and the GitHub Release come after those, so **a tag whose
plugin fails one publishes nothing**. Main's other CI (the `go` and `chart` workflows) is called the same way
(`go-gates`, `chart-gates`), so a tag whose Go tests or chart checks fail publishes nothing either.

| Job | What it runs | It fails when |
| --- | --- | --- |
| `cmp-image-smoke` | the built image, as Argo CD runs it (`tools/cmp-smoke.sh`, [above](#the-smoke-test-of-the-built-image)), one leg per published architecture: amd64, and arm64 on the hosted arm64 runner | any check of the smoke test fails on either architecture, including the Landlock checks (`fs-sandbox=on`, and a sandboxed step refused the token with EACCES), which hold on arm64 exactly as on amd64 |
| `cmp-upgrade` | the previous release's binary (the newest `v*` tag not on this commit, built from that tag) and this build's, on one cache directory and metrics store (`tools/cmp-upgrade.sh`) | the new binary fails on the old caches, emits other manifests than the old one, serves the old binary's pre-render entry (its key holds the plugin version), resets the metrics store, cannot serve the old last-known-good entry with the chart host down, or the old binary fails on what the new one wrote (rollback). A changed chart cache format is allowed (a miss, reported). `ALLOW_OUTPUT_CHANGE=1` makes a changed output a warning, for a release that changes it on purpose. |
| `cmp-fuzz` | Go fuzzing, 30 s per target, of `safeRel`, `ParseConfig` (every `PARAM_*` a tenant writes, then `Canonical`, the cache keys and the sources parameter), the paths `Render` hands helm and kustomize on a checkout with links that leave it, `NormalizeRepo`, and argosrc's `resolveFileOrDirectory`, `resolveValueFile`, `sourcePath`, `checkBuildOptions` and `ParseSources` | any input panics, an absolute or `..` path is accepted, an accepted path leaves its repository, a chart comes from a repository the platform did not list, or a build option off the allow list is passed on |
| `cmp-soak` | 200 renders of the fixtures by the real binary, each its own process, over three chart commits and four sets of values with a two-entry chart cache and the metrics server running throughout; then 8 renders at once five times, and renders killed with SIGKILL mid-run (`tools/cmp-soak.sh`); and 2000 in one process under the race detector (`TestSoakGenerateInProcess`) | a render fails or emits other bytes than the first render of the same inputs; a scratch directory, a temporary file or a render step's process is left; the chart or pre-render cache passes its bound, or the cache directory still grows once every input has been seen; the metrics server's open files or threads grow; goroutines or open files grow in one process; a killed run's scratch is not swept |
| `cmp-ha` | the documented two-replica, PDB values for the `argo-cd` chart rendered by that chart, and the HA tests ([install guide](../install-argocd-plugin/sidecar.md#more-than-one-repo-server-ha-optional)) | the render is not two replicas with a PDB selecting them and the sidecar on a per-pod emptyDir, or a cold or restarted replica emits other manifests, or renders sharing one cache directory are not safe |
| `cmp-conformance` (W-34 F3) | the built image as a Config Management Plugin sidecar of a real Argo CD, one leg per tested version (v3.4.19, v3.5.13, v3.6.7) on amd64, and the current minor (v3.6.7) again on the hosted arm64 runner, in a kind cluster: the official `argo-cd` chart with [`docs/examples/argo-cd-repo-server-values.yaml`](../examples/argo-cd-repo-server-values.yaml) (the sidecar and the metrics container; only the placeholders replaced), the image `kind load`ed, and `tools/cmpsmoke` in the cluster as the core and as the git host (smart HTTP) of a gitops repository and a chart repository (`tools/cmp-conformance.sh`) | a Helm, a Kustomize or a plain directory source (the `sources` parameter) or the chart-parameter mode does not sync to Healthy with its objects stamped; a denied change does not show `CMP-REFUSED-DENIED` (with its `hold:` link), a core answer the plugin cannot read `CMP-FAULT-CORE-RESPONSE`, or a chart repository off the allow list `CMP-RENDER-REFUSED` in the Application's `ComparisonError`, or one shows another class's code or syncs; `doctor` in the sidecar has a fail; the metrics container does not serve those runs on `/metrics`. On a failure the cluster's state and every container's log are uploaded as an artifact. |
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
