---
summary: "clearance-cmp doctor, the preflight of the Argo CD plugin: every check, when it fails, and a sample of its output."
brief: >-
  clearance-cmp doctor checks the plugin's settings and everything it needs from its pod before any Application names
  the plugin. The page has the command to run in the sidecar, what each check looks at and when it fails or warns,
  and a sample of the output. doctor registers no change and prints no token.
audience: [operate]
depth: 3
component: gate
---

# The Argo CD plugin: checking it with doctor

Run this after [the sidecar is in the repo-server](sidecar.md#the-sidecar).

## Run `doctor` first

`clearance-cmp doctor` checks the settings and everything the plugin needs from its pod, **before** any Application
names the plugin. It uses the process's own environment, so run it in the sidecar:

```shell
kubectl -n argocd exec deploy/argocd-repo-server -c clearance-cmp -- clearance-cmp doctor
```

(`kubectl exec` runs with the container's environment and its user, so it reads the token as the plugin does.) It
prints one line per check, `ok`, `warn` or `fail`, and a `fix:` for the last two, and **exits 1 if any check fails**
(0 otherwise; 2 for a usage error). It also runs anywhere else given the same environment variables, for example
`docker run --env-file ... ghcr.io/jfillman/clearance-cmp:vX.Y.Z clearance-cmp doctor`.

| Check | What it looks at | Fails when |
|---|---|---|
| `setting` | Every sidecar setting, with the same rules the plugin applies at start, **all problems at once**: `CLEARANCE_URL` present and an http(s) URL, the allow list's entries, the wait host alias and image, the durations, `CLEARANCE_CMP_NETNS`. The per-run `ARGOCD_APP_*` and `PARAM_*` variables are set by Argo CD for each render, so they are not required here (a set one is still checked). | any is missing or malformed |
| `wait-image` | `CLEARANCE_WAIT_IMAGE` | (warns) unset: a held change gets no wait Job |
| `wait-job` | `CLEARANCE_WAIT_SYNC_JOB`; when it is on, it names the agent chart version that a held change needs at least. The check cannot see which version runs. | (warns) `off`: a sync that runs no hooks does not wait for the approval |
| `token` | the token file exists, is readable, non-empty, one token. Its content is never printed. | missing, unreadable, empty |
| `token` (mode) | not world-readable | (warns) world-readable: a projected token is `0644` unless the volume's `defaultMode` says otherwise |
| `core` | `GET /healthz` on `CLEARANCE_URL` | unreachable, or not a Clearance core |
| `core-tls` | plain http to a non-loopback host | (warns) |
| `core-auth` | the core accepts the token: an authenticated **read** of a change that does not exist (`GET /v1/clearances/{id}`). 404 means accepted, 401 rejected. The call cannot change anything. It does not prove the principal is a *verifier* (the core checks that when the plugin registers a change), and says so. | 401 or 403, or the core errors |
| `chart-repos` | the allow list is non-empty and every entry passes the canonical rules the plugin applies (`NormalizeRepo`); each normalised form is printed | empty, or an entry is not a repository URL (the plugin refuses to start with one); duplicates warn |
| `cache` | `CLEARANCE_CMP_CACHE_DIR` can be created and written: one probe file, removed | not writable (a read-only root with no `/tmp` volume) |
| `chart-cache` | on or off, its bounds (bytes, entries), and the free space of the volume holding the cache dir | (warns) the volume has less free space than the byte bound |
| `render-cache` | on or off, its TTL, and the cleared-tree cache TTL | never |
| `git`, `helm`, `kustomize` | present on `PATH`, with their paths and versions printed. With `CLEARANCE_CMP_TOOLS_DIR`, `helm` and `kustomize` are looked for in that directory only | missing; in the directory also: cannot be started, or a link that leads out of it |
| `tools-dir` | only with [`CLEARANCE_CMP_TOOLS_DIR`](settings.md#helm-and-kustomize-from-argo-cd-optional): the Argo CD version in its `argocd-version` file is that of the running `argocd-cmp-server`, patch version included, and the sidecar's user cannot write to the directory or to either program | (warns) another version, or one of the two cannot be read; the directory or a program can be written: mount it read-only. A directory that holds the token file fails `setting` |
| `netns` | the private network namespace: `on`, `off` (set so) or `unavailable` | `unavailable` while `CLEARANCE_CMP_NETNS=require`; otherwise `unavailable` warns |
| `fs-sandbox` | the filesystem sandbox of the render steps (Landlock): `on`, `off` (set so) or `unavailable` | `unavailable` while `CLEARANCE_CMP_FS_SANDBOX=require`; otherwise `unavailable` warns |
| `metrics` | off when `CLEARANCE_CMP_METRICS_DIR` is unset; otherwise the directory takes a probe file (removed) and a store already there reads. `CLEARANCE_CMP_METRICS_ADDR`, when set, is `host:port` | the directory is not writable; `CLEARANCE_CMP_METRICS_ADDR` is malformed or set without the directory. (warns) the store does not read (the next run starts it again) |
| `render-limits` | the render limits in force; whether `CLEARANCE_CMP_MAX_RENDERS` x `CLEARANCE_CMP_RENDER_MAX_MEMORY` fits the container's memory limit (cgroup `memory.max`) | (warns) it does not fit; a malformed limit fails `setting` |
| `argocd-version` | the Argo CD version in the build information of `argocd-cmp-server` (the repo-server's own binary, present only in the sidecar; read, never run) is 3.4 or later | older than 3.4 (OpenShift GitOps 1.20 and older); (warns) the version cannot be read |
| `plugin-socket`, `cmp-server` | `/home/argocd/cmp-server/plugins` exists (`--plugin-dir` changes it) and `/var/run/argocd/argocd-cmp-server` is present | (warns) either is missing, which is normal outside the sidecar |

`doctor` writes nothing except the probe files of the cache directory (and of the metrics directory, when set), registers no change, and prints no token.

Sample, from a sidecar whose seccomp profile does not allow the namespace:

```text
ok    settings       every sidecar setting is present and well formed (...)
ok    wait-job       a held change has two wait Jobs (CLEARANCE_WAIT_SYNC_JOB is on): the clearance-argocd-agent chart must be version 0.81.0 or later, ...
ok    token          /var/run/secrets/tokens/clearance is non-empty and readable (mode 0440); its content is never printed
ok    core           https://clearance.example.test is reachable (GET /healthz)
ok    core-auth      the core accepted the token (an authenticated read of a change that does not exist answered 404). ...
ok    chart-repos    https://git.example.test/platform/charts.git is allowed as https://git.example.test/platform/charts
ok    cache          /tmp/clearance-cmp-cache is writable
ok    git            /usr/bin/git git version 2.49.1
ok    helm           /usr/local/bin/helm v4.3.3
ok    kustomize      /usr/local/bin/kustomize v5.8.3
warn  netns          unavailable: renders run WITHOUT a private network namespace (...)  fix: optional hardening: ...
ok    fs-sandbox     on: render steps can read only the system directories, their source and their own scratch; the token is out of their reach (Landlock, mode try)
ok    render-limits  wall 30s per render (slot wait included), per step CPU 30s, memory 512Mi, stdout 32Mi; scratch 512Mi per render; 4 renders at once; fits the container's memory limit of 2.5 GiB
ok    metrics        off: CLEARANCE_CMP_METRICS_DIR is not set, runs record nothing (and nothing listens)
ok    plugin-socket  /home/argocd/cmp-server/plugins exists (...)
ok    cmp-server     /var/run/argocd/argocd-cmp-server is present
doctor: 14 ok, 1 warn, 0 fail
```
