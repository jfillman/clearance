---
summary: "The grant-expiry webhook, which refuses a write under an expired grant even when the Argo CD agent has stopped."
brief: >-
  The grant-expiry webhook is the clock the admission policy lacks: a separate Deployment, off by default, that
  compares each grant entry's expiry with its own clock. It can only refuse. It starts in audit and then enforces. The
  page has what you get, its modes and values, its tests against a replay of the admission cases, and the live checks
  owed.
audience: [operate, author]
depth: 3
component: gate
---

# The deployment gate: the grant-expiry webhook

It runs beside [the Argo CD agent](argo-agent.md).

## The grant-expiry webhook (Built) {#the-grant-expiry-webhook-i-44-built}

Status: **Built**, off by default; tested in Go (table-driven, a replay of every `test_admission.py` case against the handler) and against a
real kube-apiserver (`providers/argocd/grantexpiry/test_webhook.py`, envtest, CI `admission-policy`). **Not applied** to any cluster: an
installer turns it on (values below). Code: `internal/providers/argocd/grantexpiry`; chart:
`charts/clearance-argocd-agent`, `grantExpiry`.

**What you get.**

- **Expiry holds even when the agent stops, once the webhook enforces** (`grantExpiry.enabled` and `grantExpiry.enforce`;
  both off by default, and audit only warns). The admission policy has no clock: an expired grant stops admitting only once the agent marks
  it `status.valid: false`. If the agent crashes, is evicted, loses its RBAC or has its writes refused, an expired grant keeps admitting every
  write it lists. The webhook compares every matching entry's expiry with its own clock on every Argo CD write to a protected namespace,
  CREATE and UPDATE, so in enforce expiry no longer depends on any process having written anything.
- **It can only refuse.** The webhook never admits what the policy refuses: both must pass. It mirrors the policy's matching exactly and adds
  the clock. It allows a write only if an entry lists the object's key (`<group>/<kind>/<name>`) at exactly its stamped hash and that entry
  is unexpired: the grant's own `objects[key]` (`spec.expiresAt`, and `objects[key].expiresAt` when the entry has one, as a merged grant's
  do), or a `carried[]` entry that lists the key at the hash (its `expiresAt`, and the object's own when set). An expired matching entry is
  never rescued by an unexpired entry that does not match. A missing or unreadable expiry counts as expired. As in the policy, every active
  grant of the namespace must pass, and with none the write is refused. The gate's own wait Jobs are exempt exactly as in the policy
  (the same field allowlist, the pinned URL or the previous one, with or without the CA volume). It reads no `status`: `status.valid` stays
  the policy's check.
- **Audit first.** `grantExpiry.enforce: false` (the default once enabled) always allows. A write enforce would refuse gets a warning, and when
  the clock is the reason, the audit annotation `clearance.hangar.io/expired-grant` (`<namespace>/<grant>: <reason>`), so the API server's
  audit log lists exactly the writes enforce would refuse because of expiry (the writes the policy alone admits
  while an expired grant is still marked valid). The configuration is `failurePolicy: Ignore` in audit.
- **Option 0, hardening for the agent** (off by default): `ha.enabled` runs two agent replicas behind one `coordination.k8s.io` Lease (only the
  holder runs the loops; a holder that cannot renew within 10 s stops and exits; every grant, state, Application and namespace
  write goes through the lease's fence, refused once the lease is no longer surely held and given a deadline one retry period
  before the earliest takeover, so a replica that stalled past its lease and resumed cannot overwrite the new leader; the agent
  refuses a lease duration shorter than the renew deadline plus two retry periods), RollingUpdate, a PodDisruptionBudget (`minAvailable: 1`) and a
  topology spread. `statusHeartbeat` (for example `5m`) refreshes `status.checkedAt` of every valid grant once it is that old, so its age shows
  a stalled expiry pass. `alerts.enabled` renders a PrometheusRule and a PodMonitor: `ClearanceGrantStatusStale` (an active grant's
  `checkedAt` older than `alerts.checkedAtStaleAfter`), `ClearanceGrantExpiredButValid` (an active grant past `expiresAt` still valid: the
  state the webhook exists for) and `ClearanceGrantExpiryNotSynced`. The grant times come from the webhook pods' `/metrics`, because a stalled agent cannot
  report its own stall.
- **An optional CREATE-only clock in the policy itself** (option 2'), off as shipped: the `createclock` variable of
  `providers/argocd/crd/admission.yaml` (the installer renders `true`). On a CREATE the API server stamps `metadata.creationTimestamp` with its
  own clock before admission runs, overwriting what the client sent, so the policy can refuse a CREATE after the grant's `spec.expiresAt`. It
  says nothing on an UPDATE, and every Argo CD re-sync is an UPDATE, so it is defence in depth, not the fix. It is stricter than the webhook:
  it reads only the grant's own expiry. Proven on envtest (`test_admission.py`, both modes); verify it live with a create
  under a grant whose `expiresAt` has passed before it is turned on (not a dry run, which is let through).

**Guardrails.**

- **The chart refuses `gate.enforce: true` unless `grantExpiry.enabled` and `grantExpiry.enforce` are both true.** `gate.enforce` is the mode
  the policy's first binding runs in: the chart renders the policy and its bindings when `admission.enabled` is true
  (default false), and an installer that renders the policy itself runs the binding in this mode. The only override
  is `grantExpiry.acceptResidualRisk: true`, set knowingly. The same rule refuses the way back in the wrong order: the webhook cannot return
  to audit while the policy denies.
- **The narrowest scope the API allows.** `namespaceSelector: clearance.hangar.io/protected=true`, CREATE and UPDATE, `scope: Namespaced`,
  `resources: ["*"]` (no subresources), and `matchConditions`: Argo CD's application controller only (and any listed with `requireGrant: true`), no subresource, no dry run, and not the resources
  the policy excludes (`clearancegrants`, core `events` and `endpoints`, `events.k8s.io` events, `endpointslices`, `leases`), so the agent can
  bootstrap and the control plane keeps writing. A ValidatingWebhookConfiguration has no `excludeResourceRules`, hence the conditions. Every
  expression is `has()`-guarded (a CEL error in a match condition refuses under `Fail`); each guard and each exclusion has a test, in CEL and
  on a real API server. Blast radius: Argo CD's controller, and any listed with `requireGrant: true`, writing to a protected namespace. Nobody else, no
  other namespace.
- **Fail closed, narrowly, at enforce.** `failurePolicy: Fail`, `timeoutSeconds: 3`, `sideEffects: None`, `matchPolicy: Equivalent`. A dead
  webhook closes the gate for protected namespaces, which is what "no active grant" already does under Deny: no new kind of outage. A pod
  whose grant cache has not synced, or has not heard from the API server for `maxCacheAge` (10 min), is not Ready, and refuses in enforce.
- **No credential, no writes.** The webhook is its own Deployment (`clearance-grant-expiry`, the agent's image with command
  `/grant-expiry`, never the agent's process) and its own service account, whose RBAC is `get`, `list`, `watch` on `clearancegrants`. It
  holds no Clearance token and calls no Clearance API. Two replicas, `maxUnavailable: 0`, a PDB (`minAvailable: 1`), spread across nodes and
  zones; the chart refuses enforce with fewer than two. On SIGTERM it reports not Ready and keeps answering for `--shutdown-delay` (5 s)
  while its endpoint is removed.
- **TLS is the core's scheme** ([tls.md](../tls.md)): a cert-manager Certificate, signed by the chart's own namespaced CA by default (a
  self-signed Issuer, a CA Certificate and a CA Issuer: nothing but cert-manager is needed, no trust-manager) or by a named Issuer or
  ClusterIssuer such as a shared cluster CA (`grantExpiry.tls.certManager.issuerRef`). cert-manager's CA injector writes the configuration's
  `caBundle` (`cert-manager.io/inject-ca-from`). Without cert-manager: `tls.certManager.enabled: false`, a `kubernetes.io/tls` Secret
  (`existingSecret`) and its CA (`caBundle`). The certificate is re-read when it changes, as the core's is.
- **Clock skew: none.** `grantExpiry.skew` (`--skew`, default `0s`) would let an entry live that long past its expiry; never negative. Entries
  expire on the webhook pod's clock, as they do on the agent's today.

**With a core before 0.78.0, stay in warn mode.** There, an application that is still running loses its grant seven days after its
change was cleared, by default ([issue 691](https://github.com/jfillman/clearance/issues/691)). In enforce, its namespace can then refuse every
write the policy covers, Argo CD's self-heal and the pod that replaces a lost one included, until its next change is cleared.
After the upgrade, wait until the core has [given the lost grants back](../upgrade/notes-0-78.md#running-version-keeps-its-clearance).

**Rollout, and why the order matters.** `failurePolicy: Fail` refuses only an unreachable webhook, not an audit-mode allow, so a pod still in
audit would let an expired grant through after the policy went to Deny. The order:

1. `grantExpiry.enabled: true` (audit). Watch the warnings and the `clearance.hangar.io/expired-grant` annotations; nothing is refused.
2. `grantExpiry.enforce: true`. The Deployment rolls to `--mode=enforce`; its readiness probe asks for that mode (`/readyz?mode=enforce`), so
   a pod still in audit is not Ready. Sync waves order it: the certificate (`grantExpiry.syncWaves.certificate`, 0), the Deployment, its
   Service and PDB (1), then the configuration (2), so `Fail` takes effect only once every pod enforces. From here the webhook alone refuses
   what the policy would refuse on matching and expiry, so flip it only after audit was clean.
3. Only then `gate.enforce: true`: the policy's binding to Deny. It belongs in a later wave than the configuration (or a later sync).

**Leaving enforce runs in reverse, as two separate changes**: `gate.enforce: false` first (the policy stops denying); only after that has
synced, `grantExpiry.enforce: false` (the webhook returns to audit and `Ignore`). The chart refuses a render with the policy in Deny and the
webhook not enforcing. Sync waves are one fixed order and cannot reverse on the way down, hence two changes.

**Settings** (`charts/clearance-argocd-agent`):

| Value | Default | Meaning |
| --- | --- | --- |
| `gate.enforce` | `false` | The policy's mode: Warn when false, Deny when true. Rendered by the chart when `admission.enabled` is true, otherwise as the installer runs it; `true` needs the webhook enforcing (above) |
| `grantExpiry.enabled` | `false` | Render the webhook (nothing renders when false) |
| `grantExpiry.enforce` | `false` | Enforce and `Fail`; false is audit and `Ignore` |
| `grantExpiry.acceptResidualRisk` | `false` | The recorded override of the `gate.enforce` rule |
| `grantExpiry.replicas` | `2` | At least 2 to enforce |
| `grantExpiry.timeoutSeconds` | `3` | The API server's call timeout (1 to 30) |
| `grantExpiry.skew` | `0s` | Clock-skew allowance |
| `argocd.additionalApplicationControllers` | `[]` | The cluster's other Argo CD controllers, `{serviceAccount: <namespace>/<name>, requireGrant: false}` (below). Needs `admission.enabled` |
| `grantExpiry.argocdUser` | `argocd.applicationControllerServiceAccount`'s, or `system:serviceaccount:<argocd.namespace>:argocd-application-controller` | The gated controller's username (one) |
| `grantExpiry.maxCacheAge` | `10m` | Not Ready (and refusing in enforce) after this long without word from the API server; one unit, above 330 s (a quiet watch's length) |
| `grantExpiry.syncWaves` | `{certificate: "0", deployment: "1", webhook: "2"}` | Must ascend |
| `grantExpiry.tls.*` | cert-manager, own CA | As the core's `tls.certManager.*`; or `existingSecret` and `caBundle` |
| `waitJob.previousImage` | empty | The previous wait image, also accepted by the policy's exemption, the webhook and the agent's exception scan for one release after `waitJob.image` changes; a held wait Job still on it is neither refused nor reported as out-of-band. Any other image still is. Empty: only `waitJob.image`. Ignored while `waitJob.image` is empty |
| `waitJob.previousURL` | empty | The previous core URL, also accepted by the policy's exemption, the webhook and the agent's exception scan for one release after `waitJob.url` changes; a held wait Job still carrying it is not reported as out-of-band. Any other URL still is. Empty: only `waitJob.url` |
| `exceptions.ignoreManagers` | empty | Field managers whose writes the exception scan does not report as out-of-band (the agent's `--ignore-manager`, repeated). An object with no stamp whose newest write is by one of them is skipped (a stamped object is still checked against its grant); the scan logs how many objects it skipped, so the skip is not silent. A field manager name is supplied by the writing client and is not authenticated: anyone who can write to an object in a protected namespace can use a listed name, and that write is then not reported. List a manager only when write access to the protected objects is limited to that controller. On OpenShift the example sets `openshift.io/image-registry-pull-secrets_service-account-controller` and `service-ca-operator` |
| `waitJob.statusURL` | empty | The base URL `clearance-wait` reads `/readyz` from: the core's `<core name>-status` Service, `http://<core name>-status.<namespace>.svc:<port>` when the wait runs in the core's cluster. When set, the wait Job may carry `CLEARANCE_STATUS_URL` with exactly this value, in the policy's exemption, the agent's exception scan and the webhook (`--wait-status-url`); a Job with any other status URL is refused. Set the plugin's `CLEARANCE_STATUS_URL` to the same value. Empty: no pin; the policy and the Job are as before |
| `ha.enabled` | `false` | Two agent replicas behind a leader Lease, a PDB, a spread |
| `statusHeartbeat` | empty | Refresh `status.checkedAt` this often (e.g. `5m`); with alerts, one unit, positive and below `alerts.checkedAtStaleAfter` |
| `alerts.enabled` | `false` | PrometheusRule and PodMonitor; needs `grantExpiry.enabled` and `statusHeartbeat`. With `metricsListen` and `optIn.enabled` also `ClearanceApplicationNotAdopted` and a PodMonitor for the agent ([the adoption form](annotation-opt-in.md#a-new-application-held-from-its-first-version)); remove your own monitor for the agent first |
| `metricsListen` | `""` | `host:port` for [the agent's metrics](trust-model.md#the-agents-metrics). Empty: off |

**Further Argo CD controllers.** An unlisted Argo CD controller is neither gated nor limited. What listing one does:
[sidecar.md](../install-argocd-plugin/sidecar.md), "More than one Argo CD on the cluster".

The webhook's flags (`/grant-expiry --help`): `--mode`, `--argocd-user` (`CLEARANCE_ARGOCD_USER`; comma-separated from 0.77.0, an empty element is a start error), `--skew`, `--grant-api`, `--listen` (`:8443`, POST `/validate`),
`--probe-listen` (`:8080`: `/healthz`, `/readyz`, `/metrics`), `--tls-cert-file`, `--tls-key-file`, `--max-cache-age`, `--wait-image`,
`--wait-url`, `--wait-previous-url`, `--wait-previous-image`, `--wait-host-alias`, `--wait-ca-configmap`, `--wait-pod-ids` (set from `podSecurity.ids`), `--shutdown-delay`. `--wait-previous-image`
(`CLEARANCE_WAIT_PREVIOUS_IMAGE`, empty by default; the agent has it too, from the same `waitJob.previousImage`) is the one image beyond `--wait-image` the webhook's exemption and the agent's exception scan accept; the policy's exemption is rendered with the same two images. `--wait-previous-url` (`CLEARANCE_WAIT_PREVIOUS_URL`, empty by default) is the same for the core URL, on the webhook and the agent, from `waitJob.previousURL`. The agent's new flags: `--leader-elect`,
`--leader-lease`, `--leader-lease-duration`, `--leader-renew-deadline`, `--leader-retry-period`, `--identity` (`POD_NAME`),
`--status-heartbeat`.

**Not verified:** none of this has run on a cluster. Unverified: the webhook's latency under Argo CD's sync bursts on a real cluster (the
decision is an in-memory lookup), cert-manager's CA injection timing on the first install (the configuration is applied in audit, `Ignore`,
long before it becomes `Fail`), and the CREATE-only clock on a production API server (proven on envtest 1.36.2 only).
