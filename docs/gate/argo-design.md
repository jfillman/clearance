---
summary: "The Argo CD design pass for hard enforcement: the plugin, grant matching, the admission policy, the outcome source and the built grant and policy."
brief: >-
  This is the design record of phase 2, the hard gate at admission, spiked on a test cluster on 2026-11-03. It
  compares the shapes it tried: a Config Management Plugin on a multi-source Application, matching a grant on the
  stamped annotation, a native ValidatingAdmissionPolicy against a Kyverno policy, the Argo CD Notifications
  webhook as the outcome source, and how the plugin reaches the core. The chosen shapes were then built; the
  closing section describes the grant resource and the admission policy that ship in the agent chart, with the
  checks made against a real cluster.
audience: [author, operate]
depth: 3
component: gate
---

# The deployment gate: the Argo CD design pass and the grant

## Phase 2 design pass (2026-11-03) {#phase-2-design-pass-g-argo-1-2026-11-03}

Status: **Draft** as a design record; the shapes below are chosen, and since then built (the admission policy and
grant; the agent; the plugin and the PreSync wait; and the release
join: each section says its own status). Each was spiked on a test cluster (Argo CD 3.5.0,
Kubernetes 1.36.5, Kyverno 1.19.0) in scratch namespaces created and deleted for the purpose, in Warn mode only. The
two measurements that only mean something on a production-like cluster (Kyverno's failure modes under prod load, the cross-cluster
path) are prepared in [spikes/g-argo-1/prod-plan.md](https://github.com/jfillman/clearance/blob/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/prod-plan.md) and are
**Unverified** until someone runs them. The spike code and manifests are no longer in the repository; they are kept at commit 50d1f93e, in
[docs/spikes/g-argo-1/](https://github.com/jfillman/clearance/tree/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/).

### The chosen shapes

| Question | Chosen | Why, in one line |
| --- | --- | --- |
| (a) Where the CMP sits in a tenant Application | **The plugin replaces the Helm source.** The plugin source is the gitops (values) repo; the CMP fetches the Helm chart at the pinned tag and renders it with those values. The Application keeps no other generating source | A plugin source is handed only its own repository: `$appsrc` never reaches it (a1), and objects from any other source are not stamped |
| (b) What a grant matches | **The `clearance.hangar.io/rendered` annotation the CMP stamps**, keyed by group/kind/name, never the live spec | The stamp survived Argo's tracking annotation, a mutating policy and API-server defaulting byte for byte; the live object's canonical hash differed from the render for every object |
| (c) The admission engine | **A native ValidatingAdmissionPolicy**, `paramKind: ClearanceGrant`, one binding, `paramRef` by selector with **exactly one active grant per protected namespace**, objects as a map | In-process (about 1 ms, no webhook to time out); Kyverno's webhook refused Argo's writes in Audit/Warn mode while its controller was down on the test cluster |
| (d) The outcome source | **The agent watches Application status** | The watch saw every operation within a second, including one Notifications lost for good when its receiver was down for 30 s |
| (e) How prod reaches the core | **Two more foreign workloads** on the existing path (the workload cluster's issuer, the ingress route, a hostAlias): the CMP as `argocd-apps/argocd-apps-repo-server`, the agent as its own service account | The core's foreign authenticator already takes a list of service accounts; three config lists and one route change, no code |

### (a) The Config Management Plugin on a multi-source Application

A typical tenant Application is multi-source: an application chart (a Helm source whose value files
are `$appsrc/prod/...`) and the app's gitops repo as `ref: appsrc`; some installs add a third source,
such as a per-environment chart. The spike ran three shapes on a namespaced Argo CD 3.5.0 with a spike plugin
([spikes/g-argo-1/cmp](https://github.com/jfillman/clearance/blob/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/cmp/main.go)), against a real application chart at v0.3.168 and a values file in
this repository standing in for the gitops repo:

| Shape | Result |
| --- | --- |
| control: today's Helm source with `$appsrc` value files | renders the values (4 objects) |
| a1: the plugin source **is** the chart; its parameters name `$appsrc/...` value files | the plugin gets the chart directory only (22 files), no `ref` variable in its environment and no `$appsrc` path anywhere; it rendered the chart's **defaults** (2 objects, empty names) **without any error**. A plugin cannot read a ref source |
| a2: the plugin **replaces** the Helm source: it sits on the values repo and clones the chart at the pinned tag (`v0.3.168`, peeled to commit `c7e846a`) | renders the values (4 objects plus a ConfigMap from a plain directory source beside it); the stamps on the 4 chart objects matched a render of the same inputs on a laptop, so the render is deterministic across machines |
| deny: the plugin exits 1 | `ComparisonError: ... CMP processing failed ... tier 3 change denied by policy (spike): DG-POLICY; nothing syncs`, as the plugin wants |

What follows for the plugin and the ApplicationSet template:

- The protected Application has **one generating source**, the plugin on the app's gitops repo; the chart's repo, tag and
  path are plugin parameters set by the template that onboards the application. The `ref: appsrc`
  source can stay for the template's other environments but means nothing to the plugin. Any other generating source
  (such as a per-environment chart) must be rendered by the CMP too or left out of protected apps: an object from a
  non-plugin source carries no stamp and admission refuses it (seen in a2: the directory source's ConfigMap was the
  one object the policy flagged as unstamped).
- The CMP fetches the chart itself. When the chart's repository is public, a shallow clone at the tag works; the
  CMP records the **peeled commit**, not the tag, in the change subject. A private chart means an OCI
  chart pulled by digest with a registry credential mounted into the sidecar only. The gitops repo stays Argo's to
  fetch with its own repository credentials, which the CMP never sees.
- The render is `helm template <Application name> <chart> --namespace <destination>`: the release name and the
  namespace are part of what is hashed (the chart stamps `app.kubernetes.io/instance`), so the CI
  `clearance-gate` render must use the same two values for the parity test.
- The CMP computes the tree root as [The manifest-tree digest](subjects.md#the-manifest-tree-digest-built) defines it;
  the spike plugin's own line format predates that definition and is not the one to build.
- The CMP must set `metadata.namespace` to the destination on every namespaced object **before** hashing. Argo adds
  it to objects that lack it (the chart's `extraManifests` do), and without it the agent cannot reproduce the stamp
  (see b).
- **The merge commit is not the PR head.** The clearance-gate check registers the PR head; Argo syncs the merge
  commit on `main`. The rendered tree is the same, the commit is not, so the CMP must find the cleared change by
  **tree digest** (app, env, tree), not by repo, PR and head. The plugin and the core gain that lookup: a registration
  without `pr` answers the cleared change for the same app, environment and tree, and otherwise registers a new one.
- The CMP renders tenant input while holding a verifier token. Helm templates cannot execute code and the CMP runs no
  Kustomize exec plugins, but a CMP compromise would be a gate bypass (it chooses what it registers and stamps), so
  the sidecar is its own minimal image, mounts the clearance token in its container only, and the CI check's parity
  render on the control plane is the second opinion.

### (b) Grant matching on the stamped annotation

The question was whether the `clearance.hangar.io/rendered` annotation survives to admission and the live object,
and whether normalised spec equality is workable instead. a2 was synced into a protected scratch namespace with a
`MutatingAdmissionPolicy` that adds a label and an annotation to Deployments, under the spike's admission policy in
Warn.

- **The stamp survived** on every object, unchanged and equal to the CMP's hash: Argo added
  `argocd.argoproj.io/tracking-id` and `kubectl.kubernetes.io/last-applied-configuration`, the mutating policy
  added its label and annotation, and the API server defaulted the Deployment (`strategy`, `revisionHistoryLimit`,
  `progressDeadlineSeconds`, `imagePullPolicy`, `terminationMessagePath`, `dnsPolicy`).
- **Spec equality fails without a normaliser that knows every defaulter.** The canonical hash of the live object
  differed from the stamp for all four objects, the plain ConfigMap included (Argo's own annotations are enough).
- **The agent can still check content.** Argo applies client-side, and its `last-applied-configuration` is the
  rendered object plus the tracking id: hashing it with the tracking id removed reproduced the stamp for the
  ConfigMap, the ServiceAccount and the NetworkPolicy, and for the Deployment once the CMP's missing namespace was
  accounted for. That is the exception scan the agent needs ("a hash no grant lists"), without a normaliser. A sync
  with `ServerSideApply=true` has no last-applied annotation; protected apps stay on client-side apply until the
  agent reads Argo's managed fields instead.
- What the stamp does not do: admission cannot hash content (Kubernetes CEL has no digest function). A writer that
  copies a valid stamp onto other content is admitted, which is why the policy matches only Argo's controller (any
  other writer is the agent's exception, by construction), the CMP alone computes stamps, and the agent's scan
  compares the stamp with the last-applied content.

### (c) The native ValidatingAdmissionPolicy against a Kyverno ValidatingPolicy

Both policies were written for the same rule ([30-vap.yaml](https://github.com/jfillman/clearance/blob/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/manifests/30-vap.yaml),
[31-kyverno.yaml](https://github.com/jfillman/clearance/blob/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/manifests/31-kyverno.yaml)): match only Argo's application-controller, only
CREATE and UPDATE of main resources (`!has(request.subResource) || request.subResource == ''`), only namespaces
labelled `clearance.hangar.io/protected=true`; admit when the stamped object is listed in a valid grant at that hash.
Each case below was a server-side dry run impersonating the controller ([run-c.sh](https://github.com/jfillman/clearance/blob/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/run-c.sh)):

| Case | Native VAP (Warn) | Kyverno ValidatingPolicy (Audit, Warn) |
| --- | --- | --- |
| listed, stamped hash | admitted | admitted (when Kyverno was up) |
| stamp changed | warned: does not list ... at sha256:00 | warned |
| unlisted object | warned | warned |
| no stamp | warned | warned |
| another writer (cluster admin) | not matched | not matched |
| the `scale` subresource as the controller | not matched | not matched |
| grant marked invalid (`status.valid: false`) | warned | not checked: Kyverno has a clock, so it checks `expiresAt` instead (warned: expired) |
| grant named by the stamp does not exist | n/a (selector) | warned: not found |
| two active grants, the object in one | **warned by the other**: `paramRef` by selector evaluates every matching grant and each must pass | admitted (the stamp names the grant, `resource.Get` reads that one) |
| no grant at all, `parameterNotFoundAction: Deny` | **refused, in Warn**: a missing param is a binding error, not a validation result, so `validationActions: [Warn]` does not soften it. Argo's whole sync failed on it | n/a |
| no grant at all, `parameterNotFoundAction: Allow` | admitted silently (no warning, even with a bad stamp) | n/a |
| Kyverno's admission controller down (234 to 237 restarts on the test cluster during the spike) | unaffected | **refused**: `failed calling webhook ... connection refused` or `context deadline exceeded` (10 s timeout), in Audit/Warn, because the policy is `failurePolicy: Fail`. Argo failed to sync the Deployment four times in a row; 16 of 30 webhook calls were rejected with 503 |
| the policy deleted while Kyverno is down | gone at once | its webhook stayed about 4 minutes, until the controller came back to reconcile it |

Cost and latency:

- **CEL cost**, measured with the API server's own admission CEL compiler and evaluator (k8s.io/apiserver v0.36.3,
  [celcost](https://github.com/jfillman/clearance/blob/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/celcost/cost_test.go)): with the grant's objects as a **list** and `exists()`, a
  200-object grant costs 4,647 units (2,000 objects: 46,047); with a **map** keyed by group/kind/name, 52 units
  whatever the size. The budget is 10,000,000 per binding and 1,000,000 per expression, so neither shape is close,
  but the map is constant and is the one chosen. The API server type-checked the policy against the CRD's schema
  with no warnings.
- **Latency** (API server metrics on the test cluster): the VAP's checks took 21 ms for 20 evaluations, about 1 ms each;
  the Kyverno webhook averaged 0.5 to 1.2 s per call when it answered.
- Kyverno's 1.19 webhook is fine-grained: it carried the policy's namespace selector and match condition, so its blast
  radius was the policy's scope. Inside that scope, though, its availability is the gate's.

What follows for the admission policy:

- **Native VAP.** One policy, one binding, `paramRef` by selector `clearance.hangar.io/active=true` with no
  namespace (the grant is read from the admitted object's own namespace).
- **Exactly one active grant per protected namespace.** Because every selected grant must pass, the agent labels only
  the newest cleared grant active and that grant lists **every** object of its tree (with `changed` marking the diff),
  so unchanged objects stay admitted. Older grants stay for the record, unlabelled; what they list reaches admission only through `spec.carried` of the active
  one (see "The running tree and the active grant").
- **Expiry is the agent's.** Kubernetes CEL in admission has no clock; the agent sets `status.valid` (status
  subresource, written only by the agent) and removes the active label on expiry, and the policy checks
  `status.valid`. (Built later: the [grant-expiry webhook](grant-expiry-webhook.md#the-grant-expiry-webhook-i-44-built) is the clock beside
  the policy. When it is enabled and enforcing, expiry no longer depends on the agent running; it is off by default.)
- **The Warn to Deny toggle flips two fields**, `validationActions` and `parameterNotFoundAction` (Allow in Warn,
  Deny in Deny), and Warn has a gap the agent covers: with no grant, nothing warns.
- `auditAnnotations` must be typed: `string(params.metadata.name)` (an untyped `params.metadata.name` is refused at
  create).
- Kyverno is not used for the gate. It can stay the policy engine for other rules, such as a trusted-registry policy; a Kyverno outage must not decide
  whether a protected sync can land.

### (d) The outcome source

The same Application was synced with Argo CD Notifications sending a webhook on every finished operation
([50-notifications.yaml](https://github.com/jfillman/clearance/blob/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/manifests/50-notifications.yaml)) and a watch on the Application beside it
([run-d.sh](https://github.com/jfillman/clearance/blob/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/run-d.sh)):

| | Watch on Application status | Notifications webhook |
| --- | --- | --- |
| receiver or agent up | saw `Running` and then `Succeeded` within a second of `finishedAt` | delivered once, about 3 s after `finishedAt` |
| receiver down for one sync (30 s) | saw it (a watch relists on reconnect, so a restarted agent catches up from state) | 4 attempts in 8 s, then `giving up`, and the trigger was marked sent: **the outcome was lost for good** |
| first start | the current state | it back-filled two operations that had finished 9 and 22 minutes earlier |
| multi-source | `status.sync.revisions` and `status.operationState.syncResult.revisions` (plural) | the template's `.app.status.sync.revision` was empty (`<no value>`) |
| credential | the agent's own read of Applications on its cluster | the notifications controller would hold a token for the core on the protected cluster |

A release relay already lives with this (Rollouts and Argo notifications are at-most-once and fail
silently; the 15-minute heartbeat is the retry). An outcome record cannot wait for a heartbeat: it is what the change attestation
signs. **The agent watches.** It keys each outcome by the operation's `finishedAt` and the Application's UID, posts
it once (`deploy.outcome` through `POST /v1/records`, or the change-bound route when the core has it), and on restart
reposts the last operation, which the core must answer idempotently. It reports only an Application whose destination
namespace is labelled protected: a project can hold an environment the gate doesn't protect, such as a staging beside a
gated prod, and the agent has no read there.

### (e) How the CMP on the workload cluster reaches the core

The path exists: a workload on the workload cluster (service account `my-ns/my-ingestor`) holds a projected
token with audience `clearance`, reaches `clearance.example.com` and `clearance-api.example.com` through a
hostAlias to the core cluster's ingress (`10.0.0.10`), and the core verifies the token against the workload cluster's
public issuer `https://idp.example.com/oidc/prod` (`CLEARANCE_FOREIGN_*`, principal
`prod/<namespace>/<sa>`).

- **More than one service account: supported.** `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` is a comma-separated list of
  `<namespace>/<sa>` globs (`internal/authn`, `ForeignWorkloadAuthenticator.Allowed`). A new test,
  `TestSeveralServiceAccountsOfOneForeignCluster`, proves three prod accounts authenticate as three principals and a
  sibling account in the same namespace is refused. **Limit:** one foreign cluster per core (one issuer); a second
  protected cluster needs a list of issuers, a code change for later.
- **The CMP's identity** is the repo-server pod's service account, `argocd-apps/argocd-apps-repo-server`, with the
  projected `clearance` token mounted into the CMP sidecar only. **The agent** gets its own,
  `clearance-system/clearance-argocd-agent` (name to be fixed with the agent).
- **Config changes, all values on the core cluster, no code:**

  | Where | Change |
  | --- | --- |
  | `clearance-core` `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` | add `argocd-apps/argocd-apps-repo-server` and the agent's account |
  | `clearance-api` `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` (its own copy) | add the agent's account (the grant feed is read there) |
  | `CLEARANCE_VERIFIERS` | add `prod/argocd-apps/argocd-apps-repo-server` (the CMP registers changes) |
  | `CLEARANCE_PROVIDERS` | `argocd-cmp` for the repo-server principal; `argocd-agent` for the agent's, `kinds: [deploy.outcome, deploy.exception]` |
  | clearance-api roles | a grant-feed reader role for the agent's principal (today only auditors, notifiers, delegates and owners exist): part of the signed grant feed's work |
  | The core's HTTPRoute | add `Exact /v1/records` (probed from outside the cluster: `/v1/clearances` reaches the core, 401 without a token; `/v1/records` is a 404 at the ingress today) |
  | The workload cluster: Argo CD's Helm values and the agent's chart | the hostAlias and an egress NetworkPolicy to 10.0.0.10:80 for the repo-server and the agent |
- **In the test setup the route is plain HTTP across the LAN** (https on the test hostnames is a 404 at the ingress). A
  verifier token on that hop is a lab limitation the decision records; a real deployment terminates TLS at the route.
- **The grant feed's seq is not enough on its own.** The core signs a grant feed per cluster whose seq
  restarts at 1 if the core's database is rebuilt. The agent's grant sync must therefore keep a feed epoch beside the
  seq it last applied (the chain's genesis hash or a per-database id that the feed carries), so it can tell a rebuilt
  core (new epoch: start again at 1) from a replay (same epoch, lower seq: refuse) without an operator resetting its
  stored seq.

### The grant and the admission policy (Built) {#g-argo-2-the-grant-and-the-admission-policy-built}

Status: **Built** (manifests in [`providers/argocd/crd/`](https://github.com/jfillman/clearance/tree/main/providers/argocd/crd/), tested against a real
kube-apiserver), and applied on test clusters, in Deny on OpenShift Local (2026-12-23). The agent chart renders them behind `admission.enabled` (below); an
installer that renders the policy itself is unchanged, and `providers/argocd/crd/admission.yaml` is generated from the
chart template, so there is one source. Warn until `gate.enforce`.

**The policy ships in the agent chart (Built; live checks owed).** `charts/clearance-argocd-agent` renders
`clearance-protected-writes`, `clearance-argocd-limits`, `clearance-grant-writer` and `clearance-protected-namespace` and their bindings when `admission.enabled` is true (default
false, so nothing changes for an install that renders them itself). Values: `argocd.applicationControllerServiceAccount`
(`<namespace>/<name>`, the controller whose writes to a protected namespace are held to the grant; required, the render fails naming it when
missing; OpenShift GitOps' is typically `openshift-gitops/openshift-gitops-argocd-application-controller`), the cluster's other
controllers in `argocd.additionalApplicationControllers` ([argo-agent.md](argo-agent.md), "Further Argo CD controllers"), the agent's own
service account (from `serviceAccount.name` and the release namespace), the wait Job's pins from `waitJob.*`, the API
group from `productDomain` (the domain's policy alone, so `domainMigration.step: 3`; for steps 1 and 2 render them with
`clearance product-domain policy`), `admission.createClock`, and Warn or Deny from `gate.enforce` under its existing guard
(Deny is refused unless grant expiry enforces, or `grantExpiry.acceptResidualRisk` is set). Apply the policy in a later Argo
CD sync wave than the grant-expiry webhook. CI: a Go test (`internal/tools/charttest`) fails when `admission.yaml` and the chart's
render with `internal/tools/charttest/testdata/admission-example-values.yaml` differ, renders the Deny and no-CA forms, checks the
domain form against `crd.Policy`, and checks the missing-identity failure; the `admission-policy` envtest runs on the
generated file. Regenerate it with `UPDATE_ADMISSION=1 go test ./internal/tools/charttest/ -run TestAdmissionPolicyFileIsTheChartsRender`.

The group (`clearance.hangar.io`, the legacy name, which an existing install keeps by naming it as its product domain, see product-domain.md) and the gate's label and annotation prefix come from the product domain, which every install names from 0.75.0 (a new install: `clearancehq.dev`). The labels on
namespaces (`protected` and the others the policies select on) and the Application annotations follow the same steps from
0.76.0, read under both prefixes at every step. A product domain
moves the group, the grant labels and the stamp annotations to `<domain>` in three steps, with the two CRDs and both sets of policies side by side through step 2:
[product-domain.md](../product-domain.md).

- **`ClearanceGrant`** (`clearancegrants.clearance.hangar.io/v1`, namespaced in the protected namespace):
  `spec.subject` (`commit`, `tree`: the [manifest-tree digest](subjects.md#the-manifest-tree-digest-built) root),
  `spec.objects` (a **map** keyed `<group>/<kind>/<name>`, core group empty, each `{rendered, changed}`: every object of the
  tree, not only the diff), `spec.expiresAt`, `spec.clearance` (`id`, `tier`, `policy.name`/`version`), `spec.signature`
  (the signed grant the agent verified; admission does not read it), and `status.valid` (with `reason`, `checkedAt`), a
  status subresource. This follows the design pass (b)(c), not the card's `objects[]` list.
- **`clearance-protected-writes`** (ValidatingAdmissionPolicy, `paramKind: ClearanceGrant`) matches CREATE and UPDATE
  of namespaced main resources in namespaces labelled `clearance.hangar.io/protected=true`, and only when the writer is
  `system:serviceaccount:argocd-apps:argocd-application-controller` (every `matchConditions` term `has()`-guarded). It
  requires the object's `clearance.hangar.io/rendered` stamp, the namespace's active grant to be `status.valid`, and
  the grant to list the object's key at exactly that stamp. `auditAnnotations` carries `grant: <name>`. **One**
  binding, `paramRef` by selector `clearance.hangar.io/active=true` with no namespace: the grant is read from the
  object's own namespace, and the agent keeps exactly one active per namespace.
- **A dry run is let through** by `clearance-protected-writes`, by `clearance-argocd-limits` and by the grant-expiry webhook
  (the match condition `not-a-dry-run`). The API server stores nothing for a dry run. Argo CD compares with one when it uses
  server-side diff, so a refusal there would leave an application `Unknown` while its change is held. Two things follow:
    - A dry run as Argo CD's controller does not say whether the gate would admit the write: the answer is always yes. Ask with a real
      write.
    - With no active grant, a Deny binding refuses a dry run too, because the API server looks for the grant before it reads the
      match conditions (below).

  `clearance-grant-writer` judges a dry run like a write.
- **`clearance-argocd-limits`** (no param, so it matches nobody but Argo CD's application controller and never touches
  the control plane) closes what the protected-writes policy cannot see. In a namespace labelled
  `clearance.hangar.io/protected=true` it refuses the controller's write to **any subresource** (`/scale` would change
  `spec.replicas` with no stamp, `/status` is not stamped either), and its **CREATE, UPDATE or DELETE of Endpoints or
  EndpointSlices**. Those two are excluded from the protected-writes policy because the controller-manager writes them
  and a Deny binding with no grant would refuse it; an Endpoints object kept in Git can steer a selector-less Service
  to any address, so **Endpoints and EndpointSlices managed from Git are refused in a protected namespace** (use a
  Service selector, or an `ExternalName` Service, or keep them outside the protected namespace). The controller-manager,
  an HPA's `scale` write and people are not matched. Cluster-scoped, it refuses the controller's **UPDATE of a Namespace (or of its `status` or `finalize`
  subresource, which carry the labels too) that carries `clearance.hangar.io/protected=true` and would no longer**: the label is the gate's namespace selector, so
  removing it would lift the gate. The same rule covers the controller's **DELETE of a Namespace that carries the label**: deleted and
  created again without it, the namespace would be out of the gate too. (The API serves no DELETE on `status` or `finalize`, so
  only the Namespace itself is matched.) It covers the Namespace object, not what is in it: Argo CD's delete of an ordinary
  object in a protected namespace is not refused. It finds the protected namespace through `namespaceObject` and the old Namespace,
  not a `namespaceSelector`, because a selector on a Namespace UPDATE is matched against the new labels. Its binding
  follows `gate.enforce` like the others (Warn or Deny, always Audit).
- **Unprotecting a namespace.** A person with RBAC on Namespaces removes the label by hand,
  `kubectl label namespace <ns> <domain>/protected-` (and the legacy key, if the namespace carries it: a namespace labelled
  under either prefix is protected), and only then is the Git change that drops the label merged. If the application self-heals, pause self-heal (or
  auto-sync) on it first, or Argo CD puts the label back before the change merges; turn it on again after the sync. Until the person acts, Argo CD's sync
  of that change is refused and the application shows the refusal, which is the intended signal. The person's change
  is an ordinary API write, so the cluster's audit log records who made it. Once the label is gone, Argo's write of the
  Namespace without it is admitted.
- **Retiring a protected namespace.** The same order: a person removes the label first (the command above), then the Application is
  deleted, or the Namespace is dropped from Git and pruned. If the application self-heals and the Namespace in Git carries the label, pause
  self-heal (or auto-sync) first, as above. Without that step Argo CD's delete of the Namespace is refused in Deny: an Application being
  deleted with its resources **stays stuck deleting**, with the refusal in its conditions, and its other resources may already be
  gone; a prune fails the sync. To release it, remove the label first. For an Application being deleted, then refresh it: Argo CD tries
  the delete again and it is admitted. For a refused prune a refresh is not enough, since it starts no sync: run a new sync with prune
  (`argocd app sync <app> --prune`). If the agent labelled the namespace (its `protected-by` label is `optin`), opt the Application out first and wait for
  the agent to take the label off: while the Application still asks for protection, the agent puts a label removed by hand back. In
  Warn the delete goes through with a warning and an audit entry. A person's own delete of the Namespace is never matched.
- **`clearance-grant-writer`** admits CREATE and UPDATE (and `/status`) of a ClearanceGrant only from
  `system:serviceaccount:clearance-system:clearance-argocd-agent`. It matches DELETE too: the agent, and two of the
  cluster's own controllers, `system:serviceaccount:kube-system:namespace-controller` (it deletes the grants with their
  namespace, which would otherwise stay Terminating) and `system:serviceaccount:kube-system:generic-garbage-collector`,
  delete a grant; anyone else is refused in Deny and warned (and audited) in Warn. Without it, whoever could delete the
  active grant made the gate fail closed in Deny and admit silently in Warn. The two names assume kube-controller-manager
  runs with `--use-service-account-credentials` (kubeadm's default), so each controller calls the API server as its own
  service account. A control plane that runs its controllers as `system:kube-controller-manager` instead is refused
  the delete in Deny, and a protected namespace with a grant in it then stays Terminating.
- **`clearance-protected-namespace`** (`paramKind: ClearanceGrant`) covers the protected Namespace itself. Argo CD applies an
  application's Namespace before anything else, the wait Job included, so the other policies and the wait come too late for it. The
  policy refuses the gated controller's UPDATE of a protected Namespace when all of these hold:
    - the gate renders the Namespace: the old or the new object carries the `rendered` stamp;
    - a label, an annotation, a finalizer or an owner reference changes, or the `rendered` stamp is removed. The gate's own stamps, Argo CD's tracking
      id and the last-applied configuration change with nearly every sync and do not count, so a held sync without a real change to
      the Namespace still waits and then succeeds in one go;
    - the namespace's active grant is not valid, or lists `/Namespace/<name>` at that hash neither in its objects nor in a carried tree.

  A dry run is left alone, since it stores nothing: Argo CD compares with one when it uses server-side diff.

  The agent puts the Namespace of every live change into the active grant of that namespace. A change that renders only the
  Namespace is carried by the active grant of the others, at most 8 of them and the newest first; with no other change it has a grant of its own.

  Its limits:
    - **In Warn it only warns.** The change to the Namespace is live before the approval.
    - **With no active grant it allows**, in Deny too (`parameterNotFoundAction: Allow`). The API server looks for the grant before it
      asks who writes, so Deny would refuse everybody's change to such a Namespace, an administrator's too.
    - **A new namespace is created with its labels before the approval**, because the wait Job runs in it. Nothing else of the
      application does before then.
    - **A Namespace without the stamp is not covered**: one that an application outside the gate owns, one from a second source without
      the plugin, `managedNamespaceMetadata`, and `CreateNamespace=true` without a Namespace in Git. A Namespace that was taken out of
      Git keeps its stamp. A later `managedNamespaceMetadata` is then refused, because Argo CD's write would take the stamp off. That sync
      does not succeed by itself: Argo CD tries it again, as often as the Application's `retry` says, until an administrator removes the stamp.
    - **The stamp is compared, not the content**, as for every other object.
    - **Other cluster-scoped objects are in no grant**, and nothing here covers them.
- **Warn to Deny** flips two fields together on the first binding: `validationActions` `[Warn, Audit]` to `[Deny, Audit]`
  and `parameterNotFoundAction` `Allow` to `Deny`; the grant-writer binding follows `validationActions`.
- **Found while testing: a Deny binding with no active grant refuses every matched write in the namespace, from any
  user,** because the API server resolves the param before it evaluates `matchConditions`. The spike saw this only
  for Argo. Consequences: the agent must always leave one active grant on a protected namespace (the order is: create
  the grant, then label the namespace protected); the policy excludes what the agent needs to bootstrap and what the
  control plane writes on its own and Argo never applies (`clearancegrants`, events, endpoints, endpointslices,
  leases); and Deny with no grant freezes the namespace's controllers (a ReplicaSet cannot create Pods) until a grant
  is active. That is the fail-closed outcome the design wants, but it is why Warn uses `Allow`.
- **Envtest** (`providers/argocd/crd/test_admission.py`, CI `admission-policy`, over both modes): admit (listed
  ConfigMap and Deployment, an update; a carried tree's hash, below); refuse (unlisted, wrong hash on create and update, no stamp, `generateName`
  with no name, expired grant, grant with no status, two active grants, no active grant); not matched (another
  writer, another service account, an unprotected namespace, a labelled Namespace object); `clearance-argocd-limits`
  (Argo's `scale` and `status` writes, Endpoints and EndpointSlices, removal of the protected label and deletion of a Namespace that carries it refused; the
  controller-manager's Endpoints and EndpointSlice writes, an HPA's `scale`, a person's removal of the label or deletion of the
  Namespace, and Argo's deletion of a Namespace without the label admitted);
  a dry run of each refused write (let through, and nothing stored); grant writes (agent only, status included, the CRD's schema); the audit annotation in the API server's audit log; no
  CEL error in any response.
- **The injected wait Job.** The CMP adds an unstamped PreSync Job labelled
  `clearance.hangar.io/injected: wait`. The policy exempts only a Job that is **exactly what the CMP builds**
  (`providers/argocd/cmp/job.go`), as an **allowlist of fields**: any Job, pod or container field the CMP does not set
  is refused (probes, `lifecycle`, `dnsConfig`, `serviceAccountName`, `nodeName`, tolerations, init containers, host
  namespaces, ports, sysctls, `ttlSecondsAfterFinished`, ...), except the values the API server defaults before
  admission (`dnsPolicy: ClusterFirst`, `schedulerName: default-scheduler`, completions and parallelism 1, `suspend: false`,
  the generated selector, `terminationMessagePath`, the projected volume's `defaultMode`), each held to its default.
  The Job must have that label and the PreSync hook; one container on the pinned wait image (a digest reference
  set at install time; empty means no exemption); `args` `[--change <id> --timeout
  <duration>]` (only the id and the duration vary); `env` exactly `CLEARANCE_URL=<the pinned core URL>` and
  `CLEARANCE_TOKEN_FILE=/var/run/secrets/tokens/clearance`; every `securityContext` value pinned to the CMP's (pod: `runAsNonRoot: true`, user and group 65532, seccomp
  `RuntimeDefault`; container: no privilege escalation, read-only root filesystem, `capabilities.drop: [ALL]`);
  `automountServiceAccountToken: false` and **no**
  `serviceAccountName` (the CMP has no setting for one, so the pod runs as the namespace's default account, and only the projected
  token with audience `clearance` is mounted); `hostAliases` exactly the pinned one (none when the pin is empty); one
  read-only mount of the one projected token volume. The waiter mounts a clearance token, so anything that could
  redirect it is refused. It still needs an active grant to exist under Deny (the param resolves first). Envtest: the CMP's
  Job is admitted; about 40 deviations (listed in `test_admission.py`) are each refused by the policy.
- **Not checked by the policy:** the stamp's content (CEL has no digest function), expiry by time (the agent's
  `status.valid`; now also the [grant-expiry webhook](grant-expiry-webhook.md#the-grant-expiry-webhook-i-44-built)'s clock, and the policy's
  optional CREATE-only clock), the signature. Those stay the CMP's and the agent's.
