---
summary: "The deployment gate: tiers, who clears, enforcement, outage policy, exceptions and the Argo CD agent. Mostly reviewed design; its status line is under review."
brief: >-
  The page keeps the deployment gate's design as reviewed on 2026-10-31 and adds sections headed Built as pieces
  landed, so most of it is design history. Its opening status line is dated v0.30.0 and is out of date; it is
  under review, and the split of this page (DOC-6) takes it. A change gets tier 0 to 3 from the rendered diff.
  Tiers 0 and 1 clear by policy; tier 2 needs one owner-group person; tier 3 needs two people, one from an
  outside group, never the proposer or a source author. A holding change expires after seven days and a new head
  supersedes it. Built sections cover the clearance token, protected environments and the outage policy,
  exceptions, break-glass, the signed grant feed, the Argo CD agent, the grant-expiry webhook and the Terraform
  plan subject. Several live checks are listed as not yet run.
audience: [author, operate]
depth: 3
component: gate
---

# The deployment gate (Clearances): design pass, 2026-10-31

Status (v0.30.0): **phase 1a built** (the gate's core, v0.19.0; in Go since R-1c), fed by the CI system's
`clearance-gate-` check (advisory until a deployment makes it required) and `clearance register` (v0.23.0), and answered to GitHub Actions
deployments by the App's protection rule (v0.22.0; [provenance-app.md](provenance-app.md)). **Not built**: phase 2
admission (the pulled grant and the admission policy), `deploy.exception` and outcome records. **Phase 2's shapes are
chosen** ([Phase 2 design pass](#phase-2-design-pass-g-argo-1-2026-11-03), Draft, spiked on a test cluster 2026-11-03):
the admission policy is a native ValidatingAdmissionPolicy, not the Kyverno policy the first draft below names. The
design below is as reviewed; the Built sections at the end say what exists.
G-TF-1 adds a second subject beside the manifest tree, a saved Terraform plan, with its
own tier table ([The terraform-plan subject](#the-terraform-plan-subject-g-tf-1)), and defines the digest a manifest
change binds to ([The manifest-tree digest](#the-manifest-tree-digest-built)).

Clearance has two boundaries. The **runtime boundary** is built: every tool call an agent makes goes through the
gateway, is decided by policy and recorded as evidence. The **deployment boundary** is this document: may a change
land in a protected environment, and can we prove afterwards that it did so under policy? The product site names the
screen **Clearances**; the UI design doc calls it board C1 and the portal panels T1. This is the design pass written
before anything is built (decision 2026-10-31). It proposes; it decides nothing the design review has not.

## What exists, and what the gate adds

| Today | Gap the gate closes |
|---|---|
| A release pipeline opens a **release PR** per environment; a person merges it, or one owner signs off first (a soft commit status). Argo CD syncs the merge. | Nothing looks at **what** the change is. A one-line image bump and a secret-reference rotation are the same PR to GitHub. There is no tiering, no "two people for secrets", and no record that a *change* was cleared, only that a PR was merged. |
| The **agent gates** prove whether a PR is the one an agent opened, and that it stayed inside the agent's scope; Clearance records the verdict (`provenance.verify`). The promoted commit's signature is verified. | Provenance of the *proposer* is known; nothing ties it to a decision about the *change*. |
| An admission policy (Kyverno, for example) admits only images from trusted registries on upper clusters. | Admission knows images, not changes. A `kubectl apply` into prod is invisible to every record. |
| Clearance's runtime record already carries receipts: which agent opened which PR, commit, paths. | The deployment record would be the other half: who let it in, under which policy, bound to which tree. |

The gate adds one thing: a **grant**, Clearance's recorded decision that a specific change may land in a specific
environment, by policy or by named people, bound to exactly what was reviewed. Everything else (tiers, approvals,
the queue, the panels, the marks, admission) is how grants are made and checked.

## Vocabulary

- **Change**: a commit to a gitops repo that Argo CD syncs to a protected environment (today: the merge of a release
  PR to the app's gitops repo for an environment marked as production, later any protected
  environment). Identified by repo, PR, head commit, app, environment and cluster; described by the **rendered manifest tree** (what Argo would
  apply) and the **objects** in it.
- **Tier** (0 to 3): how much a change can hurt, decided from what it touches, on its own merits at the deployment
  boundary, whoever proposed it (design.md: a T2 runtime proposal is tiered again here).
- **Grant** (a *clearance*): the decision for one change in one environment: cleared by policy, cleared by people, or
  denied. Bound to commit, manifest-tree digest, object list and policy version. An evidence record; in phase 2 also a
  signed attestation.
- **Exception**: a change seen in the environment that no grant covers (an out-of-band apply, a push after clearing).
  Not a decision; a finding that the record keeps and the queue shows.

## Tiers at the deployment boundary

Computed from the rendered diff (objects, not only paths), as the maximum over everything the change touches. The
baseline is platform-owned; a repo's `clearance.yaml` can only **tighten** (add paths to a higher tier, require more
people), never loosen.

The file's format is published as a JSON Schema, [`schemas/clearance-yaml.schema.json`](https://github.com/jfillman/clearance/blob/main/schemas/clearance-yaml.schema.json)
(`$id` `https://clearancehq.dev/schemas/clearance-yaml/v1.json`, under the product domain since 0.75.0),
over the JSON the verifier sends as the registration's `policy` (a YAML integer key such as `3:` is the string `"3"`), with
a worked file in [`docs/examples/clearance.yaml`](examples/clearance.yaml). It follows the gate's parser (`Policy.Tightened`):
a test holds the two to the same verdict. It states the baseline's numbers (people required, the 7-day TTL, the outage
table). Three things the parser does that
this page does not otherwise say: `tiers.2` accepts `kinds` and `fields` and ignores them (only its `paths` are applied); a
falsy `tiers`, `approvers`, `workspaces` or `workspaces.tiers` (null, `{}`, `[]`, `0`, `false`, `""`) is no block (write null or `{}`); and a role may be set to
the baseline's own number, not only above it.

| Tier | What it covers (baseline) | Cleared by |
|---|---|---|
| **0** | Docs, tests, comments, labels and annotations without effect, anything outside a runtime path | policy, at once, when the `render` check is `ok`; else it becomes tier 2 (`checks:render`) |
| **1** | An image bump on a trusted-registry image (a release file such as `release.yaml`, the Rollout's image) with CI green, provenance confirmed, under 400 changed lines; ConfigMap data a Rollout does not mount as config of a tier-2 object | policy, at once, when every check holds; else it becomes tier 2 |
| **2** | Runtime shape: replicas, resources, Rollout strategy, `values-<env>.yaml`, NetworkPolicy, HTTPRoute, environment variables, probes | **one** person from the app's owner group, not the proposer or anyone else behind the change ([source people](#the-people-behind-a-change-built)) |
| **3** | Secrets and their references (Secret, ExternalSecret, SecretStore), RBAC (Role, RoleBinding, ServiceAccount), AppProject, migrations/jobs that write data, anything in `clearance.yaml` itself | **two** people: one from the owner group, one from outside it (a group `clearance.yaml` names: platform-leads, security), neither the proposer |

Which registries count as trusted is deployment configuration, `CLEARANCE_TRUSTED_REGISTRIES` (prefixes ending in `/`, for example `ghcr.io/my-org/`). Unset, the product default, any registry counts and the `image:not-trusted-registry` rule never fires. With it set, a bump to any other image, the third-party images an admission policy allows included, is tier 2 and waits for one owner.

A manifest-tree change with no objects to tier is tier 0, and so is one whose render failed or was lost: the gate
cannot tell "renders to nothing" from "rendering failed" by the objects alone. So tier 0 clears a manifest-tree change
only when its `render` verdict is `ok`; `failed`, `error`, `unknown` or no verdict at all holds it at tier 2 with the
reason `{"the checks", "checks:render", 2}`. A registrar must send a `render` verdict on every manifest-tree change.
A terraform-plan subject and an agent definition release have no rendered tree and are unchanged.

Tier is a floor: a change touching a tier-3 object is tier 3 however small the edit ("Secrets are tier 3 however
small"). The classifier explains itself: every grant carries **why this tier** (the objects and rules that set it),
which is what the portal callout and the C1 detail show.

Provenance from the agent gates feeds the tier: a change whose PR is a **confirmed agent** PR is never tier 0 or 1
by policy alone (it is at least tier 1 with every check, so a person sees agent output land); a PR that looks like an
agent's but has no receipt (`unknown → agent`) is **denied** outright, as the agent gates already fail it. A release
whose only provenance gap is **commits no merged pull request contains** (a direct push, a merge made outside a PR) is
held at tier 3 for two people instead, when the verifier says so ([Unvouched commits](#unvouched-commits-built)).

## Who clears, and how

- **By policy**: tiers 0 and 1, when the checks hold: CI green on the PR, provenance confirmed (agent or human, per
  commit-signature verification and the agent gates; `unattested`, AI-co-authored work outside Clearance, counts as `not-agent`: a warning,
  never a tier, [provenance-app.md](provenance-app.md#ai-co-author-trailers-agent-unattested-built)), the tree renders, admission policies pass offline. Recorded as
  `deploy.clear` with `principal: policy`.
- **By people**: the delegate model, as every person write in Clearance (decision 2026-10-31): the person clears
  from the portal, the portal's backend (Backstage, for example) calls the gateway as itself naming them, Clearance checks the person against the
  requirement (owner group, the outside group, not the proposer, not the same person twice) and records
  `deploy.clear` naming person and delegate. `Deny` is `deploy.deny` with a reason. A person may also sign in themselves
  and call the core directly (the [CLI](cli.md#writes)); either way the core checks the same rules, and a deployment can
  require a recent sign-in for tier 2 and tier 3 clears and for break-glass ([core.md](core.md#fresh-sign-in-and-the-surface-g3-g4)). The proposer of a change (the PR's
  author, or the person whose session an agent acted in) **cannot clear it**; the UI hides Clear from them rather than
  letting the gate refuse it.
- **An owner group with no members.** When a change is held for an owner seat and the directory says the owner group
  has no members, the reason recorded with the change (`deploy.request`) ends with `owner group <ref> has no members; the
  owner seat cannot be filled (fix the owner in the catalog, or break-glass)`, and the core logs a warning with the change id
  and the group. It is a warning only: the change is registered and held exactly as before. The usual cause is an owner
  that names a group nobody is in (a bare `spec.owner` becomes `group:default/<name>`). Fix the owner (the app's
  catalog entry, or the directory file; [how an owner is chosen and changed](directory.md#where-a-changes-owner-comes-from-and-how-it-changes)), or put people in the group; otherwise the change can only be broken-glass or left to
  lapse. The answer comes from the directory: the file directory reads its groups, the Backstage directory reads the group
  entity's `hasMember` relations (cached for 60 seconds). If the directory cannot say (a catalog error or timeout, a
  directory with no such lookup), nothing is added.
- A grant **expires**: a change holding for people expires after its TTL (proposed: 7 days, with the PR; the check
  re-asks on a new push). Expired is a state the queue shows, not a decision.

## Enforcement: soft at merge, hard at admission

**Phase 1, soft (merge time).** A CI check, `clearance-gate-`, on every release PR to a protected environment
(like the agent gates): it renders the tree for the PR head, asks Clearance to register and evaluate the change
(`POST /v1/clearances`, idempotent by repo, PR, head, app, environment and cluster), and reports: cleared by policy (green), holding for N people
(pending, with who may clear and the portal link), denied (red, with the rule). GitHub Free cannot require a check on a
private repo, so this is a soft gate: the portal shows it, the release record keeps
it, a merge past it is a high-severity notification and an **exception** in the record. A release pipeline can also treat it as a release
guardrail that its promotion waits on.

**Phase 2, hard (admission time).** The board's promise, "a push after clearing produces a new tree that no grant
covers, so the sync is refused at admission", needs the cluster to know the grants. Three ways, for the design review to pick
(open question 1):

| Option | How | For | Against |
|---|---|---|---|
| **A. Grant-match admission** (recommended) | Clearance publishes each grant to the target cluster as a `Clearance` resource (one CRD, cluster-scoped, named by app and environment) holding the granted objects' specs. A Kyverno ValidatingPolicy on protected namespaces, matching Argo CD's service account, looks the grant up and admits an object only when its spec equals the granted one. Anything else (a drifted push, a `kubectl apply`) is refused and recorded as an exception by the policy's own report. | Enforcement is in the cluster, independent of GitHub and Argo; exceptions are caught by construction; same containment pattern as AgentRun (one kind, the composition decides). | Clearance gains a cluster write (publishing grants) per protected cluster, the same departure already accepted for AgentRun; deep-equality on specs needs care with defaults and mutating webhooks (compare the rendered, server-side-dry-run-normalised spec). |
| **B. Sync by grant** | Protected Argo Applications get a manual sync policy; Clearance's controller calls Argo's sync API with the granted revision once a grant exists. | No admission policy to write; Argo's own UI shows what is pending. | Clearance holds an Argo write credential; a `kubectl apply` is still invisible; a rogue push is only prevented until someone syncs by hand. |
| **C. Protected branch** | Argo syncs a `prod` branch that only the gate fast-forwards to a granted commit. | Pure git; easy to audit. | Clearance holds a git write credential on every gitops repo; `kubectl apply` invisible; two branches to reason about. |

Phase 2 also brings the **attestation**: each grant signed (Fulcio/Rekor like the release signing policy), so the
"clearance attestation ✓" mark on a release is a verifiable statement, and the ledger and packet (SOC 2 CC8.1 first)
read from it.

## The record

Evidence records, in the existing chain, `boundary: deployment`:

| Tool | When | Carries |
|---|---|---|
| `deploy.request` | the check registers a change | app, env, repo, pr, commit, tree digest, objects, tier and why, provenance, requirement |
| `deploy.clear` | policy or a person clears | principal (policy or the person), via, which requirement it satisfies; `approvals` (each person's IdP `sub` and `iss`, `via`, `role`, `at`), `cleared_by`, and `token` (the clearance token's nonce) when it cleared the change (C-1) |
| `deploy.revoke` | a new head supersedes a cleared change | the revoked token's nonce and the head that superseded it (C-1) |
| `deploy.attestation` | the core signed the change's attestation after an applied `deploy.outcome` (C-2) | `attestation` {digest (sha256 of the DSSE envelope), backend, outcome_seq, rekor_log_index, rekor_uuid, key_id}; [core.md](core.md#change-attestations); one change's records, in order: `GET /v1/clearances/{id}/records`; the signed list and server-side verification: [clearance-api.md](clearance-api.md#change-history-and-attestations) |
| `deploy.deny` | a person denies, or the classifier denies (unknown agent) | reason, rule |
| `deploy.expire` | the TTL passes | — |
| `deploy.exception` | admission or the controller sees a change no grant covers | object, who applied it (the admission request's user) |

Every `deploy.*` record also carries a `policy` group naming the policy that decided and the policy engine's
verdict (C-8, "The policy in the record" below).

Apps' owners see their apps' records (the existing `app` scoping); the C1 queue is for everyone who may clear
something; auditors see all. The run that drafted the change links by `task_id` through the PR receipt.

## API

Gateway (writes, delegate model): `POST /v1/clearances` (the check: register or re-evaluate a change; the caller is a
verifier, like `/v1/provenance`), `POST /v1/clearances/{id}/clear`, `POST /v1/clearances/{id}/deny` `{reason}`.
The core also answers `GET /v1/clearances/{id}` (C-1) to a registered provider and to the verifier that registered
the change: the state and the live clearance token, the read a gate provider waits on (and its long-poll,
`.../{id}/wait`, C-10), and `POST /v1/clearances/{id}/outcome` (G-TF-2): a terraform-plan change's apply result, from
its registrant.
clearance-api (reads): `GET /v1/clearances?app&env&state&since`, `GET /v1/clearances/{id}`, `GET /v1/clearances/counts`,
and the policy in force per environment `GET /v1/clearance-policy?app&env` (the tiers and approvers that apply).

## Screens

- **Clearance › Clearances** (C1): stats (holding for a person, cleared by policy and by a person in 24 h, exceptions,
  coverage: protected environments with the gate on); change traffic by tier with provenance and state; the detail
  with why-this-tier, approvals (cleared, needed, and whether *you* qualify), what the grant binds to, provenance
  verified versus claimed, the runtime task; **Clear as <you>**, **Deny…**, the rendered diff. Tabs Active, Cleared
  today, Denied, Exceptions.
- **Portal › app › Clearance** (T1): the needs-you callout for a change holding on this app; the change policy per
  environment (protected, coverage, 24 h counts, the tiers for this app); the existing agent panels stay.
- **Marks**: Pull requests "tier 2 · holding" on the release PR; Releases "clearance attestation ✓" once signed;
  a chip and toast for a change holding for *you*.

## Phases

1. **Dec 2026, soft gate**: classifier (rendered diff, baseline tiers, `clearance.yaml` tighten-only), `deploy.*`
   records, grants in Postgres, gateway and read API, the `clearance-gate-` check and release guardrail, C1 page, T1
   panels and the PR mark, Slack/PR comment through the check.
2. **Jan 2027, hard gate**: grants published to the cluster, grant-match admission (option A unless decided
   otherwise), exceptions from admission, signed attestations, the "clearance attestation ✓" mark, ledger and packet.
3. **Later**: AgentRun claims gated at admission (the native entry point); the gate as an AuthZEN PDP
   behind a proxy if a deployment ever runs one.

## Decided 2026-10-31

All five questions below were decided (the first on 2026-10-31 after the expansion that follows the table).

| # | Question | Decision |
|---|---|---|
| 1 | Phase 2 enforcement | **A, grant-match admission, with the grant pulled** by a sync on the protected cluster ("A without a remote write" below). Clearance keeps no credential for any other cluster; the upper cluster reads clearance-api with a read-only identity of its own. B and C are not pursued. |
| 2 | A separate single-owner sign-off | **The gate replaces it.** Tier 2's rule ("one owner, not the proposer") is that sign-off's rule, so the `clearance-gate-` check becomes the thing the portal shows and a release guardrail waits on; a separate sign-off status retires when the check ships (phase 1). One rule, one record. |
| 3 | Where `clearance.yaml` lives | **In each gitops repo**, beside the environments it governs, tighten-only; the platform baseline (the tier table above) lives in the catalog, never in a pipeline's own config file. |
| 4 | The outside group for tier 3 | **`group:default/admins`** to start with; a `security` group when there are people to put in it. The requirement reads "one from the owner group, one from the outside group, neither the proposer"; a person in both counts once. |
| 5 | Holding TTL | **7 days, with the PR.** A new push is a new change: the check re-registers it (new tree digest), the old grant request expires as `deploy.expire`, and the people are asked again. |

### Question 1, expanded: how the hard gate enforces (phase 2)

The soft gate (phase 1) is the same whichever option is chosen; the question is what stops a change that no grant
covers from reaching a protected cluster. What each option actually protects against, in a typical installation:

| | A. Grant-match admission | B. Sync by grant (Argo) | C. Protected branch |
|---|---|---|---|
| A push to the gitops repo after clearing (the tree changed) | Refused at admission: the object's spec is not the granted one | Prevented until someone syncs by hand; a manual sync in the Argo UI applies it | Prevented: the branch Argo watches moves only to granted commits |
| A `kubectl apply` into prod | Refused (Argo's service account is matched; anyone else is refused by the same policy on protected namespaces) | Invisible | Invisible |
| Argo auto-sync of an ungranted commit | Refused per object | Off by design (manual sync policy) | Not possible: the branch is the grant |
| What Clearance must hold | **Nothing on the protected cluster.** The grant is *pulled*: a small grant sync on the upper cluster reads clearance-api (as other read-only clients already do) and writes the `Clearance` objects itself; Clearance keeps no credential for any other cluster (see "A without a remote write" below) | An Argo CD API credential on the protected cluster: a remote write, which breaks the rule, unless a prod-side syncer pulls the granted revision and triggers the sync | A git credential able to push to every gitops repo's protected branch; no cluster write at all |
| How an exception is caught | By construction: the admission refusal is the record (`deploy.exception` from the policy report, with the requester) | Not caught: nothing watches what was applied by hand | Not caught for `kubectl apply`; a push to the watched branch is impossible, so there is nothing to catch |
| Blast radius of a mistake in the mechanism | A Kyverno `ValidatingPolicy` with `failurePolicy: Fail` on protected namespaces: a CEL error refuses every matching admission cluster-wide (the lesson of the fail-closed webhooks: `has()`-guard every `matchConditions` expression, match only Argo's service account and the protected namespaces, keep Kyverno itself out of scope). A broken grant publish blocks syncs, not running workloads | A stuck controller means no syncs; a bad one syncs the wrong revision | A bad fast-forward moves prod; recovery is a revert commit |
| Spec equality | Needs care: compare the server-side-dry-run-normalised rendered object (defaults, mutating webhooks, Argo's tracking labels), not the raw manifest | Not needed | Not needed |
| Effort | The CRD, the publisher in the gateway, the policy, the normaliser, the report-to-exception bridge; the most new code | A controller calling Argo's sync API; the least new code | The fast-forward step in the check; small, but a second branch per gitops repo and Argo repointed |

#### A without a remote write: the grant is pulled

The design rule is that nothing on the control plane writes to a protected cluster: durable changes reach it as commits
that its own Argo CD pulls, and Clearance's one Kubernetes write from the control plane is the `AgentRun` it creates when in-cluster agent runs are used (an installation that does not use them has none), on the control-plane cluster only. The
first draft of A said "Clearance publishes each grant to the target cluster", which would break that rule. It does
not have to. Grants travel the way everything else reaches an upper cluster: the cluster **pulls** them.

- **The grant lives in Clearance** (Postgres, `deploy.clear` evidence, in phase 2 a signed attestation), and
  clearance-api serves it: `GET /v1/clearances?cluster=<name>&state=cleared`.
- **A grant sync runs on the protected cluster** (`clearance-grant-sync`, installed with the cluster's baseline
  for upper clusters). Every 30 s it reads clearance-api as its own identity, the same foreign-workload path any workload on another cluster uses
  (verified against the cluster's public issuer, read-only), verifies each grant's
  attestation against Clearance's public key, and creates, updates or removes the local `Clearance` objects. It is the
  only identity that may write that kind: a second admission rule refuses everyone else.
- **The admission policy reads only local objects.** Kyverno's ValidatingPolicy on protected namespaces matches Argo's
  service account and admits an object when its normalised spec is in the local grant. No network call at admission
  time, nothing to time out.
- **Exceptions flow outward, not inward.** The sync reads the policy reports and posts them to the gateway as
  `deploy.exception` (an API call with its own identity, like `/v1/provenance` from the agent gates), so the record
  is complete without Clearance ever reaching into the cluster.
- **Failure mode.** clearance-api unreachable: grants stop updating, so *new* changes cannot land until it is back
  (fail closed at the gate, nothing running is touched); existing grants stay. A broken sync is the same. This is the
  cost of a hard gate and the behaviour the design wants.

Where the credentials sit, then: the upper cluster holds a read token for clearance-api (it already does), Clearance
holds nothing for the upper cluster, and the only writer on the upper cluster is still Argo CD plus one in-cluster
sync writing one kind. Option B, read the same way, would need a prod-side syncer to trigger the Argo sync for the
granted revision; a control-plane call to prod's Argo API would be the remote write the rule forbids. Option C never
touches the cluster.

Why A is still the recommendation: pulled, it writes nothing to the cluster from outside; it is the only option whose promise matches the board's ("a push after clearing
produces a new tree that no grant covers, so the sync is refused at admission"), the only one that sees
`kubectl apply`, and the one whose record is produced by the thing that enforces. Its two costs are real: Clearance
writes to the cluster (as it already does for AgentRun, narrowly), and spec equality is engineering, not a lookup.
B is a good interim if phase 2 must land quickly: it needs no admission policy and Argo shows what waits, but it
protects only against auto-sync, and it hands Clearance an Argo credential. C is the cheapest to reason about and the
weakest: it moves the trust to whoever can push the protected branch, and Clearance becomes that someone.

A middle path worth considering: ship **B first as phase 2a** (weeks, not months: Applications of protected
environments go manual, the gateway syncs on `deploy.clear`), and **A as phase 2b** once the normaliser exists,
keeping B's manual sync policy as defence in depth. The record is the same either way.

## Phase 2 design pass (G-ARGO-1, 2026-11-03)

Status: **Draft** as a design record; the shapes below are chosen, and since then built (the admission policy and
grant, G-ARGO-2; the agent, G-ARGO-3; the plugin and the PreSync wait, G-ARGO-4 and G-ARGO-5; the release join,
G-ARGO-6: each section says its own status). Each was spiked on a test cluster (Argo CD 3.5.0,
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
| deny: the plugin exits 1 | `ComparisonError: ... CMP processing failed ... tier 3 change denied by policy (spike): DG-POLICY; nothing syncs`, as G-ARGO-4 wants |

What follows for G-ARGO-4 and the ApplicationSet template:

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
  `clearance-gate` render must use the same two values for the parity test (G-ARGO-8).
- The CMP computes the tree root as [The manifest-tree digest](#the-manifest-tree-digest-built) defines it (G-TF-1);
  the spike plugin's own line format predates that definition and is not the one to build.
- The CMP must set `metadata.namespace` to the destination on every namespaced object **before** hashing. Argo adds
  it to objects that lack it (the chart's `extraManifests` do), and without it the agent cannot reproduce the stamp
  (see b).
- **The merge commit is not the PR head.** The clearance-gate check registers the PR head; Argo syncs the merge
  commit on `main`. The rendered tree is the same, the commit is not, so the CMP must find the cleared change by
  **tree digest** (app, env, tree), not by repo, PR and head. G-ARGO-4 and C-10 gain that lookup: a registration
  without `pr` answers the cleared change for the same app, environment and tree, and otherwise registers a new one.
- The CMP renders tenant input while holding a verifier token. Helm templates cannot execute code and the CMP runs no
  Kustomize exec plugins, but a CMP compromise would be a gate bypass (it chooses what it registers and stamps), so
  the sidecar is its own minimal image, mounts the clearance token in its container only, and the G-ARGO-8 parity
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
  accounted for. That is the exception scan G-ARGO-3 needs ("a hash no grant lists"), without a normaliser. A sync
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

What follows for G-ARGO-2:

- **Native VAP.** One policy, one binding, `paramRef` by selector `clearance.hangar.io/active=true` with no
  namespace (the grant is read from the admitted object's own namespace).
- **Exactly one active grant per protected namespace.** Because every selected grant must pass, the agent labels only
  the newest cleared grant active and that grant lists **every** object of its tree (with `changed` marking the diff),
  so unchanged objects stay admitted. Older grants stay for the record, unlabelled; what they list reaches admission only through `spec.carried` of the active
  one (see "The running tree and the active grant").
- **Expiry is the agent's.** Kubernetes CEL in admission has no clock; the agent sets `status.valid` (status
  subresource, written only by the agent) and removes the active label on expiry, and the policy checks
  `status.valid`. (Built later, I-44: the [grant-expiry webhook](#the-grant-expiry-webhook-i-44-built) is the clock beside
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
silently; the 15-minute heartbeat is the retry). An outcome record cannot wait for a heartbeat: it is what C-2
signs. **The agent watches.** It keys each outcome by the operation's `finishedAt` and the Application's UID, posts
it once (`deploy.outcome` through `POST /v1/records`, or the change-bound route when C-10 has it), and on restart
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
  `clearance-system/clearance-argocd-agent` (name to be fixed by G-ARGO-3).
- **Config changes, all values on the core cluster, no code:**

  | Where | Change |
  | --- | --- |
  | `clearance-core` `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` | add `argocd-apps/argocd-apps-repo-server` and the agent's account |
  | `clearance-api` `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` (its own copy) | add the agent's account (the grant feed is read there) |
  | `CLEARANCE_VERIFIERS` | add `prod/argocd-apps/argocd-apps-repo-server` (the CMP registers changes) |
  | `CLEARANCE_PROVIDERS` | `argocd-cmp` for the repo-server principal; `argocd-agent` for the agent's, `kinds: [deploy.outcome, deploy.exception]` |
  | clearance-api roles | a grant-feed reader role for the agent's principal (today only auditors, notifiers, delegates and owners exist): C-10's work |
  | The core's HTTPRoute | add `Exact /v1/records` (probed from outside the cluster: `/v1/clearances` reaches the core, 401 without a token; `/v1/records` is a 404 at the ingress today) |
  | The workload cluster: Argo CD's Helm values and the agent's chart | the hostAlias and an egress NetworkPolicy to 10.0.0.10:80 for the repo-server and the agent |
- **In the test setup the route is plain HTTP across the LAN** (https on the test hostnames is a 404 at the ingress). A
  verifier token on that hop is a lab limitation the decision records; a real deployment terminates TLS at the route.
- **The grant feed's seq is not enough on its own.** C-10 signs a grant feed per cluster whose seq
  restarts at 1 if the core's database is rebuilt. G-ARGO-3's grant sync must therefore keep a feed epoch beside the
  seq it last applied (the chain's genesis hash or a per-database id that the feed carries), so it can tell a rebuilt
  core (new epoch: start again at 1) from a replay (same epoch, lower seq: refuse) without an operator resetting its
  stored seq.

### G-ARGO-2: the grant and the admission policy (Built)

Status: **Built** (manifests in [`providers/argocd/crd/`](../providers/argocd/crd/), tested against a real
kube-apiserver); **not yet applied** anywhere. The agent chart renders them behind `admission.enabled` (below); an
installer that renders the policy itself is unchanged, and `providers/argocd/crd/admission.yaml` is generated from the
chart template, so there is one source. Warn until `gate.enforce`.

**The policy ships in the agent chart (OS-2, Built; live checks owed).** `charts/clearance-argocd-agent` renders
`clearance-protected-writes`, `clearance-argocd-limits` and `clearance-grant-writer` and their three bindings when `admission.enabled` is true (default
false, so nothing changes for an install that renders them itself). Values: `argocd.applicationControllerServiceAccount`
(`<namespace>/<name>`, the only identity that may write a protected namespace; required, the render fails naming it when
missing; OpenShift GitOps' is typically `openshift-gitops/openshift-gitops-argocd-application-controller`), the agent's own
service account (from `serviceAccount.name` and the release namespace), the wait Job's pins from `waitJob.*`, the API
group from `productDomain` (the domain's policy alone, so `domainMigration.step: 3`; for steps 1 and 2 render them with
`clearance product-domain policy`), `admission.createClock`, and Warn or Deny from `gate.enforce` under its existing guard
(Deny is refused unless grant expiry enforces, or `grantExpiry.acceptResidualRisk` is set). Apply the policy in a later Argo
CD sync wave than the grant-expiry webhook. CI: a Go test (`internal/tools/charttest`) fails when `admission.yaml` and the chart's
render with `internal/tools/charttest/testdata/admission-example-values.yaml` differ, renders the Deny and no-CA forms, checks the
domain form against `crd.Policy`, and checks the missing-identity failure; the `admission-policy` envtest runs on the
generated file. Regenerate it with `UPDATE_ADMISSION=1 go test ./internal/tools/charttest/ -run TestAdmissionPolicyFileIsTheChartsRender`.

The group (`clearance.hangar.io`, the legacy name, which an existing install keeps by naming it as its product domain, see product-domain.md) and the gate's label and annotation prefix come from the product domain, which every install names from 0.75.0 (a new install: `clearancehq.dev`). The labels on
namespaces (`protected` and the others the policies select on) keep the legacy prefix under every product domain. A product domain
moves the group, the grant labels and the stamp annotations to `<domain>` in three steps, with the two CRDs and both sets of policies side by side through step 2:
[product-domain.md](product-domain.md) (N-7).

- **`ClearanceGrant`** (`clearancegrants.clearance.hangar.io/v1`, namespaced in the protected namespace):
  `spec.subject` (`commit`, `tree`: the [manifest-tree digest](#the-manifest-tree-digest-built) root),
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
  `kubectl label namespace <ns> clearance.hangar.io/protected-` (with a product domain, the same legacy label key: it is
  not migrated yet), and only then is the Git change that drops the label merged. If the application self-heals, pause self-heal (or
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
  grant writes (agent only, status included, the CRD's schema); the audit annotation in the API server's audit log; no
  CEL error in any response.
- **The injected wait Job (G-ARGO-4).** The CMP adds an unstamped PreSync Job labelled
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
  `status.valid`; since I-44 also the [grant-expiry webhook](#the-grant-expiry-webhook-i-44-built)'s clock, and the policy's
  optional CREATE-only clock), the signature. Those stay the CMP's, the agent's and G-ARGO-3's.

### Release records and the Clearance record (decided 2026-11-03)

The decision: **Clearance's signed record is the authority for what was cleared and what
deployed; a release pipeline's release record cross-references it by `releaseId` and the change id.** The release record is
a pointer, never evidence; when the two disagree, the signed record wins and the disagreement is a finding.

What each carries today:

| Record | Where, who writes | Carries |
| --- | --- | --- |
| `release.yaml` `releaseTracking` | the gitops repo, inside the rendered tree; the release pipeline's PR step | `releaseId` (`<chainId>:<cluster>/<env>`), `cluster`, `appNamespace`; the deployment chart renders `releaseId` onto the Rollout as `example.com/release-id` |
| the release-tracking record (`release-tracking-<chainId>`), served by the pipeline API's `GET /v1/apps/{app}/releases/{chainId}` | the pipeline's own store; its PR, merge, relay and ITSM steps | PR, image, state machine, facts, drift, the change request |
| the release log, `releases/<app>@<tag>.yaml` | the gitops repo, outside the tree; the portal, once final | guardrails (every check's result), change request, test evidence, promotion attestation (Rekor `logIndex`), release mode and sign-off, outcome |
| Clearance's change and `deploy.*` records | the core's chain | the change (repo, PR, head, tree digest, objects, tier and why, approvals), outcome, and from C-2 the signed attestation |

The overlap is the decision about the change (the sign-off block, the guardrail list) and the outcome; the
release log already holds a promotion attestation by Rekor index, which is the pattern to follow.

**The fields.**

| Record | New fields | Written by, when |
| --- | --- | --- |
| Clearance change row and its `deploy.request` | `release: {id}`, the `releaseId` | the registering provider. The CMP reads it from the rendered object's annotation named by `CLEARANCE_RELEASE_ANNOTATION` (for example `example.com/release-id`; unset, none is read), else the values file's `releaseTracking.releaseId` whenever no configured annotation supplies a release id (with a Rollout or without; two objects with conflicting annotation values give no release, and the fallback is not used then). An annotation id is inside the tree and bound by the tree digest; the values-file fallback is not, only claimed. The clearance-gate check sends the same value from `release.yaml` |
| `deploy.outcome` | `release: {id}` beside `change: {id, tree}` (Built, G-ARGO-6) | the agent, from the objects' `clearance.hangar.io/release` stamp (else the annotation `CLEARANCE_RELEASE_ANNOTATION` / `annotations.releaseId` names, if set) and the object's `clearance.hangar.io/grant` |
| the attestation predicate (C-2) | `release: {id}` | the core's signer, copied from the change |
| the release-tracking record | `clearanceId`, `clearanceTree`, `clearanceRequestSeq`, `clearanceRequestHash` | the pipeline's `clearance-gate` step, right after `POST /v1/clearances` answers (the answer gains the `deploy.request` record's `seq` and `hash`) |
| the pipeline API's `GET /v1/apps/{app}/releases/{chainId}` | `clearance: {id, tree, request: {seq, hash}}` | the pipeline's API, from the release-tracking record |
| the release log `releases/<app>@<tag>.yaml` | `clearance: {id, tree, state, request: {seq, hash}, outcome: {seq, hash}, attestation: {digest, rekorLogIndex}}` | the portal, when it writes the final outcome, read from clearance-api `GET /v1/clearances/{id}`; `request` is the answer's `request: {seq, hash}` (the change's first `deploy.request`) |
| `release.yaml` `releaseTracking` | **nothing new** | it is inside the rendered tree: a change id written there would change the tree it names, so it carries only `releaseId`, as today |

**Following the link.**

- *From Clearance to the release.* A `deploy.request` or `deploy.outcome` names `release.id`. The verifier splits it
  into the chain id and `<cluster>/<env>`, reads the release (the pipeline API's `GET /v1/apps/{app}/releases/{chainId}`,
  or the release log file after the sweep), and checks that its `clearance.id` is this change and its `clearance.tree`
  is this tree digest.
- *From the release to Clearance.* The release log's `clearance.request.seq` and `hash` name a record: the verifier
  reads it (`GET /v1/evidence/{seq}` on clearance-api, or the packet offline), checks the hash, checks that the chain
  verifies through it, and checks that the record's `release.id` and tree are this release's. The attestation is
  checked with `cosign verify-attestation` against the tree digest and the Rekor index the log names.
- A pointer that does not round-trip is a finding (`deploy.exception`-style, raised by `clearance verify` and shown by
  the portal), never a reason to trust the release record over the chain.

**What changes where.**

- **G-ARGO-4 (CMP):** read `releaseId` from the rendered tree and send `release.id` with the registration.
- **G-ARGO-3 (agent):** put `release.id` and `change.id` on every `deploy.outcome`.
- **C-10 / G-ARGO-6 (core):** store `release_id` on the change; `GET /v1/clearances?release=<releaseId>`; return the
  `deploy.request` record's `seq` and `hash` in the registration answer and in `GET /v1/clearances/{id}`; the signer
  copies `release.id` into the predicate.
- **The release pipeline's PR step:** nothing new in `release.yaml`, deliberately. It keeps writing
  `releaseTracking.releaseId` into the tree (that is how the CMP learns the release), and the release-tracking
  record it creates gains the four `clearance*` keys, empty until the gate step fills them.
- **The pipeline's `clearance-gate` step and its API:** the step sends `release.id` and writes the four keys; the API
  returns them (G-ARGO-6 already names `clearanceId` and `treeDigest`).
- **The portal:** writes the `clearance:` block into the release log with the final outcome.
- Clearance stays installable without a release pipeline: `release` is an optional, opaque identifier on the change, and the
  annotation it is read from is deployment vocabulary (for example `example.com/release-id`), not product code.

### The release-record join (G-ARGO-6, Built)

What is built of the design above, and the chain a test walks end to end (`internal/server/release_join_test.go`):
pull request, change, grant, outcome, attestation, release record, joined by ids and nothing else.

| Link | Carries | Where |
| --- | --- | --- |
| the PR's change | `id`, `tree_digest`, `pr`, `head` | `POST /v1/clearances`; the pipeline's `clearance-gate` step |
| the release record | `clearanceId`, `clearanceTree` | the release pipeline's release-tracking record, written by its `clearance-gate` step; its API returns `clearance: {id, tree}`; the release log has `clearance_id`, `clearance_tree` |
| the grant | the change id, in the cleared token and on every object as `clearance.hangar.io/grant` | the CMP, the agent |
| the outcome | `release: {id}` and `change: {id, tree}` | the agent's `deploy.outcome` on `POST /v1/records` |
| the change's view | `outcome: {seq, hash, applied, matched, digest, release, provider, at}` | `GET /v1/clearances/{id}` on the core and clearance-api |
| the attestation | `predicate.release.id`, `predicate.outcome.seq`; the row's Rekor log index | `GET /v1/clearances/{id}` (`attestation`), `GET /v1/clearances/{id}/attestation` |

- **One path for the release id.** A `deploy.outcome` names its release in the record's own `release {id}`
  (`ProviderEvent.release`; a non-empty string, `id` only, a `deploy.outcome` field). A provider that still sends
  `change.release.id` (the Argo CD agent before this change) is accepted: the core copies the id to `release` and
  keeps `change` as sent. The signer reads `release.id`, else `change.release.id`, so older outcome records still
  attest with their release. The agent now sends `release {id}` and no `change.release`.
- **The outcome on the change.** The core sets the change's `outcome` in the same transaction that appends the
  provider's `deploy.outcome` (`gate.Service.RecordOutcome`); the latest outcome stands, since an Application can sync
  more than once. Only a cleared change takes it, and only an outcome for the change's own destination (cluster, environment) and app: a registered provider naming another app's change, or an unknown change, is recorded with `unattached` saying so. Only a cleared change takes it: for a holding, denied, expired or otherwise not-cleared change the
  outcome is still recorded, with `unattached` saying why, and neither the change's `outcome` nor an attestation follows. `seq` and `hash` are the record's, so a reader finds it on the chain (`GET /v1/evidence/{seq}`) and
  checks the hash. `matched` is whether the applied digest is the cleared tree; a record with no digest is
  `matched: false`, with `digest` empty. Everything in it is the provider's claim; the core did not observe the target.
  A terraform-plan change keeps its own outcome route.
- **Which app and environment.** Changes are registered under the release pipeline's app and environment names (`my-app`, `prod`). A tenant-onboarded Application is named `<app>-<env>` and carries the labels the agent is configured to read (`labels.app` / `CLEARANCE_APP_LABEL`, `labels.env` / `CLEARANCE_ENV_LABEL`; set them to the labels your pipeline uses, for example `example.com/app` and `example.com/env`), so the agent reports its outcomes (and refused-sync exceptions) under those labels. With a setting empty it falls back to the Application's name (app) or the namespace's environment (env); the outcome attaches only when they equal the change's.
- **The stamp.** A deployment chart can render its release id onto the Rollout as an annotation (for example `example.com/release-id`; set `annotations.releaseId` / `CLEARANCE_RELEASE_ANNOTATION` to that name to read it; empty reads none), so that id is inside the tree and
  bound by the tree digest. An app with no Rollout has none, so the CMP now copies the release id to every object as
  `clearance.hangar.io/release`: the one the objects' configured release annotation agrees on, else `releaseTracking.releaseId`
  of the value files (not rendered output, so the digest does not bind that fallback: it is claimed). Two objects naming different releases get no stamp. It is a gate annotation: never hashed, removed
  before the agent recomputes an object's digest, and a tenant-written one is replaced or removed, never trusted. The
  agent reads the stamp first, then the configured release annotation (a stamp on an object wins over it, so settings that disagree only affect objects without a stamp; configure the agent and the sidecar alike); objects that disagree report no release and
  `mixed_stamps`.

Not built: registering the release id on the change (`GET /v1/clearances?release=<releaseId>`), and the
`deploy.request` record's `seq` and `hash` in the registration answer, with the pipeline's `clearanceRequestSeq` and
`clearanceRequestHash` keys. The join above runs from the release record to the change by id, and from the outcome and
attestation back to the release by `release.id`.

**The live check on a workload cluster** (Unverified until run). For one real release of a protected app, with `<chainId>`
from its release PR and `<app>` its name:

1. `GET <release-api>/v1/apps/<app>/releases/<chainId>`: `clearance.id` is `ch-...`, `clearance.tree` is the PR's tree
   digest.
2. `GET <clearance-api>/v1/clearances/<clearance.id>`: `state` is `cleared`; `outcome.release` is
   `<chainId>:<cluster>/<env>`, `outcome.applied` and `outcome.matched` are true, `outcome.digest` equals the tree
   digest from step 1; `attestation.outcome_seq` equals `outcome.seq` and `attestation.rekor_log_index` is set.
3. `GET <clearance-api>/v1/evidence/<outcome.seq>`: the record's `hash` equals `outcome.hash` and its `release.id`
   equals step 2's.
4. `GET <clearance-api>/v1/clearances/<id>/attestation | clearance attest verify --subject sha256:<tree digest>`:
   passes, and the statement's `predicate.release.id` is the same release id.
5. The live Rollout (`kubectl -n <ns> get rollout -o jsonpath='{.metadata.annotations}'`) carries
   `clearance.hangar.io/release` (needs the CMP of this change) and `clearance.hangar.io/grant` equal to the change id.
   (Illustrative: the annotation keys shown are the legacy default names until a product domain is set, see product-domain.md.)

### Card changes this pass recommends

| Card | Change |
| --- | --- |
| G-ARGO-2 | objects as a map keyed `<group>/<kind>/<name>` (a list may stay for display); exactly one active grant per namespace; `status.valid` set by the agent; the Warn toggle also flips `parameterNotFoundAction`; typed `auditAnnotations` |
| G-ARGO-3 | the grant sync keeps a feed epoch with its seq (C-10's feed seq restarts on a rebuilt database); the outcome source is the watch, keyed by operation; expiry and the active label are the agent's; the exception scan hashes Argo's `last-applied-configuration` |
| G-ARGO-4 | the plugin replaces the Helm source; one generating source per protected app; chart fetched by tag and recorded by peeled commit; namespace set before hashing; lookup by tree digest for the merge commit; `release.id` from the tree |
| G-ARGO-6 | the release-record fields above, in both directions |
| C-10 | registration without `pr` (by app, env and tree); the grant-feed reader role on clearance-api; `release` on the change; record `seq`/`hash` in answers |
| G-ARGO-7 | the route's `Exact /v1/records`, the hostAlias and egress on the workload cluster, the three foreign-list entries |

### Reproducing the spikes (a test cluster only)

The spike files are at commit 50d1f93e ([docs/spikes/g-argo-1/](https://github.com/jfillman/clearance/tree/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/)). `up.sh` installs a namespaced Argo CD 3.5.0 with the spike plugin in `clearance-spike-argo`
(deploying into `clearance-spike-prot`), `kubectl apply -f manifests/40-apps.yaml` creates the four Applications,
`manifests/20-grant-crd.yaml`, `30-vap.yaml`, `31-kyverno.yaml` and `32-mutating.yaml` the CRD and policies (Warn),
`run-c.sh` and `run-d.sh` run spikes c and d, `celcost` (`go test -v ./...` in that directory) measures the CEL cost,
and `down.sh` removes everything. The scripts refuse any context but the test cluster's. The spike plugin is not G-ARGO-4:
it registers nothing and keeps no cache.

## Built, phase 1a (v0.19.0): the gate's core

What exists in Clearance now; the check, the release guardrail and the screens follow (1b, 1c).

- **`gate.py`**: `GatePolicy` (the baseline tier table: tier-3 kinds, field tokens and paths, non-runtime paths, the
  trusted registries, the 400-line cap, the outside groups, the 7-day TTL, approvers per tier) and `tightened()`, which
  applies a repo's `clearance.yaml` (add kinds, paths and field tokens to tiers 2 and 3, and since SDK-2 `items` for a pack kind's items; raise the people required;
  shorten the TTL; anything else, or anything looser, is `DG-POLICY` and the change is denied). `ChangeRequest`: what
  the check posts (app, env, cluster, repo, PR, head, base, proposer and its kind from the agent gates, the owner
  group when the check knows it, the tree digest, the changed paths and lines, each touched object with the JSON
  pointers of its changed fields and its new images, the checks' results, the repo's `clearance.yaml`). `classify()`:
  the tier as the maximum over paths and objects (`kind:Secret`, `field:secretKeyRef`, `path:clearance.yaml`,
  `image-bump`, `image:not-trusted-registry`, `metadata-only`, `release-stamp`, `non-runtime`, `lines>400`, `checks:ci,render`,
  `provenance:agent`), then the decision: tiers 0 and 1 clear by policy, 2 and 3 hold for a `Requirement`
  (owner-group people, outside-group people), an unknown proposer is denied (`DG-PROVENANCE`; held at tier 3 when the
  verifier's reason is `unvouched-commits`, [Unvouched commits](#unvouched-commits-built)). `Change`: the record,
  with `role_for()` (owner first, then outside; `DG-PROPOSER`, `DG-TWICE`, `DG-NO-OWNER`, `DG-FILLED` (naming only the part still unfilled), `DG-FORBIDDEN` ("no outside group is configured" when there is none), `DG-STATE`; since C-14 also `DG-APPROVER-AUTOMATION` and `DG-APPROVER-SAME`, [rule GATE-APPROVER-001](#tier-3-approvers-are-people-c-14-built)).
- **Gateway**: `register_change` (a verifier's call; idempotent by repo, PR, head, app, environment and cluster ([the
  change id](#the-change-id)); a holding change is re-evaluated
  with the new check results and clears by policy once they hold; a new head supersedes the heads still holding),
  `clear_change` and `deny_change` (the delegate model; the owner group is the request's, or the catalog's through
  `AppOwners`, or the outside group when nobody knows), `expire_changes` in the expiry sweep. Records in the
  **deployment boundary**: `deploy.request` (the verifier; result = the tier and why), `deploy.clear` (`policy`, or the
  person with their role and delegate), `deploy.deny` (`DG-PROVENANCE`, `DG-POLICY`, or a person's `DG-DENIED` with the
  reason), `deploy.expire` (TTL, or `superseded by <head>`). Each carries `app`, the target `repo#pr@head` and a
  claimed `change` summary (id, env, tier, tree digest, state).
- **Routes**: gateway `POST /v1/clearances` (verifiers), `POST /v1/clearances/{id}/clear`, `POST /v1/clearances/{id}/deny`
  `{reason}`; clearance-api `GET /v1/clearances` (app, env, state, repo, pr, tier, since; a person sees their apps'
  changes and the ones their groups may clear), `GET /v1/clearances/counts?by=state|tier|app|env|cleared_by`,
  `GET /v1/clearances/{id}`, `GET /v1/clearance-policy`. Postgres `clearance_changes`.
- Not yet: the `clearance-gate-` check (1b: it renders the tree, diffs objects, posts here; the CI check is red while
  holding and re-run after people clear), the release guardrail, the C1 page and T1 panels, the PR mark,
  `deploy.exception` and the pulled grants (phase 2).

## Open questions for the owner (all decided 2026-10-31; kept for the record)

1. ~~Phase 2 enforcement: A (grant-match admission, recommended), B or C, or B then A.~~ Decided: A, pulled (see "Question 1, expanded").
2. ~~Does the gate **replace** a separate single-owner sign-off (one rule, one record), or run beside it for a release?~~ Decided: replace.
3. ~~Where `clearance.yaml` lives~~ Decided: each gitops repo. Was: in each gitops repo beside the environments it governs (recommended: it changes with
   the environment, it is tier 3 itself, and the platform baseline lives in the catalog), or
   centrally in the platform's catalog only.
4. ~~The outside group for tier 3~~ Decided: `group:default/admins`. Was: `group:default/admins` today (it exists), or new `platform-leads` / `security`
   groups.
5. ~~Holding TTL~~ Decided: 7 days with the PR, a new push re-asks. Was: with the PR (7 days) or shorter (the board shows an hour); and whether a new push re-asks (recommended:
   yes, a new head is a new change).

## The clearance token (C-1, Built)

On `deploy.clear` the core signs a short-lived token bound to what was cleared: the tree root, the commit and image
digests, each object's rendered hash, the target cluster and environment, the tier, the policy and its verdict,
provenance and the task, and the approvals naming each person at their identity provider. It is a DSSE envelope
with a JWT projection, signed with the core's ECDSA P-256 key; [core.md](core.md#the-clearance-token) has the
format, the claims, the key and the replay rules. In short:

- A token lives `CLEARANCE_TOKEN_TTL` (15 minutes) and is re-issued, with the same nonce, while its change stays
  cleared, up to the change's horizon (as long after the clear as the change could have held: 7 days).
- A new head on the same pull request revokes the older head's token (`deploy.revoke`); a token whose nonce is not
  the clearance's live one is a replay.
- The grant feed is clearance-api's `GET /v1/clearances?cluster=<c>&state=cleared`: the cluster's cleared changes
  whose token is live, each with it. Since C-10 the grant-sync agent (G-ARGO-3) reads the **signed** feed instead,
  `GET /v1/grant-feeds/{cluster}` ([below](#the-signed-grant-feed-c-10-built)), as a feed reader
  (`CLEARANCE_API_FEED_READERS`), verifies it whole and each token against `GET /v1/keys`, and writes the
  ClearanceGrants.
- `registerChange` takes an optional `taskId` (the run that proposed the change), kept on the change as `task_id`,
  carried in the token and on every `deploy.*` record's `task_id`.

`objects[].op` may be `unchanged` (Built): an object in the rendered tree that the diff does not touch. It is kept on the
change and in the token (`changed: false`) so a grant covers the whole tree, and it adds nothing to the tier. The CI
`clearance-gate` check lists every rendered object this way.

Not yet: admission on the grant (G-ARGO-2), the CMP that registers the whole rendered tree with unchanged objects
marked (G-ARGO-4), the PreSync wait
(G-ARGO-5), and the Terraform plan subject (G-TF-1, which adds `subjects.plan_digest`).

## Proposer kinds

A registration's `proposerKind` (recorded as the change's `proposer_kind`, and in the token's and the attestation's
`provenance`) says what proposed the change. Absent, null or empty is `person`; a value other than `person`,
`agent`, `system` or `unknown` is a 400.

| `proposerKind` | Who proposed it | How the classifier treats it |
| --- | --- | --- |
| `person` | a person (the PR's opener, as the verifier found it) | by the tier table |
| `agent` | an agent (the PR is an agent's) | by the tier table, and never below tier 1 (`provenance:agent`) |
| `system` | a Clearance component registering on its own, with no person or agent behind it that Clearance can name: the Argo CD plugin, which sees a pushed commit and not who pushed it | exactly as `person`: same tier, reasons and decision; only the recorded kind differs, and the provenance level is `unknown`, never `confirmed-human` |
| `unknown` | the verifier could not say | denied (`DG-PROVENANCE`) unless the reason is `unvouched-commits` ([Unvouched commits](#unvouched-commits-built)) |

`system` was added after the other three. A consumer that classifies on the kind should treat it as `person`, but not as
evidence of a human; the clients pass any kind through as a string ([consumers.md](consumers.md#client-compatibility)).

## The people behind a change (Built)

A production release usually bundles several source pull requests, each with an opener and a merger, and is promoted by
someone. With one `proposer` field a developer could arrange for someone else, or a bot, to be the proposer and then
clear their own change. So the registration can carry the rest of the people:

```json
{"proposer": "user:dana", "proposerKind": "person",
 "source": {"authors": ["user:dev", "dependabot[bot]"], "mergers": ["user:lead"], "promoter": "user:dana"}}
```

| Field | Meaning |
| --- | --- |
| `source.authors` | the openers of the source pull requests the release bundles |
| `source.mergers` | the people who merged them |
| `source.promoter` | the person who promoted the release |

All three are optional; `source` itself is optional. Each entry is a principal in the form and pattern of `proposer`
(`^[A-Za-z0-9:/_.@\[\]-]{1,200}$`). Each list holds at most 64 entries; a duplicate (compared as below), an
oversize list, an unknown key or a malformed entry is a 400, like any other malformed field. An empty
`source` is no set.

- **Clearing.** A person who is the proposer, in `authors`, in `mergers` or the promoter cannot clear the change at any
  tier where a person clears: at tier 2 they cannot be the owner, at tier 3 they cannot be either of the two. The
  refusal is `DG-PROPOSER` (403) and says which roles excluded them ("user:dev is a source author and a source merger
  of this change and cannot clear it"). The same rule decides the Slack form, `awaiting=me` and the UI, because they
  all ask the gate's `RoleFor`. **Deny is unchanged**: anyone who may deny today still may.
- **Names are compared as the approver rules compare them**: lower case, a `user:` prefix ignored, so `User:Dev`, `dev`
  and `user:dev` are one person. The proposer check now compares the same way; before this it was an exact string
  comparison, so a proposer registered as `Dana` did not stop `user:dana`. Nothing treats a bot specially: a
  `dependabot[bot]` login is a name like any other (a `person`-kind proposer that is a bot is a separate decision).
- **The set only grows, and belongs to the tree.** The people behind a manifest tree (app, environment, cluster,
  repository and bound tree digest: the key the by-tree lookup uses, whatever the pull request or head) are a record of
  their own, `clearance_tree_people`, one row per tree, read by that key in one primary-key read. Every registration of
  the tree first adds its proposer and `source` to that record, and the change's excluded set is that record: the
  change carries a snapshot (`source`, `also_behind`) and the core reads the record again when someone clears, so a
  registration made after the change still counts. The record does not depend on any change: it outlives a change that
  expired, was denied, revoked or superseded, so the Argo CD plugin's `pr 0` registration of a tree whose pull request's
  change has long expired is still behind the same people. A re-registration (a re-run, a `/retest` by another person, a
  second registrar) may add and never removes; a shorter set, or none, has no effect, and a re-registration that sent a
  set missing names the change has is recorded (`deploy.people`, "omitted N"). A different `proposer` is added ("a
  further proposer"; the first stays displayed). **Behaviour change for deployments that send no `source`:** the proposer
  of every change on a tree is now excluded from clearing every other change on that tree (the plugin's `pr 0`
  registration, a new head of the same tree, a second pull request with the same result), not only the one they proposed.
  When a tree has exactly one proposer and no source, nothing in a record or the packet changes.
- **Bounds and refusal.** Each role of a tree's record holds at most 256 names. A registration that would pass it is
  refused whole before anything is written (`DG-SOURCE-LIMIT`, 409): no change is opened, nothing is superseded, no record
  is written. A registration is all or nothing: any error it returns rolls its transaction back (`op` otherwise commits
  what an operation wrote when it returns an error, which a clear relies on to keep an expiry found while clearing and the
  refused-clear record; Register opts out). A change with no tree key (a terraform plan, a definition release, a
  placeholder tree) keeps its own set with the same bounds.
- **A verifier is bound to its app.** A verifier whose principal matches `^(<cluster>/)?app-(.+)-cicd/<sa>$` (an
  in-cluster `<ns>/<sa>` or a foreign cluster's `<cluster>/<ns>/<sa>`, the two service-account forms `internal/authn`
  produces) registers manifest-tree changes for `<app>` only (`DG-VERIFIER-APP`, 403), so the names it sends can only
  reach its own app's trees. **Not narrowed:** a principal that is not named that way (the Argo CD plugin's, `infra-*`
  namespaces, a global CI account, the HCP run task), a person (`user:`), GitHub Actions workflows (`github:`; an OIDC
  workflow is bound to its repository by the `repository` claim instead), and terraform-plan and definition
  registrations (they have no tree record). `CLEARANCE_VERIFIER_APP_BINDING=off` turns the whole check off.
- **Aliases.** The comparison goes through `CLEARANCE_APPROVER_ALIASES` as the tier 3 distinct-approver rule does, so a
  person with two aliased identities is excluded under both.
- **The matching rule and its limit.** The exclusion matches the clearing person (`user:<name>`, the name from
  `CLEARANCE_OIDC_USER_CLAIM`) against the names the verifier sent, by bare name (lower case, no `user:`) and through the
  aliases. It works only when the two are the same name: the source system's login (a GitHub login) equals the sign-in
  name, or an alias maps them. A sign-in whose name is an email address never matches a login
  (`user:erin@example.com` is not `erin`); with such a deployment set the user claim to a login-shaped claim, or aliases,
  or the rule excludes no one. And the rule follows *trees*: the people behind a tree are behind every change for that
  tree. The Argo CD plugin registers the tree Argo CD syncs, which is the pull request's tree only when the merge commit
  renders to the same manifests. When it does not (another change for the app and environment merged first, or the
  registration carried a placeholder tree), a change with no people of its own (its tree's record holds nobody but its
  own proposer, or its tree is a placeholder's) is also behind **every person in the people records of the same target
  (app, environment, cluster, repository) written or grown within its hold window** (its TTL, 7 days by default),
  read at clear time with one indexed read of at most 64 records. Only records that hold an author, merger or promoter
  are read or counted (a partial index on them; proposer-only records, which exclude nobody who could clear, never
  fill it), and the rule applies whenever the tree's own record holds no author, merger or promoter, however many
  proposers it has. Past 64 such records in the window the clear is refused (`DG-PEOPLE-WINDOW`) and the message names
  break-glass; a registrar that can name people for the app (below) can cause that for that app's target, one record per
  distinct tree or placeholder head, until they age out of the window. The window is a conservative stand-in, not an identity: outside it, or for another
  target, nothing is excluded. A placeholder tree has a people record of its own per head, and a held change never
  rebinds its digest (its id is the repository, pull request and head, and a registration of a change that already holds
  changes only its checks and tier), so a change that registered with a placeholder tree stays under that rule.
- **Earlier approvals are re-checked.** At the moment a clear is decided, every approval counted must be from a person the
  people record, as it stands then, does not exclude. An approval from a person a later registration added (an author,
  say) is set aside: it stays in the change's history (`set_aside` says why), is not counted, is not in the token or the
  clear record, and its seat is open again; a `deploy.people` record says why. Changes already cleared stay cleared: the
  check runs while a change holds.
- **Who can bar a person.** A registrar can name any valid principal as an author, merger or promoter, and so bar that
  person from clearing that deploy and set their approval aside. Which registrars: a bound `app-<app>-cicd` principal,
  for its own app only; the Argo CD plugin principal and `infra-*` principals, for any app; an OIDC workflow, for its
  repository. It is permanent for that tree (no admin removal).
- **What sends the set.** A verifier that sends only `proposer` gets the proposer of every change on a tree and the
  window above, not the authors and mergers. `source.authors`, `source.mergers` and `source.promoter` take effect only
  when the verifier resolves them from the source host (the pull request openers and merge actors) and sends them.
- **Rollback and small teams.** The people record is permanent per tree: there is no admin removal, and only that exact
  tree is affected. After a rollback to an older tree whose change has expired, everyone who ever proposed, authored,
  merged or promoted that tree is excluded; while the old tree's cleared change is still live nobody needs to clear
  anything. A small team (a single owner who proposed the tree, or whose whole owner group is behind it) can end with
  nobody eligible: break-glass, which is not source-aware and lasts at most 4 hours, is the path, and a person outside
  the set (the outside group, or a second owner) clears everything else. A single owner cannot clear the plugin's change
  for a tree they proposed; they have the outside group clear it where one exists, or break-glass.
- **Break-glass is not source-aware.** An excluded admin can still open break-glass; that is recorded as break-glass
  (`breakglass.open`), not as a clear. Unchanged by this rule.
- **Who may supply it.** Only a verifier, because only a verifier may register a change (`CLEARANCE_VERIFIERS`): a
  person at the CLI or in the UI cannot register, so cannot name `source` for their own benefit. The set can only
  narrow who may clear; a verifier that leaves it out gets today's behaviour, so the verifier is trusted to send what
  it resolved from authenticated facts (for example the source host's pull request openers and merge actors, not commit text).
- **Stored, returned, recorded.** The tree's people are in `clearance_tree_people` (a small table created with
  `CREATE TABLE IF NOT EXISTS`, a primary-key index only, nothing added to the evidence table). The change's snapshot is
  in its record, so it is returned as `source` (plus `also_behind`, the people added later) on every read
  (`GET /v1/clearances`, `/{id}`, both APIs; absent when none) and the Go and Python clients model it. Slack (which counts only approvals that count, and says when one was set aside) and
  `awaiting=me` read the snapshot, so they can lag a registration made since; the core decides on the clear. A change
  that has a set (or more than one proposer on its tree) carries it in its records: the `change` object of
  `deploy.request`, `deploy.clear`, `deploy.people` has `people: {digest, count, excluded}` (the sorted names by role,
  listed when there are at most 64, else the digest and count only), so an auditor with only the packet sees who was
  excluded and which version of the set a clear was checked against (`deploy.clear`'s `change.people.digest`). **Packets
  carry the set in the request and clear records but not the refusals or the notes.** A refused clear is a
  `deploy.refuse` record (it carries the change's agent, so the packet's AI identities skip it and `deploy.people`) (decision `deny`, rule `DG-PROPOSER`, the person and the role that excluded them); at most 32
  `deploy.people` and, on a separate budget, 32 `deploy.refuse` records per change. The packet reads `deploy.request`,
  `deploy.clear` and `deploy.deny` for a change's state and ignores the two new tools. clearance-ui's flight log shows an
  unknown `deploy.*` record by its tool name and `result`, and the change history by tool name with no label until a UI
  change adds `deploy.refuse` and `deploy.people` to its tool table (fields: `decision`, `rule`, `result`,
  `change.people`). **It is not in the clearance token**: a consumer of the token verifies *what* was cleared and *who
  cleared it* (`approvals`, `provenance.proposer`), and up to 1,024 more names would grow a credential every Argo CD
  agent and admission policy carries, for no decision they make.

## Tier 3 approvers are people (C-14, Built)

**Rule `GATE-APPROVER-001`: the approvers of a change are distinct people, never automation.** The clear route
(`POST /v1/clearances/{id}/clear`) enforces it, on top of `DG-PROPOSER` (no self-clearance), `DG-TWICE`, `DG-FILLED` and
the outside-team rule, which are unchanged:

| Id | Status | Meaning |
| --- | --- | --- |
| `DG-APPROVER-AUTOMATION` | 403 | The approver is not a person: the principal is a service account (TokenReview or another cluster's), a GitHub Actions identity or any non-person principal; or the person's name, subject or issuer matches an automation pattern (a bot account such as `cicd-pac[bot]`, the agents' GitHub App, an ID-JAG agent identity such as `agent:triage`, a service-account subject, an agent-identity issuer) |
| `DG-APPROVER-SAME` | 409 | The approval resolves to the same subject as one already on the change: the same IdP subject under another name, the same IdP session (`sid`), or two names the deployment lists as one person |

How the check reads an approval:

- **Signed in directly**: the principal's name, the token's `sub` and its `iss` are tested. The issuer is tested only
  here: a Kubernetes or GitHub Actions issuer, or an ID-JAG issuer, never signs a person.
- **Through a delegate** (a portal clears as `prod/my-portal/portal` naming `user:dana`, recorded as
  `iss: delegate:<delegate>`, `sub: user:dana`, `via: <delegate>`): the person named is the approver and is
  tested. The delegate is a service identity by design and is **not** refused; a delegate naming `user:cicd-pac[bot]`
  or an agent identity is.
- **Distinct**: an approval's keys are its person, its subject, its subject at its issuer (direct sign-ins only), its
  session and the alias group any of them belongs to. Two approvals that share a key are one approver.

The patterns are configuration, product-neutral by default, with platform names in the deployment's vocabulary
(`internal/vocab`, [core.md](core.md#configuration)): `CLEARANCE_AUTOMATION_SUBJECTS` (default `*[bot]`, `*-bot`,
`bot-*`, `bot:*`, `app/*`, `agent:*`, `agent-*`, `*-agent`, `system:*`, `serviceaccount:*`, `service-account:*`, `svc-*`,
`spiffe://*`, `*.iam.gserviceaccount.com`), `CLEARANCE_AUTOMATION_ISSUERS` (default `*kubernetes*`, `*.svc`, `*.svc.*`,
`*token.actions.githubusercontent.com*`, `*id-jag*`, `*idjag*`) and `CLEARANCE_APPROVER_ALIASES` (`a=b=c;d=e`, each
group one person; default none). `*` is the only wildcard, matching is case-insensitive, and `none` empties a pattern
list. A deployment whose bots or agents are named otherwise adds its names there.

An approval that passed the check records `kind: person` with its `sub` and `iss`, in the change, in the token's
`approvals` and in the `deploy.clear` record. The attestation predicate's approval items carry `kind` too (absent on
approvals recorded before C-14, which prove nothing about it). `token.ApproversStatement` turns verified approvals into
the line a packet or verification statement prints, "approvers: distinct subjects, none automation", and prints
nothing for a change with any approval lacking `kind: person`.

Limits, stated: an alias is only known if the deployment lists it, since the gate has no directory of a person's
other names; the patterns catch naming shapes, not an automation that signs in under a plain person-looking name at a
plain issuer (the allowlist at sign-in and the delegate list are the controls there); a break-glass window is not an
approval and is unchanged.

## Unvouched commits (Built)

**What you get.** A change whose proposer is unknown used to be denied whatever the reason (`DG-PROVENANCE`). Two cases
hid under that one rule, and they are now told apart by the verifier:

| `provenanceReason` (with `proposerKind: unknown`) | The case | Decision |
| --- | --- | --- |
| `unvouched-commits` | every pull request the change carries is accounted for (a person's, a confirmed agent's, or AI-co-authored work outside Clearance), but it **also carries commits no merged pull request contains**: a direct push to the released branch, a merge made outside a PR | **held at tier 3**: one person from the app's owner group and one from an outside group |
| `unrecorded-agent` | something looks like an agent's work and Clearance has no record of an agent opening it: agent impersonation, a forged or modified agent PR (AI001 to AI004) | **denied** (`DG-PROVENANCE`), as before |
| absent, `null` or `""` | the verifier does not say | **denied** (`DG-PROVENANCE`), as before: fail closed |

**Guardrails, up front.**

- **Two distinct people, neither behind the change.** The hold is an ordinary tier-3 hold: one approver from the owner
  group, one from an outside group (`CLEARANCE_GATE_OUTSIDE_GROUPS`), never the proposer, a source PR's author or merger,
  or the promoter (`DG-PROPOSER`), never one person in both seats (`DG-TWICE`; a person in both groups fills one),
  never two names, subjects or sessions of one person (`DG-APPROVER-SAME`), never automation
  (`DG-APPROVER-AUTOMATION`). The requirement is at least 1 and 1 whatever the approver table says; a repo's
  `clearance.yaml` may raise it (`approvers.3`), never lower it. With no outside group configured the hold cannot
  clear and expires.
- **Tier 3, always.** The tier is the maximum of the change's own tier and 3, so a one-line image bump with unvouched
  commits waits for two people like a Secret. Tier 3 is the only tier with an outside reviewer, and code that reached the
  released branch without a pull request has had no review at all; an owner-only tier 2 would let the owner group,
  which may include whoever pushed, review itself. The outage policy for tier 3 (hold, by default) applies.
- **The hold says why.** The change's reasons carry `provenance:unvouched-commits` with the commits as its subject
  ("2 commits in no merged pull request: 1a2b3c4, 5d6e7f8", the first 8 and a count), which a UI's why-this-tier view shows;
  the `deploy.request` record's result reads "tier 3: holding for ...: 2 commits no merged pull request contains (a
  direct push or a merge made outside a pull request), so no review vouches for them", and its body keeps every commit.
- **Fail closed.** No reason, or `unrecorded-agent`, denies. A reason with any `proposerKind` but `unknown`, an unknown
  reason, `unvouched-commits` without commits, commits without `unvouched-commits`, a malformed or repeated commit, or
  more than 250 are a 400 (`schemas/change-request.schema.json` encodes the same rules).
- **Unchanged.** Agent impersonation is still an absolute deny. The token's provenance level for such a change stays
  `unknown`. The proposer rules, the approval rules, the UI, the audit records, the clear and `/retest` flow are those
  of every hold; there is no new record type.

**The threat, reasoned.** This loosens an absolute deny into a two-person hold, so what could go wrong:

- *The pusher is not excluded.* A commit's author and committer are claims the pusher writes, so nobody can name who
  pushed an unvouched commit, and the pusher is not in the change's excluded set. They may be one of the two
  approvers. They cannot be both (one person never fills both seats), so landing the change still takes a second,
  distinct person from the other side, who sees the commits named in the hold. No single person can land unreviewed
  code; that is the guarantee the two-person rule gives, and the reviewers are told exactly which commits had no review.
- *An agent pushing directly.* An agent with push rights that bypasses pull requests produces unvouched commits, not
  an agent PR, so the agent gates never see it. It is held for two people (automation can never approve), not denied.
  An agent PR without a Clearance record stays denied.
- *A verifier claiming the softer case.* The reason is the verifier's statement, as `proposerKind` already is; only a
  verifier (`CLEARANCE_VERIFIERS`) registers, and a verifier that lied could already send `proposerKind: person` and
  get less than a tier-3 hold. The field gives a verifier no new power. A verifier must send `unvouched-commits` only
  when the unvouched commits are the **only** gap: if any pull request's verdict is not one Clearance accepts, or
  Clearance could not answer, it sends `unrecorded-agent` or nothing.
- *Any path with fewer than two distinct non-proposer people is a bug*, and the tests hold it:
  `internal/gate/unvouched_test.go` (the decision table, the approval rule, the parser), and the schema/parser
  agreement test.

**What a verifier sends.** With `proposerKind: "unknown"`:

```json
{"proposerKind": "unknown", "provenanceReason": "unvouched-commits",
 "unvouchedCommits": ["1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"]}
```

`unvouchedCommits` is 1 to 250 distinct 40-hex lowercase commits, with `unvouched-commits` only. `"provenanceReason":
"unrecorded-agent"` (no commits) asks for the deny explicitly. The fields are optional: a verifier that sends neither
keeps today's deny.

**Upgrading.** A change already denied under `DG-PROVENANCE` stays denied: its id is the repo, PR, head and target, and a
re-registration of a decided change returns it unchanged. A new head (a new release PR, or a new push to it) registers
a new change that gets the hold. One exception: a change a release before 0.69.1 denied is stored under the old id
([the change id](#the-change-id)), so the same request registered again computes the new id and opens a new change,
classified again (denied again, or held when the verifier now sends `unvouched-commits`) and decided again; the old denial stays as it was.

## Protected environments, the outage policy, states, exceptions and break-glass (C-6, Built)

C-6 makes the gate's edges explicit: which environments it protects, what a provider does when it cannot reach the
core, every state a change can be in, the records a provider files when something lands outside a clearance, and a
recorded break-glass path. Everything here is in the core (`internal/gate`: `protected.go`, `outage.go`,
`states.go`, `exception.go`, `breakglass.go`) and clearance-api; the providers that act on it are G-ARGO and G-TF.

### What you get

- **Protection is Clearance's decision.** The deployment lists the environments it protects; a caller cannot opt a
  change out (`protected: false` is refused, `DG-PROTECTED`). A change elsewhere is cleared at tier 0 with the reason
  `unprotected`, and recorded like any other.
- **Fail closed when unconfigured.** An empty list protects every environment.
- **An outage policy per tier**, tighten-only per repo: tiers 0 and 1 allow-and-record, 2 and 3 hold.
- **One state machine** with every edge listed and tested; a token is live only while its change is cleared, and
  every edge out of cleared revokes it in the same transaction.
- **Exceptions as first-class records** (`deploy.exception`, four kinds) and **degraded-mode reports**
  (`deploy.degraded`), both acting on the change they name, and both in the packet's exceptions
  (clearance-api `GET /v1/exceptions`).
- **Break-glass for admins only**, bounded (at most 4h), recorded before any effect, reconciled when it ends.

### Protected environments

`CLEARANCE_PROTECTED_ENVIRONMENTS` (chart `gate.protectedEnvironments`) is a comma-separated list of
`<cluster glob>/<env glob>` entries (fnmatch: `prod-*/*`, `*/prod`, `workload/*`). Since SDK-2 an entry may name a subject
kind first, `<kind glob>:<cluster glob>/<env glob>` (`com.example.db-*:*/prod`): it then protects only changes of that kind.
An entry with no kind covers every kind, so a list written before SDK-2 means what it did. For a kind loaded from a pack,
the description's `target.scope` is the cluster position and `target.environment` the env position; an empty scope
matches only a `*` cluster glob ([change-description.md](change-description.md#kind-packs-sdk-2-beta)).

| Configured | A change to `cluster/env` |
| --- | --- |
| **Empty (the default)** | **Every environment is protected.** A deployment that has not said which environments it protects fails closed: everything is tiered and held as before. |
| Listed and matching | Protected: tiered by the baseline and the repo's `clearance.yaml`, held or cleared as before. `protected: true` in the view. |
| Listed, not matching, and the app/environment is **not** a pair the cluster's agent reported | **Cleared at tier 0**, one reason `{subject: "<cluster>/<env>", rule: "unprotected", tier: 0}`, `cleared_by: policy`, `protected: false`, a token issued, and recorded (`deploy.request`, `deploy.clear` "tier 0: cleared (<cluster>/<env> is not a protected environment)"). |

Since G-ARGO-10c a second source adds to the list: the app and environment pairs a cluster's agent reports as protected
([Protected pairs from the agent](#protected-pairs-from-the-agent)). A change is protected if the list protects its environment
or its cluster's agent reported its app and environment; the list never shrinks because an agent says less, and a break-glass window is
available for an environment either source protects. A report the core cannot read counts as protected.

The caller's `protected` field: `true` (what a CI check typically sends) or absent is accepted and decides
nothing; `false` is refused 400 `DG-PROTECTED`, so a caller cannot unprotect a change and nobody reads a stored
`protected: false` as the caller's say-so. The design left ignore-or-refuse open; refusing was chosen
because no known caller sends `false`, so it breaks nothing and makes a caller that tries visible.

### The outage policy

What a deployment-gate provider does with a change while it cannot reach the core:

| Tier | Platform baseline | `clearance.yaml` `outage:` may set |
| --- | --- | --- |
| 0 | `allow-and-record` | `hold` |
| 1 | `allow-and-record` | `hold` |
| 2 | `hold` | `hold` only |
| 3 | `hold` | `hold` only |

`allow-and-record`: the provider lets the change through and keeps what it did; once the core answers it posts a
`deploy.degraded` record (below). `hold`: nothing lands until the core is back. A tier the provider cannot know (it
never reached the core to classify the change) is held. The block is tighten-only like the rest of `clearance.yaml`:
`outage: {"1": "hold"}` is accepted, `outage: {"2": "allow-and-record"}` is `DG-POLICY`. The baseline is in
`GET /v1/clearance-policy` (`outage`), and each change carries its own action (`outage`, its tier under its
effective policy) so a provider that cached the change knows what to do with it.

This is the deployment boundary's outage policy. The runtime gateway's (R-3: fail closed, T0 reads only with
`GATEWAY_OUTAGE_ALLOW_READS`, replayed as `tool.call` `coverage-unavailable`) is unchanged.

### The state machine

| From | To | What moves it | Token |
| --- | --- | --- | --- |
| (new) | `holding` | register: tier 2 or 3, or tier 1 waiting on its checks | none |
| (new) | `cleared` | register: tier 0 or 1 cleared by policy, or an unprotected environment | issued |
| (new) | `denied` | register: denied by policy (`DG-PROVENANCE`, `DG-POLICY`, `DG-DEFINITION`) | none |
| `holding` | `cleared` | the requirement is met by people, or a re-registration clears by policy | issued |
| `holding` | `denied` | a person or an admin denies it, or a re-registration denies by policy | none |
| `holding` | `expired` | its TTL passes | none |
| `holding` | `superseded` | a new head registers (same PR; for a push, same app, env and cluster) | none |
| `holding` | `degraded` | a provider reports it let the change land during an outage (`deploy.degraded`, `allow`) | none |
| `holding` | `exception` | a `deploy.exception` names it | none |
| `cleared` | `superseded` | a new head registers | **revoked** (`deploy.revoke`), unless the change was applied (below) |
| `cleared` | `exception` | a `deploy.exception` names it (drift, a digest mismatch, out of band) | **revoked** (`deploy.revoke` "token revoked: exception: <kind>") |

`denied`, `expired`, `superseded`, `degraded` and `exception` are final: nothing moves a change out of them, and a new
head registers a new change. "Held" in the card is the state `holding`; a provider that held a change during an
outage (`deploy.degraded`, `deny`) leaves its state as it was. A cleared change a provider let through during an
outage stays cleared. `gate.Transitions` is the table; any other move is a bug the gate refuses to write (the
operation fails and nothing commits). The GitHub App's deployment answer for `degraded` and `exception` is
`rejected`, with the reason in the comment.

**An applied change stays valid for the objects it stamped until its successor applies.** When a new head supersedes a
cleared change that already has a recorded `deploy.outcome` (applied), its objects are live on the cluster and carry its
stamps. The change moves to `superseded` and its token stops being a clearance (the clearance read serves none; the
nonce check refuses it as a replay, so the old head cannot re-sync or render as cleared), but the token is not revoked
yet: it stays in the signed grant feed, re-issued like any live token and past the change's horizon, so the agent's
`ClearanceGrant` for it stays and its stamps stay listed by a valid grant. The Argo CD agent therefore raises no
`deploy.exception` for live objects while the newer head still holds. When a later change for the same app,
environment and cluster records an applied `deploy.outcome`, the older change's token is revoked (`deploy.revoke`,
"successor <id> applied") and its stamps stop being valid. A change superseded without an applied outcome is revoked
at once, as before. Everything that reads the feed's grants (the Argo CD agent, the observe-k8s collector's
`ClearanceGrant` lookups) follows this with no change of its own: the feed's shape and signature are unchanged.

Two behaviour changes from C-1, both to keep the token consistent with the state: a new head now moves a **cleared**
older head to `superseded` (it stayed `cleared` with a revoked token), so a GitHub deployment of the old head is
rejected `DG-UNREGISTERED`; and a pushed commit (`pr` 0) supersedes only the holding and cleared changes of the same
app, environment and cluster (it superseded every holding pushed commit of the repository).

### Exceptions: `deploy.exception`

A registered provider posts it through `POST /v1/records` (kind `deploy.exception`; principal, target, result,
`exception` and `destination` required: {cluster, environment}, or for a Terraform plan, which has no cluster,
{workspace: {backend, key, name}}, never both). The `exception` object:

| `exception.kind` | Must carry | Coverage the core sets | Written by |
| --- | --- | --- | --- |
| `out-of-band` | `objects` [{apiVersion, kind, namespace, name, rendered?, grant?}] (at least one) | `out-of-band-detected` | the Argo agent (G-ARGO-3): objects with no grant, or a hash no grant lists |
| `drift` | `addresses` or `objects` (at least one) | `observed-not-attributed` | G-TF-5's scheduled `terraform plan -detailed-exitcode` (**Built**); live drift |
| `untraced-apply` | `actor` (the principal behind the write) | `out-of-band-detected` | G-TF-5's state-backend watch: S3 object versions and CloudTrail (**Built**) |
| `digest-mismatch` | `expected`, `observed` and `change.id` | `out-of-band-detected` | G-TF-2's outcome route; the CMP's applied-tree check |
| `attempted-refused` | `actor` and `detail` (the operation) | `attempted-refused` | O-1: an operation something tried and a control refused. Nothing landed, so a change it names (`change.id`) is **not** moved to exception |
| `monitoring-protection` | `actor` and `detail` (the operation) | `out-of-band-detected` | O-1: an operation on the controls that watch the environment (a trail, an audit policy, a recorder), tier 3 whether or not it succeeded ([evidence.md](evidence.md#observations-clearanceevidencev11-o-1)); moves a change it names to exception like any other |
| `gate-exemption` | `exemption` {state, application, entry, rule, rule_digest, reason, expires, ref?, why?}, `app`, and no `change.id` | `coverage-unavailable` | the Argo agent's gate rule (W-42): the platform has exempted one Application from the rule until a date. Decided by the core, see [Gate exemptions](#gate-exemptions-the-cores-decision); it never moves a change |

Optional on every kind: `state` {backend, key, version}, `detected_at` (RFC 3339), `detail`. Unknown fields are
refused. A provider's `coverage` must be absent or the kind's. The core adds `breakglass` (verified) when an open
break-glass window covers the destination. When `change.id` names a holding or cleared change, the change moves to
`exception` (its `ended` names the record's seq, tool and kind), and a cleared change's token is revoked, in the same
transaction as the record.

```json
{"provider": "argo-gate", "kind": "deploy.exception", "record": {
  "principal": "kubernetes-admin", "target": "apps/v1/Deployment/app-my-app-prod/my-app",
  "result": "applied without a grant", "app": "my-app",
  "destination": {"cluster": "workload", "environment": "prod"},
  "exception": {"kind": "out-of-band", "objects": [{"apiVersion": "apps/v1", "kind": "Deployment",
    "namespace": "app-my-app-prod", "name": "my-app"}]}}}
```

#### Gate exemptions: the core's decision

A `gate-exemption` record is an Argo CD agent saying that its gate rule's `exempt` entry lets one Application out of
the gate until a date ([The gate rule](#the-gate-rule-w-42)). The core **decides** each one; the agent honours an
exemption only after the core has taken its `requested` record, and asks again whenever anything it is keyed to
changes and every few minutes.

| `exemption` field | Meaning |
| --- | --- |
| `state` | `requested` (the agent asks), `active` (honoured, reposted at most once a day), `expiring` (seven days before `expires`), `expired` (lapsed, revoked or stale: `why` says which), `refused` (the agent records a refusal it was given) |
| `application` | `<namespace>/<name>` of the Application |
| `entry` | the exempt entry's `application` glob, as written in the rule file |
| `rule` | the name of the rule entry that selects the Application |
| `rule_digest` | sha256 of the rule file the agent read |
| `reason` | the entry's reason, 10 to 500 characters |
| `expires` | RFC 3339; at most 90 days after the record's time |
| `ref`, `why` | optional, at most 200 characters |

There is no approver field: who added the exemption is the pull request that changed the rule file.

**Refusals (409, `refused: <reason>`).** A `requested`, `active` or `expiring` record is refused, and nothing is
written, when:

- `static`: `CLEARANCE_PROTECTED_ENVIRONMENTS` protects the record's cluster and environment. No exemption lifts the
  list. An **empty** list protects every environment, so it refuses every exemption.
- `too-long`: `expires` is more than 90 days away.

`expired` and `refused` records are always taken: they close or explain one. The decision is made before the
provider's `source.event_id` is looked up, so an agent that asks again with the same event id is decided again (the
list may have changed) and, when taken, gets the earlier record back (`duplicate: true`). A malformed record is 400.

**Removal reports.** `PUT /v1/protection/{cluster}` takes an optional `exempted` list: the pairs the report removes
because an exemption released their Application. A pair still in `pairs` is 400, always. A pair not in the held report is 400, except in the held report sent again with
its own number (a retry after a lost answer), which is taken as it was (a reason it carries is recorded again). The static check below runs
first even then: if the list changed after the report was taken, its retry is refused 409 too; a pair whose environment the list
protects is refused 409 (`refused: static`), exactly as its exemption would be. The `protection.report` record names
the exempted pairs ("removed for a gate exemption ...").

In the packet a `gate-exemption` record is a row of its own class, `gate-exemption`, listed in `by_class` only when the
window has one (an older packet reads exactly as before); its resolution is the exemption's state.

### Degraded-mode reports: `deploy.degraded`

When a provider could not reach the core and acted on the outage policy, it posts what it did once the core answers:
`POST /v1/records`, kind `deploy.degraded`, with principal, target, app, result, `decision` (`allow`: it let the
change land; `deny`: it held it), `coverage: coverage-unavailable`, `outage` {from, to} (RFC 3339, `to` not in the
future) and `destination`; optionally `tier` (what it believed), `change.id`, `subject`. No `rule`: the core decided
nothing. The core adds `outage_policy` (verified): `action` (the named change's `outage`, else the baseline for the
claimed tier, else `hold` for an unknown tier), `source` (`change`, `baseline`, `unknown-tier`) and `conforms`
(`decision` was `deny`, or the action was `allow-and-record`). A non-conforming report is still recorded; it is a
finding. An `allow` naming a holding change moves it to `degraded`.

### Break-glass

| Route | Who | What |
| --- | --- | --- |
| `POST /v1/breakglass` `{reason, ttl, cluster, env, app?}` | a person matching `CLEARANCE_ADMINS`, or a delegate (`CLEARANCE_DELEGATES`) naming one in the on-behalf-of header | Opens a window on one protected environment. `ttl` is a Go duration, 1m to `CLEARANCE_BREAKGLASS_MAX_TTL` (default and ceiling 4h). The named user is the authenticated admin (or the one the delegate names): never a free-text field (an unknown field is refused). The answer comes after `breakglass.open` and the window's row commit together, so the record precedes every change it covers. |
| `POST /v1/breakglass/{id}/close` | an admin (or a delegate naming one) | Closes the window early and reconciles it at once. |
| `GET /v1/breakglass[?cluster=]` | a registered provider, or an admin | The windows open now: what a provider that honours break-glass (the Argo agent's marker, G-ARGO-3) reads. |

Break-glass clears nothing and applies nothing: Clearance holds no write credential to a protected environment. A
change made in the window is still an exception when a provider sees it, and each `deploy.exception` and
`deploy.degraded` inside the window carries the window's id (`breakglass`) (a window that names an app tags only that app's reports; one
window per environment either way). When the TTL ends, the expiry loop
(`CLEARANCE_EXPIRE_SECONDS`) closes the window with a `breakglass.close` record: `window` {from, to}, `changes` (the
deployment records the store holds about that cluster and environment, and app when the window names one, written
while it was open: `deploy.exception`, `deploy.degraded`, `deploy.outcome`, `deploy.clear`; at most 200 listed),
`reported` (the full count), `truncated`, and `limitations`, the statement of what the store cannot know:

> Lists only what a provider reported to Clearance in the window. A change made directly (kubectl, a cloud console,
> a script) appears only if an exception detector watches this environment and reported it; a report that arrived
> after the window closed is not listed.

Refusals: `DG-BREAKGLASS` (403, not an admin), `DG-BREAKGLASS-TTL` (400), `DG-BREAKGLASS-SCOPE` (400: not names, or
an environment Clearance does not protect: there is no glass to break), `DG-BREAKGLASS-OPEN` (409, a window is
already open there), `DG-REASON`, `DG-DELEGATE`, `DG-PERSON`, `DG-UNKNOWN` and `DG-STATE` (close). A refused request
records nothing. Windows are kept in `clearance_breakglass`.

### The packet's exceptions

clearance-api `GET /v1/exceptions` is the list the packet's Exceptions section (C-5, [packet.md](packet.md)) is built from (the job reads the chain itself and applies the same rules): every
`deploy.exception`, `deploy.degraded`, `breakglass.open` and `breakglass.close`, and every record whose coverage is
`coverage-unavailable` (the runtime's outage reads too), newest first, scoped by viewer like the evidence list, on the
partial index `clearance_evidence_exceptions`. Filters: `tool`, `kind` (an exception kind), `app`, `since`, `until`,
`limit`, `after` ([clearance-api.md](clearance-api.md)).

### Rule ids and reasons added

| Id | Where | Meaning |
| --- | --- | --- |
| `DG-PROTECTED` | `POST /v1/clearances`, 400 | `protected: false` is refused: Clearance decides protection |
| `unprotected` | a change's reason (tier 0) | the environment is not on `CLEARANCE_PROTECTED_ENVIRONMENTS` |
| `DG-POLICY` (outage) | `clearance.yaml` | an `outage:` entry that loosens the baseline, or not a tier 0 to 3 |
| `DG-PROPOSER` | clear, 403 | the person is the proposer, a source author or merger, or the promoter ([the people behind a change](#the-people-behind-a-change-built)) |
| `DG-NO-OWNER` | clear, 403 | the change has no owner group (its app has no owner in the directory and no fallback answered), so no one can give its owner clear; set the app's owner and register the change again ([directory.md](directory.md#an-app-with-no-owner)) |
| `DG-SOURCE-LIMIT` | `POST /v1/clearances`, 409 | the tree's (or change's) people would pass 256 in a role; nothing was registered |
| `DG-PEOPLE-WINDOW` | clear, 409 | the target has more than 64 recent people records; break-glass is the path |
| `DG-VERIFIER-APP` | `POST /v1/clearances`, 403 | a verifier `app-<app>-cicd/<sa>` registering a manifest tree for another app |
| `DG-CHANGE-MISMATCH` | `POST /v1/clearances`, 409 | the change stored under the registration's id is of another app, environment, cluster or repository (not compared for a Terraform plan), or is decided for another tree; nothing was registered ([the change id](#the-change-id)) |
| `DG-BREAKGLASS` | `POST /v1/breakglass`, `/close`, 403 | not an admin |
| `DG-RESOLUTION` | `POST /v1/observations/{seq}/resolution`, 403 | not an admin |
| `DG-BREAKGLASS-TTL` | `POST /v1/breakglass`, 400 | the TTL is not a Go duration from 1m to the deployment's maximum (at most 4h) |
| `DG-BREAKGLASS-SCOPE` | `POST /v1/breakglass`, 400 | cluster, env or app are not names, or the environment is not protected |
| `DG-BREAKGLASS-OPEN` | `POST /v1/breakglass`, 409 | a window is already open on that environment |
| `DG-AUTH-NOT-FRESH` | clear (by the change's tier), `POST /v1/breakglass`, `/close`, 401, with `max_age` and `age` | the person's sign-in is older than `CLEARANCE_FRESH_AUTH_*` allows for the action ([core.md](core.md#fresh-sign-in-and-the-surface-g3-g4)); the CLI says "sign in again" (exit 4) |
| `DG-VIA`, `DG-SURFACE-REF`, `DG-AUTH-TIME` | any person write, 400 | a malformed `X-Clearance-Via`, `X-Clearance-Surface-Ref` or `X-Clearance-Auth-Time` header |
| `DG-PERSON-ALLOWED` | any delegate-named write, 403 | the person a delegate names is outside `CLEARANCE_DELEGATE_PERSON_ALLOWED` |

### Not yet

- The providers that file these records: the Argo agent's exceptions and break-glass marker (G-ARGO-3). Terraform
  drift and untraced-apply detection is **Built** (G-TF-5, [terraform-gate.md](terraform-gate.md#exception-detection-g-tf-5-built-a-stage-of-observe-aws-since-o-4)).
  A report located by workspace is not tagged with a break-glass window (windows are per cluster and environment).
  The change-bound outcome route that writes `digest-mismatch` itself is
  **Built** (G-TF-2, [below](#hold-release-and-outcome-for-a-plan-g-tf-2-built)): it writes the record in this
  shape and moves the change to `exception` with the same edge.
- The packet itself (C-5) is **Built** ([packet.md](packet.md)), with its coverage statement (counts by coverage and assurance, degraded windows, per-scope observation health); its offline verifier (C-4) is not.
- A report that arrives after its break-glass window closed is not tagged with it.

## The signed grant feed (C-10, Built)

What the grant-sync agent (G-ARGO-3) reads, every 30 s, from clearance-api as a feed reader:
`GET /v1/grant-feeds/{cluster}`. The C-1 list (`GET /v1/clearances?cluster=<c>&state=cleared`) stays, but it is a
page of tokens, each good on its own: a reader cannot tell it the whole set from a page someone trimmed, nor today's
from last hour's replayed. A grant-sync that removes grants for what is missing needs both, so the core signs the
set.

**The document** (`internal/token/feed.go`, `token.Feed`): a DSSE envelope, payloadType
`application/vnd.clearance.grant-feed.v1+json`, signed with the token key (the same Signer, keyid and `GET /v1/keys`),
over

```json
{"_type": "clearance.grant-feed/v1", "iss": "clearance", "cluster": "workload",
 "epoch": "<hex: the hash of the chain's first record>", "seq": 41, "iat": 1762200000, "exp": 1762200300, "records_seq": 1093,
 "entries": [{"change_id": "ch-...", "nonce": "...", "exp": 1762200800, "payload_sha256": "<hex>"}]}
```

- `epoch`: names the database `seq` counts in, the hash of the evidence chain's first record (no two databases share
  it; a rebuilt or restored one has another). A reader keeps it beside the highest `seq` it accepted.
- `seq`: the cluster's feed number within the epoch, one more than the feed it replaces, never reused.
- `iat`, `exp`: NumericDate; `exp` is `iat` + 5 minutes (`gate.FeedTTL`; a feed may claim at most 15).
- `records_seq`: the evidence chain's last seq when it was signed; every `deploy.*` record at or below it is reflected.
- `entries`: every token live on the cluster at `iat`, by `change_id` ascending (at most 2000). `payload_sha256` is the
  SHA-256 of that token's DSSE payload (the claims bytes as signed), so it names one issuance: a refreshed or altered
  token does not match.

**When the core signs it.** In the same transaction as any write to one of the cluster's tokens (a clear issues one,
a refresh re-issues, a new head or the horizon revokes), so the stored feed always matches the stored tokens; and
at least every 2 minutes otherwise (`gate.FeedResign`, the core's own minute ticker, whatever
`CLEARANCE_EXPIRE_SECONDS` is), so a feed past its `exp` means the core, or the path to it, is down. A cluster gets
its first feed with its first token, and an empty feed (no entries) once its last token is revoked: that is how its
grants get removed. A cluster with more than 2000 live tokens is not re-signed (its feed goes stale and grant-sync
stops: fail closed), and the core logs it every minute. The row (`clearance_feeds`, one per cluster) keeps the
envelope and the tokens it lists side by side; clearance-api serves it as it is and holds no key.

**What grant-sync does with it** (in this order; any failure means: change nothing, keep the grants it has, and
let them expire on their own `exp`):

1. Keys: `GET /v1/keys` (cache it up to its `max-age`; refetch on an unknown keyid).
2. `token.VerifyFeed(feed, keys, {Issuer, Cluster: <its own>, MinSeq: <the highest seq it accepted>, Epoch: <the
   epoch that seq belongs to>})`: the signature, strict decoding, the issuer, this cluster (`ErrFeedCluster`), `seq`
   not below the last accepted **of the same epoch** (`ErrFeedReplay`; the same seq is the same feed read again; a
   new epoch is a rebuilt core and starts at 1), and fresh (`exp`, with 30 s leeway).
3. `feed.Match(tokens)`: the tokens beside it are exactly the entries, each the issuance named
   (`ErrFeedIncomplete` otherwise).
4. Each token: `token.Verify` with `Expect{Cluster}` (signature, expiry, binding). No nonce check is needed: the
   feed is the revocation list.
5. Then create or update a ClearanceGrant per entry, delete the grants no entry names, and remember `seq`.

A reader that persists its `MinSeq` survives restarts; one that does not accepts any fresh feed after a restart,
which is still bounded by `exp`. A restored or rebuilt core database starts `seq` again at 1 **with a new `epoch`**
(since G-ARGO-3): the agent takes the new epoch from seq 1 without an operator resetting anything, and still refuses
the same epoch's lower seq. What an epoch cannot tell is a rolled-back database that keeps its first record from a
rebuilt one that does not exist yet: a restored backup has its old epoch and a lower seq, which is refused until it
passes the stored seq. A feed older than the agent's last (another epoch, signed earlier) is bounded only by its `exp`
(5 minutes).

**Faster than 30 s.** `GET /v1/stream` gives a feed reader the clearance events of its clusters as they are
recorded; it is a cue to re-read the feed, never a substitute for it.

**For the gate providers that wait** (the Terraform run task, G-TF-2; the PreSync hook, G-ARGO-5): the core's
`GET /v1/clearances/{change_id}/wait?state=&timeout=` ([core.md](core.md#the-api)) holds the call until the change
leaves the state the caller knows, or up to 60 s, and answers the state and the token. It is the same for every
subject kind.

## The Argo CD agent (G-ARGO-3, Built)

Status: **Built**; tested against a fake Argo CD (`internal/providers/argocd/agent`, `go test`) and **passing the provider
conformance suite** as `argocd-agent` (G-ARGO-9, with the plugin: `TestArgoConformance` in `providers/argocd/cmp`; see
[the provider protocol](provider-protocol.md#the-gates-adapters-g-tf-7-g-argo-9)). In **Warn mode** (the
admission binding's `validationActions`) admission warns about what a grant does not list and refuses nothing; only a
Deny binding enforces. The binding only warns: the grant-expiry webhook, once `grantExpiry.enforce` is on, can still refuse a write under an expired grant
while the binding is in Warn ([below](#the-grant-expiry-webhook-i-44-built)). The numbered proof below is **Unverified** by this repository (its steps were
not run for this change). One controller on the protected cluster, one replica by default (two behind a leader Lease with
`ha.enabled`, [below](#the-grant-expiry-webhook-i-44-built)), three loops. It holds no key and
decides nothing; its credential is the pod's projected service-account token (audience `clearance`), read fresh for
every request. Provider identity `argocd-agent/<version>` is in `source.provider` of every record it posts, and the core's verified
`provider` is `argocd-agent` with the registered version.

| Loop | Every | Does |
| --- | --- | --- |
| **Grant sync** | 30 s | `GET /v1/keys` (cached 5 min, refetched on an unknown key id), `GET /v1/grant-feeds/<cluster>`; verifies the feed (signature, issuer, cluster, freshness, seq within its epoch), that the tokens beside it are exactly its entries, and each token (signature, expiry, cluster); then writes one `ClearanceGrant` (`clearance.hangar.io/v1`) per cleared change and namespace its objects name, whether or not the namespace is labelled protected yet; `spec.objects` is every object of the tree keyed `<group>/<kind>/<name>` (an empty group for core kinds) to `{rendered, changed}`; labels exactly the newest cleared grant of a namespace `clearance.hangar.io/active=true` and lists on it, in `spec.carried`, the namespace's other live cleared trees (the running tree stays admissible, [below](#the-running-tree-and-the-active-grant)); sets `status.valid` (with `reason`, `checkedAt`); and deletes the grants no entry names |
| **Outcomes** | a watch | Lists and watches Applications in the Argo CD namespace whose project is protected; for each finished operation (`Succeeded`, `Failed`, `Error`) posts one `deploy.outcome` keyed by `<Application UID>@<operation startedAt>` (`source.operation`), carrying the sync phase, `observed_revision` and `revisions`, health and sync status, and the applied tree digest (`outcome.digests.sha256`, `change.tree`), `change.id` and `change.release.id` read from the `clearance.hangar.io/tree`, `/grant` stamps and the configured release annotation (`annotations.releaseId`) of the live objects Argo tracks to the Application (`mixed_stamps: true` and no digest when they disagree) |
| **Exceptions** | 60 s | For every object of the scanned kinds in a protected namespace (not those a controller owns, nor `kube-root-ca.crt` and the `default` service account, nor the gate's own PreSync wait Job when it is exactly what the plugin injects: the same field allowlist as admission's exemption, against the pinned image, core URL and host alias of the chart's `waitJob` values; with `waitJob.previousImage` set, the previous pinned image too, for the one release of a wait-image rollover; a Job that only copies its name is reported): no `clearance.hangar.io/rendered` stamp; a stamp no valid grant of the namespace lists for that object; or, when Argo CD's client-side apply left `last-applied-configuration`, content whose hash (without the tracking id and the gate's annotations) is not the stamp. Posts `deploy.exception` (`out-of-band`; `result` says which) once per finding, one record per namespace, reason and writer (the newest field manager); a finding that goes away is forgotten and reported again if it returns. A failed sync whose message is the admission policy's refusal (`ValidatingAdmissionPolicy` or `clearance.hangar.io` in the operation or a resource message) is reported once per operation with `result` "sync refused by the admission policy" |

**Fail closed.** With clearance-api unreachable, or a feed that fails any check (older seq in the same epoch, another
cluster, unknown key, stale, a token withheld or added, no epoch), the agent changes no grant, and keeps the epoch and
seq it had. Every pass it also expires, on its own clock, the grants whose `spec.expiresAt` has passed: `status.valid:
false` and the active label removed, the grant kept for the record. The agent never creates, updates or deletes a
workload, and its RBAC cannot (list on the scanned kinds, no Secret).

**Writes only on a difference, and never a refused one.** The agent lists its grants each pass and compares each with
what the feed wants (spec and labels); a grant that is equal gets no request at all, not a patch and not a create. A grant
that does not exist is created (`POST`); one that exists and differs is patched (`PATCH`, never a create first); a grant
no entry names is deleted; `status.valid` is written only when it is not already true; the state ConfigMap
(`clearance-argocd-agent-state`) is written only when the feed's epoch or seq moved, by a patch (a create only after a
404). The one create that can still meet a 409 is a race (something created the grant since the list): the agent reads
the grant and writes only if it differs. This matters to the audit trail: the Kubernetes collector records every refused
request as `attempted-refused`, and refused attempts are never noise, so an agent that created grants blindly (409, then
patch, every pass) filled the packet's refused section with its own writes. A grant whose spec really changes (a new
token for the change, a carried tree that came or went) is still one patch.

**Namespace invariants** (G-ARGO-2: with a Deny binding the API server resolves `paramRef` before `matchConditions`, so a
protected namespace with no active, valid grant refuses every matched write; a second active grant is refused). The
agent keeps them, and the tests hold it to them (`TestGrantSync`, `TestARotationThatFailsKeepsTheActiveGrant`):

1. **The grant comes before the label.** The agent writes a namespace's grant whether or not the namespace is labelled
   `clearance.hangar.io/protected=true`. An operator labels a namespace protected only after
   `kubectl get clearancegrants -n <ns> -l clearance.hangar.io/active=true` shows one with `status.valid` true; the agent
   never labels namespaces.
2. **Exactly one active grant per namespace; rotation in a fixed order.** (The active grant also carries the other live
   trees, `spec.carried`; the grant held active until the flip keeps its carried list, so the running tree is admitted right
   up to the flip.) Write the new grant (not active), mark it
   valid, then per namespace deactivate the old and at once activate the new, two consecutive calls with nothing
   between. A namespace is under two active grants never, and under none only between those two calls (the policy
   refuses writes there and Argo CD retries). If the new grant cannot be written or validated, the old stays active.
3. **Only revocation and expiry leave a namespace with none.** A grant whose token left the feed (revoked, superseded) is
   deleted and one past `spec.expiresAt` is marked invalid and deactivated: that is the gate closing, by design, and the
   namespace refuses until the next clearance.

### The running tree and the active grant

**The gap (seen in a live install).** The agent makes a grant active as soon as its change clears on the pull
request, not when it merges or syncs, and the policy reads exactly one active grant. So between the clear and the merge
the tree prod still runs had no active grant: the Rollout was stamped with grant `ch-0a29f11f80f20359` while
`ch-212c050629a9d5d7` was active. If Argo CD re-applied the running tree in that gap (self-heal correcting drift), the
write failed the hash check. In Warn that is a warning; under Deny it is refused until the pull request merges, and a
change cleared and never merged would leave it blocked. A rollback or revert to a tree that was already cleared hit the
same refusal.

**The design: the active grant carries the other live trees.** `spec.carried` (on the active grant only; the CRD allows
16 entries) lists, for each other cleared change of the namespace, `{change, tree, expiresAt, objects}`, where `objects`
is the same `<group>/<kind>/<name>` map to `{rendered}` as `spec.objects`, trimmed to the objects whose hash differs from
the active grant's own. The policy's third check admits an object when its `rendered` stamp equals the hash in the
active grant's own `objects` **or** in any `carried[].objects` entry for that key. Everything else is as before: one
active grant (the policy still needs exactly one), the stamp required, `status.valid` required, each object bound to a
hash by its key, the injected wait Job's exemption unchanged. Warn behaves as before; a refusal is still a warning.

A carried entry lives only as long as its change's clearance:

- **Revoked, superseded, exception, or the horizon passed:** the change's token leaves the signed feed, and the next grant
  sync (30 s) writes the active grant without it. This is the same lag a revoked grant has today (its `ClearanceGrant` is
  deleted on the next pass).
- **Expired:** each entry has its own `expiresAt` (the token's), and the agent drops the entry on its own clock every
  pass, **whether or not the feed can be read**, so a carried tree cannot outlive its clearance because the active
  grant is still valid. The admission policy has no clock; it never reads `expiresAt` (the
  [grant-expiry webhook](#the-grant-expiry-webhook-i-44-built) does, on every write it sees).
- The agent carries at most 16 changes (the newest by decision time); another namespace's trees are never carried.

What this admits, and what it does not: the running tree, a tree that was cleared and has not merged, and a tree
rolled back to (any of them still within its clearance, up to the 7 day horizon for a change cleared and not
revoked). It is not "any tree cleared before": an old tree is admissible exactly while its clearance is live, and each
object is still bound to a cleared rendered hash by its key. Because the carried trees were each cleared by policy and
approvals on their own, the set of hashes a protected namespace accepts is the union of live clearances, which is what
"this change is cleared for this cluster" already means; carrying them adds no clearance, it stops the active grant
from hiding the ones that still hold.

**Alternatives weighed.**

- *Activate at sync, not at clear.* The agent would flip the active label only once Argo has synced the tree. It has the
  smallest grant but the largest moving part: the sync itself needs the new tree's grant active (Argo's write is what the
  policy checks), so the agent must flip before the sync starts and cannot tell a sync from a self-heal; it would need to
  learn the intent from the PreSync wait Job or the Application operation, a new path from cluster state to
  authorisation. It also leaves the rollback and cleared-but-unmerged cases open.
- *Several active grants.* Refused by the API server's own semantics: `paramRef` by selector evaluates every matching
  param and each must pass (`test_admission.py`, "two active grants, each must pass"), so a second grant can only deny.
- *Carry only the running tree.* The agent could read the live objects' `clearance.hangar.io/grant` stamps and carry only
  those. It would admit less, but gives the agent a second input to trust and misses the rollback to a cleared tree
  that is not running. Not done; the carry set is bounded by the clearances themselves.

**Grant-writer restriction unchanged.** Only the agent's service account writes a `ClearanceGrant` (`spec.carried`
included); the list comes from the same verified signed feed as the grant's own objects.

**When the path to the hub is down.** `spec.expiresAt` of a grant is its token's expiry. The core re-issues each token
about every 7.5 minutes, and a token lives 15 minutes (`CLEARANCE_TOKEN_TTL`), so `expiresAt` rolls forward while
the agent can read the feed. With clearance-api or the path to it down the agent changes no grant (fail closed, above),
and on its own clock:

1. a carried entry is dropped at its own `expiresAt`, and the active grant is marked `status.valid: false` with its label
   removed at its own: between 7.5 and 15 minutes after the last successful refresh, and in any case 15 minutes after the
   last feed it read;
2. a feed older than 5 minutes is refused anyway, so a late or replayed feed does not extend anything.

Under **Warn** that changes nothing (a missing or invalid grant warns; `parameterNotFoundAction: Allow`). Under **Deny**
the namespace then refuses every matched write, and, because the API server resolves the param before the match
conditions, **from any user**: Argo's self-heal, and also the ReplicaSet controller creating pods (see "Found while
testing"). Running pods are not touched. Recovery:

- *The path returns:* the next grant sync (30 s) reads a fresh feed, rewrites the grants with new `expiresAt`, marks them
  valid and flips the active label back (`TestTheActiveGrantCarriesTheRunningTree`, "recovery"). No operator action.
- *The path does not return and the namespace must move:* a cluster admin sets the first binding back to Warn
  (`validationActions: [Warn, Audit]` and `parameterNotFoundAction: Allow`, in the chart's `gate.enforce` values), or removes the
  `clearance.hangar.io/protected` label from the namespace. If the grant-expiry webhook enforces (`grantExpiry.enforce: true`), Warn alone is not enough, because the webhook
  still refuses writes under an expired grant: once the binding change has synced, set `grantExpiry.enforce: false` as a second
  change ([below](#the-grant-expiry-webhook-i-44-built)). Each of these is a break-glass act: undo it and confirm one active, valid grant
  (`kubectl get clearancegrants -n <ns> -l clearance.hangar.io/active=true`) before enforcing again.

The admission policy is `providers/argocd/crd/admission.yaml` and the CRD is
`clearancegrant-crd.yaml`; both changed here (the third validation and `spec.carried`), so a deployment that renders its
own copies must re-render them to match before the Deny flip, and the agent image must be at this version first (an older agent writes no
`carried`, so the policy behaves as before).

**Break-glass.** The agent reads `GET /v1/breakglass?cluster=<c>` (it is a registered provider). It reports exceptions
inside a window like any other, names the window in `exception.detail`, and the core tags the record with it
(`breakglass`, verified). Break-glass does not silence the scan: a change in the glass is still an exception.

**The outcome's key and the core.** The core answers a repeated outcome idempotently for a provider that names its own
event (`source.event_id`, [evidence.md](evidence.md)), and the agent does: each `deploy.outcome` carries
`source.name: argocd-agent` and `source.event_id`, the operation key (`<app UID>@<operation startedAt>`) when that is
printable ASCII of 1 to 256 bytes, otherwise its SHA-256 hex. The same operation has the same id on every replica and
after every restart, so an outcome posted twice (a new leader that reloaded state the old one had not saved, or
`--repost-on-start`) is one record: the second answer is `duplicate: true` with the first record's reference, and the agent
treats it as done. A repeated `deploy.outcome` also tells the attestation signer again with the first record, so an
outcome whose first answer was lost is still attested (the signer skips a change it already attested). The agent also keeps what it posted in its state ConfigMap
(`clearance-argocd-agent-state`: the feed epoch and seq, the last operation posted per Application, the exceptions
reported), writes it only after the core answered, and a restart does not repost unless `--repost-on-start` is set.

**What the CMP and the CRD must agree with** (G-ARGO-2, G-ARGO-4; the agent holds them to nothing it cannot check):
the CRD G-ARGO-2 defines (`--grant-api`, default `clearance.hangar.io/v1`, `providers/argocd/crd`): `spec` as `subject`,
`expiresAt`, `clearance`, `objects` (a map); the active label; the stamps' names above; and that a stamp has the
value of the token's `objects[].rendered` for the object, which is the object's `render.ObjectDigest` (a `sha256:`
prefix is accepted when comparing, but the grant lists the token's value as it is, and admission compares it to the
stamp literally).

**Deploying it** (the values to set on the core and API deployments):

| Where | Value |
| --- | --- |
| `clearance-core` `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` | add `clearance-system/clearance-argocd-agent` (the service account G-ARGO-2 settled on; Argo's is `argocd-apps/argocd-application-controller`) |
| `clearance-api` `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS` | add `clearance-system/clearance-argocd-agent` |
| `clearance-api` `api.feedReaders` | `{principal: workload/clearance-system/clearance-argocd-agent, cluster: workload}` |
| `CLEARANCE_PROVIDERS` | `argocd-agent`, principal `workload/clearance-system/clearance-argocd-agent`, `kinds: [deploy.outcome, deploy.exception]` |
| HTTPRoute | `Exact /v1/records`, `/v1/breakglass` on the core's host; `/v1/keys` and `/v1/grant-feeds/*` on clearance-api's |

The chart `charts/clearance-argocd-agent` (values: `cluster`, `apiURL`, `coreURL`, `argocd.namespace`,
`argocd.projects`, `scope`, `protectedNamespaces`, `hostAliases`, `networkPolicy`; and, all off by default, `gate.enforce`, `grantExpiry`,
`ha`, `statusHeartbeat` and `alerts`: [the grant-expiry webhook](#the-grant-expiry-webhook-i-44-built)), the image
`ghcr.io/my-org/clearance-argocd-agent` (the agent, and the webhook's `/grant-expiry`).

**Proof on a protected cluster** (Unverified until run; an operator runs it, with the agent deployed, the namespace
`app-<x>-prod` labelled `clearance.hangar.io/protected=true`, G-ARGO-2's CRD and policy installed):

1. `kubectl -n clearance-system logs deploy/clearance-argocd-agent` shows a feed accepted, no `refused`.
2. Clear a change for the app (a tier 0/1 PR merged, or `clearance register` then clear). Within 30 s
   (plus the feed's re-sign): `kubectl get clearancegrants -A -l app.kubernetes.io/managed-by=clearance-argocd-agent
   -L clearance.hangar.io/active` lists `<change id>` active, `status.valid` true. Record the time of the clear
   (`GET /v1/clearances/<id>`, `decided_at`) and of the grant (`creationTimestamp`).
3. Argo CD syncs the app (the CMP stamps); after the operation finishes, `GET /v1/evidence?tool=deploy.outcome` (as an
   auditor) shows a record whose `source.provider` is `argocd-agent/<version>`, `outcome.phase` `Succeeded`,
   `outcome.digests.sha256` equal to the change's `tree_digest`, and `change.id` the change.
4. `kubectl -n app-<x>-prod create configmap by-hand --from-literal=a=b` (a writer that is not Argo CD). Within the scan
   interval (60 s) `GET /v1/exceptions` shows a `deploy.exception`, `result` "no grant annotation", object
   `v1/ConfigMap/by-hand`, `coverage: out-of-band-detected`. `kubectl delete configmap by-hand` afterwards.
5. Fail closed: scale the core's route down or block the agent's egress; the agent logs `grants stay as they are`,
   no grant changes, no workload restarts; restore, and it recovers on the next tick.

### Cluster-wide scope (`scope: cluster`)

By default (`scope: namespaces`) the agent is granted access to the namespaces in `protectedNamespaces` and no others: one
Role and RoleBinding each, so each must exist when the chart is applied, and with the annotation opt-in get and patch on
exactly those Namespace objects. `scope: cluster` is for an install that does not want to keep that list current. Choose
it when the protected namespaces change often or are most of the cluster; keep `namespaces` when the list is short and
stable and you want the grant to name them. `protectedNamespaces` must then be empty (the chart refuses both together), and
the default render is unchanged by the option's existence.

| | `scope: namespaces` (default) | `scope: cluster` |
| --- | --- | --- |
| Workload reads (`list` on services, configmaps, serviceaccounts, deployments, statefulsets, daemonsets, cronjobs, jobs, networkpolicies, ingresses, rollouts) | a Role and RoleBinding per listed namespace | one ClusterRole and ClusterRoleBinding (`<name>-scan`), the same rules and verbs |
| Namespaces, no opt-in | `list` (cluster-wide, as always) | the same |
| Namespaces, opt-in | `get`, `patch` with `resourceNames` = the list | `get`, `patch` on any namespace (no `resourceNames`) |
| ClearanceGrants, the state ConfigMap, Applications, the CRD read | unchanged | unchanged |
| Agent flag `--optin-namespaces` | the list | `*` |

Nothing else is widened: still no Secret, no `create`, `update`, `delete` or `watch` on Namespaces, and no write to a workload.

What cluster scope still limits:

- **Only Applications in `argocd.projects`.** The agent switches and protects only Applications of those Argo CD projects
  that carry the opt-in annotation and are not in `optIn.denyApplications`. A namespace is labelled protected only as the
  destination of such an Application, once its merged grant is active.
- **The labels the agent writes.** It writes `clearance.hangar.io/protected` and `clearance.hangar.io/protected-by` only, and
  takes the label off only a namespace it labelled itself (`protected-by` says so). Kubernetes RBAC cannot restrict `patch`
  to labels, or to one label, so the service account could patch any field of any Namespace if the agent were
  compromised; the limit is the agent's code, not RBAC. In the listed mode the same patch right is bounded to the named
  namespaces, which is the reason to keep the list where it is short.
- **The consequence of cluster scope:** an Application of a listed project that targets any namespace, `kube-system`
  included, can be switched and the namespace labelled protected. Restrict what a project may deploy to in the Argo CD
  AppProject (`destinations`), which is the control point for this; do not rely on the agent's scope for it.
- **The observer's audit-policy list is separate** and is not affected by this option.

## The grant-expiry webhook (I-44, Built)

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
  grant of the namespace must pass, and with none the write is refused. The gate's own PreSync wait Job is exempt exactly as in the policy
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
  I-44 state) and `ClearanceGrantExpiryNotSynced`. The grant times come from the webhook pods' `/metrics`, because a stalled agent cannot
  report its own stall.
- **An optional CREATE-only clock in the policy itself** (option 2'), off as shipped: the `createclock` variable of
  `providers/argocd/crd/admission.yaml` (the installer renders `true`). On a CREATE the API server stamps `metadata.creationTimestamp` with its
  own clock before admission runs, overwriting what the client sent, so the policy can refuse a CREATE after the grant's `spec.expiresAt`. It
  says nothing on an UPDATE, and every Argo CD re-sync is an UPDATE, so it is defence in depth, not the fix. It is stricter than the webhook:
  it reads only the grant's own expiry. Proven on envtest (`test_admission.py`, both modes); verify it live with a dry-run create
  under a grant whose `expiresAt` has passed before it is turned on.

**Guardrails.**

- **The chart refuses `gate.enforce: true` unless `grantExpiry.enabled` and `grantExpiry.enforce` are both true.** `gate.enforce` is the mode
  the policy's first binding runs in: the chart renders the policy and its bindings when `admission.enabled` is true
  (default false), and an installer that renders the policy itself runs the binding in this mode. The only override
  is `grantExpiry.acceptResidualRisk: true`, set knowingly. The same rule refuses the way back in the wrong order: the webhook cannot return
  to audit while the policy denies.
- **The narrowest scope the API allows.** `namespaceSelector: clearance.hangar.io/protected=true`, CREATE and UPDATE, `scope: Namespaced`,
  `resources: ["*"]` (no subresources), and `matchConditions`: Argo CD's application controller only, no subresource, and not the resources
  the policy excludes (`clearancegrants`, core `events` and `endpoints`, `events.k8s.io` events, `endpointslices`, `leases`), so the agent can
  bootstrap and the control plane keeps writing. A ValidatingWebhookConfiguration has no `excludeResourceRules`, hence the conditions. Every
  expression is `has()`-guarded (a CEL error in a match condition refuses under `Fail`); each guard and each exclusion has a test, in CEL and
  on a real API server. Blast radius: Argo CD's controller writing to a protected namespace. Nobody else, no other namespace.
- **Fail closed, narrowly, at enforce.** `failurePolicy: Fail`, `timeoutSeconds: 3`, `sideEffects: None`, `matchPolicy: Equivalent`. A dead
  webhook closes the gate for protected namespaces, which is what "no active grant" already does under Deny: no new kind of outage. A pod
  whose grant cache has not synced, or has not heard from the API server for `maxCacheAge` (10 min), is not Ready, and refuses in enforce.
- **No credential, no writes.** The webhook is its own Deployment (`clearance-grant-expiry`, the agent's image with command
  `/grant-expiry`, never the agent's process) and its own service account, whose RBAC is `get`, `list`, `watch` on `clearancegrants`. It
  holds no Clearance token and calls no Clearance API. Two replicas, `maxUnavailable: 0`, a PDB (`minAvailable: 1`), spread across nodes and
  zones; the chart refuses enforce with fewer than two. On SIGTERM it reports not Ready and keeps answering for `--shutdown-delay` (5 s)
  while its endpoint is removed.
- **TLS is the core's scheme** ([tls.md](tls.md)): a cert-manager Certificate, signed by the chart's own namespaced CA by default (a
  self-signed Issuer, a CA Certificate and a CA Issuer: nothing but cert-manager is needed, no trust-manager) or by a named Issuer or
  ClusterIssuer such as a shared cluster CA (`grantExpiry.tls.certManager.issuerRef`). cert-manager's CA injector writes the configuration's
  `caBundle` (`cert-manager.io/inject-ca-from`). Without cert-manager: `tls.certManager.enabled: false`, a `kubernetes.io/tls` Secret
  (`existingSecret`) and its CA (`caBundle`). The certificate is re-read when it changes, as the core's is.
- **Clock skew: none.** `grantExpiry.skew` (`--skew`, default `0s`) would let an entry live that long past its expiry; never negative. Entries
  expire on the webhook pod's clock, as they do on the agent's today.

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
| `grantExpiry.argocdUser` | `system:serviceaccount:<argocd.namespace>:argocd-application-controller` | The writer it checks, as the policy names it |
| `grantExpiry.maxCacheAge` | `10m` | Not Ready (and refusing in enforce) after this long without word from the API server; one unit, above 330 s (a quiet watch's length) |
| `grantExpiry.syncWaves` | `{certificate: "0", deployment: "1", webhook: "2"}` | Must ascend |
| `grantExpiry.tls.*` | cert-manager, own CA | As the core's `tls.certManager.*`; or `existingSecret` and `caBundle` |
| `waitJob.previousImage` | empty | The previous wait image, also accepted by the policy's exemption, the webhook and the agent's exception scan for one release after `waitJob.image` changes; a held wait Job still on it is neither refused nor reported as out-of-band. Any other image still is. Empty: only `waitJob.image`. Ignored while `waitJob.image` is empty |
| `waitJob.previousURL` | empty | The previous core URL, also accepted by the policy's exemption, the webhook and the agent's exception scan for one release after `waitJob.url` changes; a held wait Job still carrying it is not reported as out-of-band. Any other URL still is. Empty: only `waitJob.url` |
| `waitJob.statusURL` | empty | The base URL `clearance-wait` reads `/readyz` from: the core's `<core name>-status` Service, `http://<core name>-status.<namespace>.svc:<port>` when the wait runs in the core's cluster. When set, the wait Job may carry `CLEARANCE_STATUS_URL` with exactly this value, in the policy's exemption, the agent's exception scan and the webhook (`--wait-status-url`); a Job with any other status URL is refused. Set the plugin's `CLEARANCE_STATUS_URL` to the same value. Empty: no pin; the policy and the Job are as before |
| `ha.enabled` | `false` | Two agent replicas behind a leader Lease, a PDB, a spread |
| `statusHeartbeat` | empty | Refresh `status.checkedAt` this often (e.g. `5m`); with alerts, one unit, positive and below `alerts.checkedAtStaleAfter` |
| `alerts.enabled` | `false` | PrometheusRule and PodMonitor; needs `grantExpiry.enabled` and `statusHeartbeat` |

The webhook's flags (`/grant-expiry --help`): `--mode`, `--argocd-user`, `--skew`, `--grant-api`, `--listen` (`:8443`, POST `/validate`),
`--probe-listen` (`:8080`: `/healthz`, `/readyz`, `/metrics`), `--tls-cert-file`, `--tls-key-file`, `--max-cache-age`, `--wait-image`,
`--wait-url`, `--wait-previous-url`, `--wait-previous-image`, `--wait-host-alias`, `--wait-ca-configmap`, `--wait-pod-ids` (set from `podSecurity.ids`), `--shutdown-delay`. `--wait-previous-image`
(`CLEARANCE_WAIT_PREVIOUS_IMAGE`, empty by default; the agent has it too, from the same `waitJob.previousImage`) is the one image beyond `--wait-image` the webhook's exemption and the agent's exception scan accept; the policy's exemption is rendered with the same two images. `--wait-previous-url` (`CLEARANCE_WAIT_PREVIOUS_URL`, empty by default) is the same for the core URL, on the webhook and the agent, from `waitJob.previousURL`. The agent's new flags: `--leader-elect`,
`--leader-lease`, `--leader-lease-duration`, `--leader-renew-deadline`, `--leader-retry-period`, `--identity` (`POD_NAME`),
`--status-heartbeat`.

**Not verified:** none of this has run on a cluster. Unverified: the webhook's latency under Argo CD's sync bursts on a real cluster (the
decision is an in-memory lookup), cert-manager's CA injection timing on the first install (the configuration is applied in audit, `Ignore`,
long before it becomes `Fail`), and the CREATE-only clock on a production API server (proven on envtest 1.36.2 only).

## The Go core (R-1c, Built)

The gate is ported to Go with behaviour unchanged: `internal/gate` (classification, the change record,
`POST /v1/clearances`, `.../{id}/clear`, `.../{id}/deny`, expiry and the GitHub deployment answers), `internal/review`
(`POST /v1/definitions/review`), `internal/definitions` (the pinned-definition set and its `definition.*` records) and
`internal/gate/render` (`clearance register`'s manifest diff, reading YAML the way PyYAML's SafeLoader does). Each gate
operation is one store transaction: the change row and its `deploy.*` records commit together. One tightening: an unknown
field in a request body is refused (400) where the Python core ignored it.

**Who is in a group (Built).** The Go core reads the owner group and people's groups from a Backstage
catalog, as the earlier Python implementation did (`internal/directory/backstage`). A person `user:<login>`'s groups are the `memberOf` relations of
`user:default/<login>` (`GET /api/catalog/entities/by-name/user/default/<login>`), cached 60 s; a change registered
without an owner gets its app's Component `spec.owner` (`.../by-name/component/default/<app>`), a bare name read as
`group:default/<name>`, `<namespace>/<name>` as `group:<namespace>/<name>`, and a user owner ignored, cached 300 s. Configuration, the same variables the Python implementation used so existing values carry over:

| Variable | Meaning |
| --- | --- |
| `CLEARANCE_DIRECTORY_URL` (deprecated alias `BACKSTAGE_URL`) | a Backstage catalog (http or https), the `backstage` kind of [group directory](directory.md). Unset, with no directory file: no directory and no owner lookup, so nobody is in any group and **no person can clear a tier-2 or tier-3 change**; the core logs this at startup |
| `CLEARANCE_DIRECTORY_TOKEN_FILE` (deprecated alias `BACKSTAGE_TOKEN_FILE`) | the bearer token, re-read on every call (default `/var/run/clearance/backstage-token`, a projected service-account token for the `backstage` audience). Never logged |

It fails closed for clearing: Backstage down, refusing, slow (10 s deadline per call), redirecting, answering more
than 1 MiB or answering something that is not an entity is no groups and no owner, cached for the TTL like any
answer, so a person cannot clear until it answers again; an unknown owner falls back to the outside group, which
nobody is in either while Backstage is down. Differences from the Python transport: the per-call deadline is 10 s
(was 30 s; the Go gate asks inside its lock and the operation's transaction), redirects are not followed (the token
stays with the configured URL), the answer is capped at 1 MiB (was 16 MiB), a malformed answer is no groups where
Python raised, and each cache holds at most 4096 entries.

## The policy in the record (C-8, Built; live check pending)

Two policies stand behind a deployment decision: Clearance's own tier policy (the baseline, tightened by the repo's
`clearance.yaml`), which the core applies, and the target cluster's admission policies, which the verifier evaluates
offline over the rendered tree before it registers the change. Every `deploy.*` record about a change
(`deploy.request`, `deploy.clear`, `deploy.deny`, `deploy.expire`, a GitHub deployment's `deploy.request`) carries a
`policy` group, in the evidence schema's Decision group, that names both:

```json
"policy": {
  "ref": "clearance.yaml@9f2c...e1",
  "version": "baseline-2026-10-31+sha256:3905e609...e3e5",
  "engine": "kyverno/1.19.0",
  "verdict": "pass",
  "bundle": "https://github.com/my-org/gitops-policy.git//30-policy@4b1d...07"
}
```

| Field | What it is | Where it comes from |
| --- | --- | --- |
| `ref` | `clearance.yaml@<commit>`: the commit that last changed the repo's `clearance.yaml` at the change's head. `clearance.yaml@sha256:<digest>` when the verifier sent the file without its commit; `baseline` when the repo has none | the request's `policyCommit` (else the digest of `policy`) |
| `version` | the gate baseline's version, plus `+sha256:<digest>` of the `clearance.yaml` that tightened it. With the core's baseline this reproduces the tier decision | the core |
| `engine` | the admission engine and its version, `kyverno/1.19.0`; `none` when no admission result was sent | the request's `admission.engine` |
| `verdict` | `pass`, `warn` (Audit/Warn findings only, or a rule offline evaluation could not decide), `fail` (a Deny/Enforce policy fails: the cluster would refuse the sync), `skipped` (no admission policy to evaluate), `error` (the evaluation could not run); `not-evaluated` when none was sent | the request's `admission.verdict` |
| `bundle` | the admission rule set it ran: `<repo>//<path>@<commit>`. With the rendered tree (`subject`) and `engine`, it reproduces the admission verdict | the request's `admission.bundle` |

A decision with no change on record (a GitHub deployment of an unregistered commit, `DG-UNREGISTERED`) records
`{ref: baseline, version: <baseline>, engine: none, verdict: not-evaluated}`. The group is **claimed**: the verifier
reports the commit and the verdict; the core fills `version` from what it applied. The runtime boundary's records keep
their own `policy` group (`clearance-core+<bundle>@<version>`, the bundle digest, `engine: cel-go`), unchanged. The clearance token signed on `deploy.clear` carries the same group as its `policy` claim, field for field ([core.md](core.md) "The clearance token"): the token attests what the record says.

**The request.** `POST /v1/clearances` takes two optional fields beside `policy` (all strictly decoded, unknown keys
refused):

- `policyCommit`: the 40-hex commit that last changed `clearance.yaml` at the head. Refused without `policy`.
- `admission`: `{engine, verdict, bundle, deny, warn}`; `engine` is `<name>/<version>` (lowercase name), `verdict` one
  of the five above, `bundle` at most 512 printable characters, `deny` and `warn` the blocking and warning finding
  counts. It is a check result: `checks.admission` becomes its verdict, and a request whose `checks.admission` says
  something else is refused (400).

The change keeps `policy_ref` and `admission` (clearance-api serves them on `GET /v1/clearances/{id}`; a change
registered before this release has neither, and its records name `clearance.yaml@sha256:<digest>` or `baseline`). A
re-registration of a holding change takes the new admission result, so the `deploy.clear` that follows records the
verdict it cleared on.

**Recorded, not enforced.** The tier rules do not read the verdict: a separate required policy-validation check in the
CI system is the gate for an admission failure, and phase 2's grant-match admission is the hard one. Making a tier-1 clear by
policy wait for `admission` in (`pass`, `warn`, `skipped`) is a one-line change to the checks a tier-1 change needs,
left as a design choice (it would turn every verifier that sends no admission result into tier 2).

**Who sends it.** A CI check evaluates each protected environment's rendered head with the
Kyverno CLI against the target cluster's policy bundle, the same evaluation a policy-validation gate makes, and sends
`admission` and `policyCommit`.
Argo CD's config management plugin (G-ARGO) sends the same `admission` object from its own offline evaluation of the
tree it rendered; `clearance register` sends none today (`not-evaluated`).

## The operational class (I-1, Built)

The tier is the customer's policy: a tenant can tighten it, so tier 2 in one tenant is not tier 2 in another. The
**operational class** is what the change does, computed from the rendered diff or the plan with a fixed mapping. It is
the only axis a cross-tenant comparison may use. The packet's Changes section prints both (C-5, later); the field is
in the record now.

| Class | What it means | Examples |
|---|---|---|
| `availability` | can take a service down or change its capacity | a Deployment image bump, a Service, an HPA, `aws_instance`, `aws_lb` |
| `privilege` | changes who may do what | Role, RoleBinding, ServiceAccount, `aws_iam_*`, an agent definition's authority |
| `data-integrity` | can lose or corrupt stored data | PersistentVolumeClaim, StatefulSet, `aws_db_*`, `aws_s3_bucket` |
| `security-boundary` | moves a network, admission or trust boundary | NetworkPolicy, Ingress, webhook configs, security groups |
| `credential-exposure` | touches a secret or key | Secret, ExternalSecret, `aws_secretsmanager_*`, `aws_kms_*` |
| `model-change` | changes the model a serving object runs (opclass/2) | a KServe InferenceService, ServingRuntime or LLMInferenceService |
| `none` | nothing operational changed (see below) | release stamps only, a plan that changes nothing |

A change carries one or more of the six, sorted, in `operational_class`; `class_mapping` is the mapping's version
(`opclass/2`). Both are in the Decision group of every `deploy.*` record about a registered change (the request, clear,
deny, expire, revoke, answer, outcome, exception and degraded records), verified (the core computes them from the diff
it holds) and stored on the change, so a record says which mapping computed it.

**The mapping is data**: `internal/opclass/opclass.json`, embedded, versioned. It holds the Kubernetes kinds, field
pointers (`securityContext`, `secretKeyRef`, `volumeClaimTemplates`, ...), path globs and Terraform resource-type
globs, each with its classes. Changing it bumps `version`; the tier rules (classify.go, terraform.go) are untouched.
A changed or added or removed object of a kind the mapping does not name is `availability` (the fallback): a
change to a running thing is never classless. A field rule adds a class to the kind's (a Deployment whose
`envFrom` changed is `availability` and `credential-exposure`). A Terraform resource of an unmapped type that
changes is also `availability`.

**A change with no operational effect is `["none"]`, never empty**, and `none` never appears beside another class. That
covers: a change of only release stamps or other metadata fields (the `release-stamp` and `metadata-only` reasons), a
manifest change with no object changed (non-runtime paths only), a plan with no resource change, a tag-only or
description-only update of a type that is unmapped or only an availability concern (a tag on an IAM role or a database keeps
its class: a tag can drive access), and an agent definition whose reasons carry no change in
authority (provenance notes only). An agent definition that changes authority is `privilege`. `none` is a class a
reader can aggregate on; an empty list would read as "not classified".

**Not classified**: a deployment request with no change on record (`DG-UNREGISTERED`) has no diff, so its record
carries neither field. A change registered before I-1 has none stored; its records compute the classes from what the
change stores, under the baseline, so they are still present. The classes never move the tier, the requirement or any
verdict.

## OpenShift and KServe support: platform kinds (OS-4, Built; live check pending)

Kinds are matched on **API group and kind**, so Kyverno's `ClusterPolicy` and the GPU operator's `ClusterPolicy` are told
apart. A tier-3 or class entry written `group/Kind` matches that kind in that group only; a bare `Kind` entry keeps
the meaning it always had (every existing entry is bare, so no existing change moves tier; a bare `ClusterPolicy` is still
tier 3 in any group). A group-qualified class entry wins over a bare one. The class mapping is `opclass/2`; it adds the class
`model-change`, a **contract addition** (the evidence schema's `operational_class` enum and the `class_mapping` value).

| Kind (group) | Tier | Class | Why |
|---|---|---|---|
| `ClusterVersion` (`config.openshift.io`) | 3 | availability | sets the cluster's release and update channel |
| `APIServer`, `Proxy`, `Image` (`config.openshift.io`) | 3 | security-boundary | API serving certificates and audit, outbound proxy, allowed registries |
| `OAuth`, `Authentication` (`config.openshift.io`) | 3 | privilege | who may sign in and how |
| `Network`, `Ingress` (`config.openshift.io`) | 3 | security-boundary, availability | cluster networking and the default ingress |
| `MachineConfig` (`machineconfiguration.openshift.io`) | 3 | availability, security-boundary | changes every node of a pool, and reboots them |
| `MachineConfigPool`, `KubeletConfig` (same group) | 3 | availability | how nodes roll out and how the kubelet runs |
| `SecurityContextConstraints` (`security.openshift.io`) | 3 | privilege | what pods may run as |
| `Subscription`, `InstallPlan`, `CatalogSource`, `OperatorGroup`, `ClusterServiceVersion` (`operators.coreos.com`) | 3 | privilege, availability | install and upgrade code with cluster-wide rights |
| `CustomResourceDefinition` (`apiextensions.k8s.io`) | 3 | availability | adds or changes an API every client sees |
| `DataScienceCluster`, `DSCInitialization` (`datasciencecluster.opendatahub.io`, `dscinitialization.opendatahub.io`) | 3 | availability | turns the OpenShift AI components on and off |
| `ClusterPolicy` (`nvidia.com`) | 3 | availability | the GPU operator's driver and device-plugin configuration |
| `InferenceService`, `ServingRuntime`, `ClusterServingRuntime`, `InferenceGraph`, `LLMInferenceService`, `LLMInferenceServiceConfig` (`serving.kserve.io`) | 2 | model-change | change what model answers |
| `Route` (`route.openshift.io`) | 2 | security-boundary, availability | exposes a service outside the cluster (the same classes as `HTTPRoute` and `Ingress`) |

Tier 2 is the tier any kind has when no table names it, so the serving kinds and `Route` carry their class and the rule
`kind:<Kind>` at tier 2. The five classes before `model-change` are unchanged; there is no separate `capacity` or `exposure`
class: a capacity change is `availability` (the class table above) and an exposure is `security-boundary`.

**Fields.**

- A changed `nvidia.com/gpu` request or limit on any workload is tier 2 (rule `capacity:nvidia.com/gpu`, class `availability`).
  On a workload kind that is already tier 3 (a `Job`), tier 3 wins.
- A changed `storageUri`, `runtime` or `modelFormat` of an updated `InferenceService` adds a tier-2 reason with the rule
  `model-change`, worded `InferenceService ns/name: model changed from "X" to "Y" (/spec/predictor/model/storageUri)`.
  `clearance register` reads the old and new values from the two rendered trees and sends them as `objects[].values`
  (an optional list of `{field, from, to}`, at most 8, each value at most 512 bytes; only string values; the schema
  is `schemas/change-request.schema.json`). In every URL of a value, the login (`user:pass@`, up to the last `@` before the first `/`) is replaced by `REDACTED@` and every query value by `REDACTED` (`?sig=REDACTED`; a query key with no `=` and a fragment stay visible), by `clearance register`, the plugin and the core, so the stored change, the reason and every read hold neither; when only a part that is not shown differs (hidden, or past the 512 bytes) the reason says so. A model-change reason stored by an earlier release is shown the same way when read. A
  change registered without values says only that the field changed (`model changed (/spec/predictor/model/storageUri)`).
- An **added** `InferenceService` has no before, so its reason names the model it is being changed to: `InferenceService
  ns/name: model is "s3://models/llama/v2" (/spec/predictor/model/storageUri)`. The Argo CD plugin registers its rendered
  tree as added objects with no base render, so on that path every `InferenceService` is added: the plugin sends, as
  `objects[].values`, each model field's new value (`from` empty), and the reason shows the new model only, never the old
  one. `clearance register` shows old and new, because it diffs the two rendered trees. Every other kind is tiered as
  before, and the plugin's values are not a new trust source: the core classifies the object as it always did.

**Unknown cluster-scoped kinds.** A changed object with no namespace whose kind no table names (not a tier-3 kind, not a kind
in `opclass.json`) is tier 2 by default, as before. `CLEARANCE_UNKNOWN_CLUSTER_TIER=3` (chart value
`gate.unknownClusterScopedTier: 3`) makes it tier 3, rule `cluster-scoped:unknown-kind`, for platforms that are mostly
cluster-scoped configuration. A `clearance.yaml` cannot lower it. The OpenShift values preset sets 3 (the preset ships with
the OpenShift chart work, OS-1).

**Raising a kind from a repo.** A repo's `clearance.yaml` raises a kind or a field with the same keys as any other:

```yaml
tiers:
  3:
    kinds: ["serving.kserve.io/InferenceService", "route.openshift.io/Route"]   # group/Kind, or a bare Kind
    fields: ["nvidia.com~1gpu"]                                                  # a JSON-pointer fragment ("/" is ~1)
```

It can only add; it cannot lower a kind below the baseline.

## Register from GitLab CI (OS-9, Built; live check not run)

`clearance register` accepts a GitLab CI job's OIDC token, so a GitLab pipeline registers a change the way a GitHub Actions
workflow does. Clearance trusts the GitLab instance by configuration (`CLEARANCE_CI_ISSUERS`, chart `ciIssuers`; GitLab.com
or a self-managed host), never by default:

```yaml
# core configuration (chart values): placeholders, use your own host and group
ciIssuers:
  - name: gitlab
    issuer: https://gitlab.example.com        # the token's iss, exactly
    audience: clearance
    allowed: ["repo:gitlab.example.com/acme/*"]   # required; * crosses /, so subgroups are covered
verifiers: ["gitlab:repo:gitlab.example.com/acme/*"]
```

```yaml
# .gitlab-ci.yml
register:
  stage: build
  image: ghcr.io/my-org/clearance:vX.Y.Z      # pin a release tag
  id_tokens:
    CLEARANCE_ID_TOKEN:
      aud: clearance                              # the entry's audience
  script:
    - ./render.sh prod "$CI_COMMIT_SHA~1" > before/all.yaml    # your renderer
    - ./render.sh prod "$CI_COMMIT_SHA" > after/all.yaml
    - clearance register --url https://clearance.example.com --app shop --env prod --cluster prod-eu --before before --after after
```

The principal is `gitlab:repo:gitlab.example.com/acme/shop` and the change's repository is `gitlab.example.com/acme/shop`
(`<host>/<project path>`, lower-cased): `DG-REPO` lets the job register changes for its own project only. `register` reads
`CI_SERVER_HOST`, `CI_PROJECT_PATH`, `CI_COMMIT_SHA`, `CI_MERGE_REQUEST_IID`, `CI_MERGE_REQUEST_DIFF_BASE_SHA` and
`GITLAB_USER_LOGIN` when the GitHub variables are absent; `--repo`, `--head`, `--base` and `--pr` override them. GitLab
merge-request status checks are not part of this.

## The change id

A change's id is `ch-` and the first 16 hex of sha256 over the JSON array `["change", repo, pr, head, app, env,
cluster]`, with `pr` a JSON number (`ChangeRequest.ID`, `internal/gate/request.go`). A change is one commit of one
repository for one application, environment and cluster: two Argo CD Applications, environments or clusters
rendered from the same commit are two changes, each held and cleared on its own. A saved Terraform plan has its own
id ([below](#hold-release-and-outcome-for-a-plan-g-tf-2-built)). Releases before 0.69.1 used sha256 of
`repo#pr@head`; a change stored under such an id keeps it ([upgrade.md](upgrade.md)). The same request registered
again computes the new id, so it is not answered with that stored change: a change denied before 0.69.1 is not
returned to it, and the registration opens a new change that is classified again and must be decided again (a
denial by a person included). No lookup under the old id is made.

`POST /v1/clearances` answers a registration with the change stored under its id only when that change is of the
same app, environment, cluster and repository (not compared for a saved Terraform plan, whose id is per plan), and,
when the change is decided (not holding), of the same bound tree digest (a placeholder digest on either side is not
compared). Otherwise it is refused `DG-CHANGE-MISMATCH` (409) and nothing is registered or recorded. A holding change
re-registered with another bound tree takes the new request and its tree (the digest, subject, paths and objects)
and is classified again, so it is cleared, and later matched by tree, as the tree it names. An approval clears the
tree it was given for: the approvals the change had are set aside (kept in its history with the reason, recorded as
`deploy.people`, and not counted), so the new tree needs its full requirement again, and a person whose approval was
set aside this way may approve the new tree. A holding change denied because the new request's `clearance.yaml`
loosens the baseline takes the new tree too, so the denial describes the tree it denied and the same request again
is answered with it.

## The manifest-tree digest (Built)

A change binds to what will be applied through one digest, the **manifest-tree digest** of the rendered "after"
tree. `clearance register` computes it from `--after`, a CI check that registers changes computes the same value
for the same render, and the Argo CD plugin (G-ARGO) is to stamp the same value; the core keeps it as
the change's `tree_digest` and `subject.digests.sha256`, and the provider protocol's outcome compares against it.

1. **Objects.** Every document in the directory's `*.yaml`, `*.yml` and `*.json` files (recursively, in path order)
   that has `apiVersion`, `kind` and `metadata.name`; a `*List`'s `items` count one by one. YAML is read as PyYAML's
   SafeLoader reads it (YAML 1.1 scalars; `internal/gate/render`). An object's identity is
   `(apiVersion, kind, metadata.namespace or "", metadata.name)`; a later document with the same identity replaces an
   earlier one.
2. **Object hash.** The lowercase hex sha256 of the object's canonical JSON: keys sorted by code point, separators
   `,` and `:` (no spaces), every character outside space to `~` escaped as `\uXXXX` (Python's
   `json.dumps(obj, sort_keys=True, separators=(",", ":"))`). This is also each object's `digest` in `objects`.
3. **Lines.** One per object: `apiVersion/kind/namespace/name:` followed by the object hash (an empty namespace
   leaves `//`, as in `rbac.authorization.k8s.io/v1/ClusterRole//shop-reader:2f89...`).
4. **Root.** The lines sorted byte-wise, joined with `\n` (no trailing newline), and the lowercase hex sha256 of
   that. It is sent as 64 hex digits (a `sha256:` prefix is accepted and dropped).

`internal/gate/render/testdata/parity` pins the definition: its three objects' hashes and the root
`27cbba8e2f2c...1238` were computed with the reference Python implementation over the same file, and
a parity test holds the Go to them. Before G-TF-1, `clearance register` hashed the canonical
documents themselves (sha256 over each object's canonical JSON and a newline, in identity order), so its digest for a
render differed from the reference implementation's; a change registered by a v0.30.0 or earlier `clearance register` keeps the digest it
was registered with.

**Placeholders.** A `treeDigest` of 64 copies of one hex digit, or sha256 of nothing (the tree of an empty render),
is a placeholder: it binds the change to no tree, only to its commit. What the core does with one
is `CLEARANCE_GATE_UNBOUND_TREE` (chart `gate.unboundTree`):

- `flag`, the default for this release, for backward compatibility: the change is registered and tiered with one
  more reason, `tree:unbound`, `subject.flags: ["unbound-tree"]` and no `subject.digests.sha256`; its records'
  subject carries `gitCommit` only. For a manifest-tree change the reason is `{"the tree", "tree:unbound", 1}`: an
  unbound tree is at least tier 1, so it clears by policy only when every tier-1 check (`ci`, `provenance`, `render`)
  is ok, and is held at tier 2 otherwise. Like any tier-1 change it also meets the line rule: more than 400 changed
  lines holds it at tier 2 (`lines>400`). An empty render and a failed one can both send sha256 of nothing; the
  `render` verdict is what tells them apart. For a definition release the reason stays tier 0 (a definition has no
  rendered tree and its release sends no `render` verdict).
- `refuse`: `DG-UNBOUND` (400), nothing recorded. The plan is to make this the default one release later, once every
  registrar sends a real tree.

`clearance register` itself refuses an `--after` that holds no manifests (exit 2) rather than send the empty tree.

The manifest-tree digest is the `tree/1` root function of the [generic change description](change-description.md)
(SDK-1): the definition above, unchanged, implemented once in `internal/describe` (`Tree1`) and called by
`render.TreeDigest`.

## The terraform-plan subject (G-TF-1)

Status: **Built** in the core (classification, the request and the record); the hold, release and outcome on the
core API are G-TF-2's (next section, Built). The CLI and CI step that post it are G-TF-3
([docs/terraform-gate.md](terraform-gate.md), Built); detection of applies that went around the gate (G-TF-5) come next.

A change's **subject** is what it binds to. Beside the Kubernetes object diff (kind `manifest-tree`, described by
`treeDigest` and `objects`) and an agent definition's release (kind `definition`), a change can now be a saved
Terraform plan. The verifier sends it as the request's `subject` (`schemas/change-request.schema.json`, the whole
request's schema; `POST /v1/clearances` from a verifier, `CLEARANCE_VERIFIERS`, or from a GitHub Actions workflow's
OIDC token, which registers for its own repository only, `DG-REPO`):

```json
"subject": {
  "kind": "terraform-plan",
  "planDigest": "<sha256 of the saved plan file, terraform plan -out>",
  "planJsonDigest": "<sha256 of the redacted plan JSON, terraform show -json with sensitive values replaced>",
  "workspace": {"backend": "s3", "key": "network/prod/terraform.tfstate", "name": "default"},
  "versions": {"terraform": "1.9.8", "providers": {"registry.terraform.io/hashicorp/aws": "5.70.0"}},
  "summary": {"create": 0, "update": 1, "replace": 0, "destroy": 1, "destroyedAddresses": ["aws_instance.bastion"]},
  "targeted": false,
  "variableSetDigest": "<sha256 of the variable set>",
  "resources": [
    {"address": "aws_vpc.main", "type": "aws_vpc", "actions": ["update"], "fields": ["/tags/Owner"]},
    {"address": "aws_instance.bastion", "type": "aws_instance", "actions": ["delete"]}
  ]
}
```

- `resources` is one entry per `resource_changes[]` of the plan JSON: the address, the type (the address must name
  it), Terraform's action list (`no-op`, `create`, `read`, `update`, `delete`, `delete`+`create`,
  `create`+`delete`), the JSON pointers of the attributes an update changes, and Terraform's `action_reason`
  (`actionReason`; `replace_by_request` is a `-replace`). The card's shape names only the summary; the resources were
  added because the tier table needs each resource's type and attributes, and the classifier names their addresses.
- `summary` must be exactly what `resources` says (the counts, and `destroyedAddresses` = the addresses with
  `["delete"]`), or the request is refused; a verifier cannot show a destroy in one and hide it from the other. Since
  SDK-1 the core keeps the summary it derives from `resources`, never the caller's: the caller's is only compared
  with it (the stored `destroyedAddresses` are in resource order). See
  [the generic change description](change-description.md).
- `targeted` says the plan was made with `-target`.
- With a plan subject, `cluster` and `treeDigest` may be omitted (a `treeDigest` that is not the plan's digest is
  refused), `objects` must be empty and `definition` absent. The change's `tree_digest` is `planDigest`, so the
  provider protocol's outcome check reads the same field for both kinds.
- Every digest is sha256 (bare hex or `sha256:`); a placeholder plan, plan-JSON or variable-set digest is refused
  `DG-UNBOUND`. **Secret variable values are never sent or stored:** the record carries the redacted plan JSON's
  digest and the variable set's hash; `fields` are attribute names, never values.

**The Terraform baseline** (`GatePolicy`: `TFTier3Types`, `TFTagFields`), the maximum over the plan's resource
changes (no-op and read entries are skipped) and its paths (the path rules apply: a `clearance.yaml` in the infra
repo is tier 3):

| Rule | Tier | Reason (subject, rule) |
|---|---|---|
| destroy (`["delete"]`) in a protected workspace | 3 | the address, `tf:destroy` |
| replace (`delete`+`create`, either order) in a protected workspace | 3 | the address, `tf:replace` |
| any change to an IAM, security-group, network-ACL, KMS or database type, a tag included | 3 | the address, `tf-type:iam` / `security-group` / `network-acl` / `kms` / `database` |
| an update whose every changed attribute is under `/tags`, `/tags_all`, `/labels` or `/description` | 1 | the address, `tf:tag-only` |
| everything else (create, other updates, destroy or replace in an unprotected workspace, an update naming no attributes) | 2 | the address, `tf:create` / `tf:update` / `tf:destroy` / `tf:replace` |
| a plan that changes nothing | 1 | `the plan`, `tf:no-change` |
| `-target` (`targeted`) or a `-replace` (`actionReason: replace_by_request`): one tier up, at least 2, at most 3 | +1, floor 2 | `the plan`, `tf:targeted`; the address, `tf:replace-requested` |

Then, as for manifests: an unknown proposer is denied (`DG-PROVENANCE`); a tier-1 plan clears by policy only with
`ci: pass` and `provenance` confirmed, not-agent or unattested (there is no `render` check for a plan), else it is tier 2
(`checks:...`); tier 2 holds for one owner, tier 3 for one owner and one outside person. Tier 3 is never cleared by
policy, so **a destroy in a protected workspace never clears by policy**. The decision's `result` names the
workspace and what set the tier: `tier 3: holding for 1 from group:... and 1 from outside (...) (s3:network/prod/
terraform.tfstate#default, protected; set by aws_instance.bastion)`.

The type globs (fnmatch on the resource type), by category: **iam** `aws_iam_*`, `aws_ssoadmin_*`,
`aws_organizations_policy*`, `aws_lambda_permission`, the S3, SQS, SNS, ECR and Secrets Manager resource policies,
`google_*_iam_*`, `google_service_account*`, `google_organization_policy`, `azurerm_role_assignment`,
`azurerm_role_definition`, `azurerm_user_assigned_identity`, `azuread_*`, `kubernetes_*role*`,
`kubernetes_service_account*`; **security-group** `aws_security_group`, `aws_security_group_rule`,
`aws_default_security_group`, `aws_vpc_security_group_*`, `google_compute_firewall*`,
`azurerm_network_security_group`, `azurerm_network_security_rule`; **network-acl** `aws_network_acl`,
`aws_network_acl_*`, `aws_default_network_acl`; **kms** `aws_kms_*`, `google_kms_*`, `azurerm_key_vault*`;
**database** `aws_db_*`, `aws_rds_*`, `aws_dynamodb_*`, `aws_docdb_*`, `aws_neptune_*`, `aws_redshift_*`,
`aws_elasticache_*`, `aws_memorydb_*`, `aws_dax_*`, `aws_keyspaces_*`, `aws_timestreamwrite_*`, `google_sql_*`,
`google_spanner_*`, `google_bigtable_*`, `google_firestore_*`, `google_alloydb_*`, `azurerm_*sql*`,
`azurerm_cosmosdb_*`, `azurerm_redis_*`. `GET /v1/clearance-policy` serves them under `terraform`.

**Protected workspaces.** A workspace is protected when the request says `protected` (the default, as for an
environment) or the repo's `clearance.yaml` names it. `clearance.yaml` gains a `workspaces:` block, tighten-only
like the gitops tiers:

```yaml
workspaces:
  protected: ["network/*", "prod"]        # globs on the state key or the workspace name: protect more, never fewer
  tiers:
    "3": {types: ["aws_route53_*"]}       # more tier-3 types (reason tf-type:clearance.yaml)
    "2": {types: ["aws_vpc"]}             # types whose tag-only update is still tier 2 (tf-type:tier2)
```

Anything else in the block (an `unprotected` list, `tiers` 0 or 1, a key other than `types`, a value that is not a
list of strings) is `DG-POLICY`, and, as for the gitops block, the change is denied by policy rather than the file
ignored. Approvers and the TTL are the file's top-level `approvers` and `ttlDays`, shared by both kinds.

**The record.** The change on record (`GET /v1/clearances`, `/v1/clearances/{id}`) carries `subject`: the request's
plan subject plus `digests` (`sha256` = the plan, `planJson`, `variableSet`, `gitCommit` = the head). Each
`deploy.*` record's subject is `{kind: terraform-plan, name: app/env, digests}` (claimed: the verifier described the
plan). A manifest change's subject is `{kind: manifest-tree, digests: {sha256, gitCommit}}`, a definition release's
`{kind: definition, name: <agent>, digests}`; a change stored before G-TF-1 reads back as `manifest-tree` from its
`tree_digest`. clearance-api returns the stored change as it is, so the list shows `subject.kind` for every change
registered from this release on (and for older ones once they are written again). A cleared plan's clearance token
(C-1) has `subjects.kind: terraform-plan` and binds the plan's digest as `subjects.plan_digest` (no `tree_root`).

## Hold, release and outcome for a plan (G-TF-2, Built)

Status: **Built** in the core (`internal/gate/outcome.go`, `terraform.go`, `request.go`); its caller is G-TF-3's
`clearance hold`, `release` and `report` ([docs/terraform-gate.md](terraform-gate.md), Built); the example workflow is G-TF-4 ([terraform-gate.md](terraform-gate.md#a-two-job-workflow-g-tf-4-draft), Draft).

**Registration is idempotent by repository, workspace and plan.** A terraform-plan change's id is `ch-` and the first
16 hex of sha256 over the JSON array `["terraform-plan", repo, backend, key, name, planDigest]`, not the
[change id](#the-change-id) of a manifest tree. The same saved plan registered again (a re-run, another job, the merge commit) is the same change:
a holding one is re-evaluated with the new checks, a decided one returned as it stands, with one `deploy.request`.
Another workspace, state key or plan is another change, so two workspaces planned at one commit no longer collide.
Superseding is unchanged: a new head on the same pull request supersedes the heads still holding.

**The hold is 24 hours.** A plan goes stale as the state moves, so a terraform-plan change expires one day after it
is registered (`GatePolicy.PlanTTLDays`, `DefaultPlanTTLDays = 1`; `GET /v1/clearance-policy` serves
`terraform.ttlHours: 24`). A gitops change keeps the 7-day TTL. A `clearance.yaml` `ttlDays` still only shortens:
the plan's TTL is the shorter of the two. The expiry loop writes `deploy.expire` (`result: "not cleared within 24
hours"`, principal `policy`), and the token horizon (C-1) follows the same TTL after the clear.

**Waiting and release.** There is no plan-specific wait route: the provider long-polls C-10's
`GET /v1/clearances/{id}/wait?state=holding&timeout=60` as the registering principal, and on `cleared` the answer
carries the clearance token, whose `subjects.kind` is `terraform-plan` and `subjects.plan_digest` the plan's digest
(`token.Expect.PlanDigest` refuses a token for another plan). The release step re-hashes the saved plan and applies
only when it equals the cleared digest (G-TF-3).

**The outcome.** `POST /v1/clearances/{change_id}/outcome`, for the principal that registered the change only (the
same workflow's OIDC subject, or the same verifier), strictly decoded (unknown fields refused, 4 MiB cap):

```json
{"applied": true, "planDigest": "sha256:<the saved plan file that was applied>",
 "changes": [{"address": "aws_vpc.main", "action": "update", "status": "complete"}],
 "startedAt": "2026-11-03T12:00:00Z", "finishedAt": "2026-11-03T12:00:09Z", "error": ""}
```

`changes` come from `terraform apply -json`'s apply hooks (address, `hook.action`: noop, create, read, update,
replace, delete, move, import, remove, forget; `status` complete or errored), at most 2000; no values. `error` is the
apply's error (at most 4 KiB), when it failed. `finishedAt` is not before `startedAt` nor more than 5 minutes ahead
of the core's clock.

The core compares `planDigest` with the digest the change was cleared for and, in one transaction:

- writes `deploy.outcome` (principal: the registrant; `decision` null) with **`matched`** (verified: the core's
  comparison), `outcome {applied, digests: {sha256: <applied>}, changes, started_at, finished_at, error}` (claimed:
  the reporter's), `destination {environment, cluster?}`, and the change summary whose `tree` is the cleared digest;
- on a mismatch also writes **`deploy.exception`** of kind `digest-mismatch`, in C-6's shape: `exception {kind,
  expected: "sha256:<cleared>", observed: "sha256:<applied>", detected_at, detail}` (the detail names the outcome's
  seq), `coverage: out-of-band-detected`, the change named by `change.id`;
- keeps the outcome on the change: `outcome {seq, applied, matched, plan_digest, at, exception}`;
- on a mismatch moves the change to `exception` and revokes its token (`deploy.revoke`), below.

The answer is `{change, matched, audit_seq, exception_seq}`. A failed apply is an outcome too (`applied: false`, its
error recorded).

**The outcome's state machine.** One outcome per change, and only for a cleared one:

| Situation | Answer |
| --- | --- |
| a cleared terraform-plan change, first outcome, from its registrant | 200; `deploy.outcome`; on a mismatch also `deploy.exception` and `deploy.revoke`, and the change is `exception` |
| a second outcome for the same change, matched or not | 409 `DG-STATE` ("already recorded (seq N)") |
| a holding, denied, expired or superseded change | 409 `DG-STATE` |
| a caller that did not register the change | 403 `DG-FORBIDDEN` |
| a manifest-tree or definition change | 400 `DG-SUBJECT` (its provider reports `deploy.outcome` through `POST /v1/records`) |
| no such change; the gate off | 404 `DG-UNKNOWN`; 404 `DG-OFF` |
| a malformed body | 400 |

Every refusal records nothing. Go client `ChangeOutcome`, Python client `record_change_outcome`.

**A mismatch takes the clearance away (C-6).** In the same transaction as the two records, the change moves from
`cleared` to `exception` along C-6's state machine (`gate.Transitions`), its `ended` names the `deploy.exception`
(seq, tool, kind `digest-mismatch`), and its token is revoked: a `deploy.revoke` record, "token revoked: exception:
digest-mismatch". A GitHub deployment of it is then rejected. A matched outcome leaves the change `cleared` with its
token live until its horizon. A second outcome is `DG-STATE` either way (the change has an outcome, and a mismatched
one is no longer cleared). The core writes this exception itself, so it is not checked by `gate.CheckReport` and is
not tagged with a break-glass window: a plan names no cluster.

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
[install-argocd-plugin.md](install-argocd-plugin.md). The shape is the Phase 2 design pass's (D26, (a) above): the
plugin replaces the Helm source.

### What `generate` does

`providers/argocd/cmp` is the `clearance-cmp` binary, run by Argo CD's CMP server in a sidecar of Argo CD's
repo-server (`plugin.yaml`; an Application opts in with `spec.source.plugin.name: clearance`). For one Application:

1. **Render.** The chart is fetched at its pinned tag (`git clone --depth 1 --branch <tag>`, or the chart cache,
   [below](#caches)) and the peeled commit is recorded, not the tag. Then `helm template <Application name> <chart> --namespace <destination>` with the
   gitops repository's value files (a missing one is skipped) and the platform-injected values last (`valuesJson`,
   what the Helm source's `valuesObject` was). A kustomize directory (`kustomizeDir`, the tenant's `configmap/`) is
   rendered with `kustomize build` beside it. The release name is the Application and the namespace is the destination.
2. **Canonicalise and hash.** Objects are read and hashed exactly as [The manifest-tree digest](#the-manifest-tree-digest-built)
   defines it (the same `internal/gate/render` code `clearance register` uses), after the destination namespace is
   set on every namespaced object that lacks one (Argo CD adds it on apply; the agent must be able to reproduce the
   stamp). Cluster-scoped kinds are a fixed list plus any kind named `Cluster*` plus the Application's
   `clusterScopedKinds` parameter (a plugin cannot ask the cluster's discovery).
3. **Cache.** A cleared tree is remembered for two minutes (per app, environment, cluster and tree) so a refresh of an
   unchanged render does not call the core. Two more caches sit before the render, [below](#caches): the fetched chart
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
| `cleared` | emits every object stamped with `clearance.hangar.io/rendered` (the object's hash, bare hex), `clearance.hangar.io/tree` (the tree root) and `clearance.hangar.io/grant` (the change id) | a normal sync |
| `holding` | emits the objects stamped `rendered` and `tree` (no `grant`) **plus a PreSync Job**, `clearance-awaiting-approval-<h>`, carrying the change id (`<h>` is the first 10 hex characters of the SHA-256 of the Application's app, environment and cluster: the hook's delete policy is `BeforeHookCreation`, so with one shared name two Applications in one namespace deleted each other's wait Job; releases up to 0.70 named it `clearance-awaiting-approval` for every Application) | the sync waits at "PreSync: clearance awaiting approval" until a person clears it; the next render, now cleared, adds the grant annotation |
| `denied` (tier 3 policy, a person), `expired`, `superseded`, `exception`, `degraded`; or the core unreachable with no cleared allow-and-record entry (an outage hold); or a render that fails | exits 1 with the reason on stderr | `ComparisonError` on the Application; nothing syncs |

**Error classes and codes (hardening F4, U1).** Every failure is one of four classes with a stable code, and its
message starts with one short line `<code>: <summary>`, then `hold: <link to the change>` for a refused or held change,
then the detail: a **fault** (`CMP-FAULT-*`, the plugin failed: a panic, a tool that cannot start or was killed, its own
I/O, a timeout, a sidecar setting), an **unavailable dependency** (`CMP-DEP-*`, git or the chart host cannot be
reached, or the fetch fails after the tag resolved), a **render error** (`CMP-RENDER-*`, the Application's inputs do not
render) and a **refusal** (`CMP-REFUSED-*`, Clearance said no). The codes are listed in
[install-argocd-plugin.md](install-argocd-plugin.md#error-codes) (a test keeps the list and the code equal). An error
the plugin cannot place in the render phase is a fault: render errors are recognised by what they are (Helm's or
kustomize's exit status, a refusal of a path or source, a tree that cannot be hashed), so an unknown one is the
plugin's. The class matters for one thing beyond the message: only a fault or a dependency may fall back to the
last-known-good render, below.

The outage policy is C-6's: while the core is unreachable a tree that was cleared (within its own expiry) and whose
tier's action is `allow-and-record` is served from the cache; anything else holds, because an unknown tier is never
allowed. **Not built:** posting the `deploy.degraded` record for what was let through during an outage (the plugin
keeps no outbox).

The stamp is a content hash, not a secret; admission (G-ARGO-2's policy) matches it against the namespace's
`ClearanceGrant`. The plugin never trusts a `grant` annotation a tenant's chart wrote: it is replaced or removed. The three gate annotations a chart wrote are also removed before hashing (and an annotations map left empty), exactly as the agent (G-ARGO-3) strips them from a last-applied configuration, so `rendered` is `render.ObjectDigest` of what the agent recomputes (`TestTheStampIsWhatTheAgentRecomputesFromLastApplied`).

### Record-only mode (OS-3, Built; live check pending)

`CLEARANCE_CMP_MODE=record-only` (default `enforce`) makes the plugin **register every render and never act on the
answer**. It gets the tier and the decision, writes the manifests with no stamp and **no PreSync wait Job**, and never
refuses a render: a hold, a denial and an unreachable core are each a line on stderr, and the render goes through. (A render
that fails before the decision, such as a chart that does not render, still fails, as in enforce mode.) With the admission
policy in Warn (`gate.enforce: false`) and grant expiry in `audit`, a whole install then blocks nothing.

The registration carries `"enforcement": "record-only"` (`schemas/change-request.schema.json`). The core classifies the
change exactly as it would in enforce mode and always writes one `deploy.recorded` record (and, when the principal's enforcement mode changed, one `deploy.config` record,
below), and nothing else: no change is
opened, so nothing holds, nothing can be approved or cleared, no token or grant is issued, and a later enforce registration
of the same commit is a new change that is held or cleared on its merits. The record carries:

| Field | Value |
| --- | --- |
| `coverage` | `recorded-not-gated` (schema `clearance.evidence/v1.1`) |
| `enforcement` | `record-only` (verified: the core's) |
| `would_have` | `{decision, tier, rule, text}` (verified), for example `"record-only: would hold at tier 2 by rule kind:InferenceService"` |
| `change.state` | `record-only`: the change was never opened |

**Honesty.** A change synced in record-only mode is **never counted as cleared**. The packet's coverage statement lists
`recorded-not-gated` as its own state, beside `authorized-and-verified`, and counts a record-only change only there
(`TestARecordOnlyChangeThatWouldClearIsNeverCleared`, and the packet's per-state recount). The answer the plugin gets
carries `enforcement: record-only` and, in `state` and `tier`, the decision the change would have had.

`clearance-cmp doctor` reports the mode as a warning while it is `record-only`, so a readiness check never reads as an
enforcing install. Moving to enforce is one value change (`CLEARANCE_CMP_MODE=enforce`, or remove it), done after the
admission policy is in Deny and grant expiry is `enforce` (the order the agent chart already enforces).

**The config record.** The core writes one `deploy.config` record on the first registration whose enforcement differs from
the last enforcement recorded for that plugin principal: `enforcement` (the new mode) and `previous_enforcement`, both
verified, and a result line "enforcement changed from record-only to enforce". The same mode twice writes nothing. The
**baseline** when nothing was recorded for a principal is `enforce` (the default), so a first registration in enforce writes
no record and a first registration in record-only writes one. The record opens no change, and the packet lists it under
policy changes of an unscoped packet, so a reader sees when the mode changed. The record names a principal, not an app, so a packet
scoped to an app, environment or cluster does not list it (`gateMatch` keeps only records of that place; `TestSwitchFromRecordOnlyToEnforceWritesExactlyOneConfigRecord`,
`TestPacketShowsTheEnforcementConfigRecord`, `TestAScopedPacketDoesNotListTheConfigRecord`).

### The lookup by tree (core)

Argo CD syncs the merge commit, not the PR head the CI check registered, so `POST /v1/clearances`
with `pr: 0` and a bound manifest-tree digest first looks for a **cleared, unexpired change of the same app,
environment, cluster and tree** and answers it, recording nothing; otherwise the registration proceeds as before (a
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
| 0 | `cleared` |
| 1 | `denied`, `expired`, `superseded` or any other state that will not clear; or the core refused the call (403, 404: not retried) |
| 2 | still `holding` after `--timeout` (default 24 h; the Job's `activeDeadlineSeconds` is that plus 5 minutes); or the core is in chain-suspect and the wait can read its `/readyz` (through `--status-url`, or directly), in which case it stops at once (below); with neither, a chain-suspect core is out of the core Service's endpoints and the wait times out without that reason |
| 3 | a usage error |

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
`CLEARANCE_STATUS_URL` setting on to the wait Job as that variable, when set ([install-argocd-plugin.md](install-argocd-plugin.md)),
and the agent chart's `waitJob.statusURL` pins the same value in the admission policy, the exception scan and the webhook.

An unreachable core (5xx, timeout) is retried until the deadline, never read as a decision. The last line is also the
container's termination message (`clearance awaiting approval: ...`, `clearance denied: ...`), which is what Argo CD
history and `kubectl describe` show for the hook. The Job runs as uid 65532 with a read-only root filesystem, mounts a
projected service-account token (audience `clearance`) and nothing else, and is deleted on success
(`BeforeHookCreation,HookSucceeded`).

**It is not a control.** `argocd app sync --strategy apply` skips hooks, and so skips the wait; the sync still meets
admission, which refuses every object the namespace's grant does not list. The wait makes the sync readable and
keeps Argo CD from applying while a person is deciding; admission is what refuses.

### Parameters and settings

The tenant-onboarding ApplicationSet sets the plugin's parameters (all strings; Argo CD gives them to the plugin as
`PARAM_<NAME>`): `app`, `env`, `cluster`, `chartRepo`, `chartRevision`, `chartPath`, `valueFiles` (comma-separated,
paths in the gitops repo), `valuesJson`, `kustomizeDir`, and optionally `clusterScopedKinds`. The sidecar's
environment: `CLEARANCE_URL`, `CLEARANCE_TOKEN_FILE` (default `/var/run/secrets/tokens/clearance`, read on every call),
`CLEARANCE_WAIT_IMAGE`, `CLEARANCE_WAIT_HOST_ALIAS` (`ip=host`, for the Job's pod when the core is on another cluster),
`CLEARANCE_WAIT_TIMEOUT`, `CLEARANCE_CMP_CALL_TIMEOUT` (how long one call to the core may take, default 20 s),
`CLEARANCE_CMP_NETNS`, `CLEARANCE_CMP_CACHE_DIR`, `CLEARANCE_CMP_CACHE_TTL`, `CLEARANCE_CHART_REPOS` and the cache
settings [below](#caches). The install guide has every setting in one table: [install-argocd-plugin.md](install-argocd-plugin.md#every-setting).

#### Caches

Three caches, and the last-known-good store, live under `CLEARANCE_CMP_CACHE_DIR` (default `/tmp/clearance-cmp-cache`; the sidecar's root is read-only
and `/tmp` is writable). Each is a speed-up that can only lose a hit, never change what is emitted: a damaged or
doubtful entry is discarded and the work is done again.

| Cache | Skips | Keyed by | Lives |
| --- | --- | --- | --- |
| **Chart fetch** (`charts/`) | the `git clone` (about nine tenths of a render) | the allow list's spelling of the repository and the **commit the tag resolves to now** | until evicted (bounds below) |
| **Pre-render** (`renders/`) | the fetch, `helm` and `kustomize` (never the decision) | a hash of every input of the output (below) | the rendered bytes are reused until the clearance's `expiresAt`, and at most `CLEARANCE_CMP_RENDER_CACHE_TTL` |
| **Cleared tree** (`*.json`) | the core call, after a render | app, environment, cluster and tree digest | `CLEARANCE_CMP_CACHE_TTL` (2 min), and the outage policy above; at most 4096 entries, the oldest written going first |
| **Last-known-good** (`lkg/`, off by default) | a failed render, after a plugin fault or an unavailable dependency only; never the decision | the pre-render key less the plugin's version and sandbox mode | until evicted (1024 entries, 256 MiB) or a hold or denial of the tree |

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
Kubernetes version and API versions, the core's URL and the plugin's version. The value is the emitted stream, already
stamped, the change id, and **the registration request** a fresh render of these inputs sends. The cache skips the
clone, Helm and kustomize; **it never decides**. A hit is handled like this:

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
[install-argocd-plugin.md](install-argocd-plugin.md#last-known-good-optional-off-by-default).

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

**Filesystem sandbox and render limits (W-34: S3, X6, X7).** A bare environment keeps the clearance token out of a step's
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
[render limits](install-argocd-plugin.md#render-limits-and-the-filesystem-sandbox).

Paths and the chart tag are validated (relative, no `..` segment, no leading `-`).

Images: `providers/argocd/cmp/Dockerfile` (Red Hat UBI 9 minimal, pinned by digest, with git from its packages and helm and kustomize pinned and checksum-verified, the static
binary, `plugin.yaml` and `plugin-canary.yaml`; uid 999) and `providers/argocd/wait/Dockerfile` (distroless static). Both build from the
repository root; the release workflow publishes both (`ghcr.io/<owner>/clearance-cmp` and `clearance-wait`, where `<owner>` is the
repository owner in lower case).

**Install guide and preflight.** [Installing the Argo CD plugin](install-argocd-plugin.md) is the step-by-step install for any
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
   the canary gate in [install-argocd-plugin.md](install-argocd-plugin.md#metrics-and-alerts-optional-off-by-default)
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
parameters or a long-lived sidecar do. `.github/workflows/cmp.yaml` runs six jobs on every push and pull request (and a seventh, [`cmp-bench`](#benchmarks-w-34-p4), on pull requests only), and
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
| `cmp-ha` | the documented two-replica, PDB values for the `argo-cd` chart rendered by that chart, and the HA tests ([install guide](install-argocd-plugin.md#more-than-one-repo-server-ha-optional)) | the render is not two replicas with a PDB selecting them and the sidecar on a per-pod emptyDir, or a cold or restarted replica emits other manifests, or renders sharing one cache directory are not safe |
| `cmp-conformance` (W-34 F3) | the built image as a Config Management Plugin sidecar of a real Argo CD, one leg per tested version (v3.4.6, v3.5.0, v3.5.7, v3.6.2) on amd64, and the current minor (v3.6.2) again on the hosted arm64 runner, in a kind cluster: the official `argo-cd` chart with [`docs/examples/argo-cd-repo-server-values.yaml`](examples/argo-cd-repo-server-values.yaml) (the sidecar and the metrics container; only the placeholders replaced), the image `kind load`ed, and `tools/cmpsmoke` in the cluster as the core and as the git host (smart HTTP) of a gitops repository and a chart repository (`tools/cmp-conformance.sh`) | a Helm, a Kustomize or a plain directory source (the `sources` parameter) or the chart-parameter mode does not sync to Healthy with its objects stamped; a denied change does not show `CMP-REFUSED-DENIED` (with its `hold:` link), a core answer the plugin cannot read `CMP-FAULT-CORE-RESPONSE`, or a chart repository off the allow list `CMP-RENDER-REFUSED` in the Application's `ComparisonError`, or one shows another class's code or syncs; `doctor` in the sidecar has a fail; the metrics container does not serve those runs on `/metrics`. On a failure the cluster's state and every container's log are uploaded as an artifact. |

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

### Benchmarks (W-34 P4)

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

### Parity with the Tekton check, and what is not yet the same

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

### Rendering any source (G-ARGO-10b, Built; wiring is G-ARGO-10c, Built)

Status: **Built** in `internal/argosrc` (the renderer) and `providers/argocd/cmp` (the mode switch and the parity
suite), unit-tested, and run read-only against every Application on the clusters of the first installs (below). Nothing is deployed from it:
no Application passes `sources` yet. G-ARGO-10c ([Annotation opt-in](#annotation-opt-in-g-argo-10c-built), Built, not deployed) has
the argocd-agent switch an annotated Application to the plugin and hand it the original sources; G-ARGO-10e is the enforcement rollout.

The chart-mode parameters above render one thing: a single application chart from a git tag, with the gitops repository's
value files. Most Applications are not that. **Generic mode** renders what the Application already uses, as Argo CD
would, so the gate can clear it without anyone rewriting the Application: Helm from an HTTP repository, an OCI
registry or a git path, with value files, inline values, parameters and multi-source `$ref/` value files; Kustomize;
and a plain directory. Both modes exist side by side. `PARAM_SOURCES` set selects generic mode; the chart parameters
(`chartRepo`, `chartRevision`, `chartPath`, `valueFiles`, `valuesJson`, `kustomizeDir`) set with it is a configuration
error (the plugin would have to pick, and a wrong pick renders a different tree). With `sources` unset nothing changed:
my-app-prod's path, hashes and tests are as they were.

#### The parameter contract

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

#### What it renders, and how

| Source | How it is rendered (Argo CD v3.5.0's code, cited in `internal/argosrc`) |
| --- | --- |
| Helm | `helm template . --name-template <release> --namespace <ns> [--kube-version v] [--set k=v]... [--set-string]... [--set-file]... --values <file>... --values <inline> --api-versions <x>... --include-crds` (unless `skipCrds`) run in the chart directory, in Argo CD's order: value files as listed (a `$ref/` file against the referenced source's checkout, a leading `/` against the repository root, others against the chart; globs expanded in lexical order with an explicitly listed file keeping its listed position; duplicates dropped; an absent file dropped only with `ignoreMissingValueFiles`, otherwise Helm refuses it), then the inline values (`valuesObject` over `values`) as one more file, so parameters win over everything. `$VARS` of the `ARGOCD_APP_*` set are expanded in value file paths and parameters (an unknown one to empty, `$$` to `$`). A missing chart dependency is built once (`helm dependency build`) and the template retried, as Argo CD does |
| Helm chart from a repository | `helm pull` of the exact version (`--repo <url> <chart>`, or `oci://<registry>/<chart>`), unpacked with path and symlink checks; the package's sha256 is recorded |
| Kustomize | the same `kustomize edit` commands in the same order that Argo CD runs for the Application's kustomize options, in the plugin's own checkout, then `kustomize build` |
| Directory | the `*.yaml`, `*.yml` and `*.json` files (below the path with `recurse`) that match `include` and not `exclude` (gobwas globs on the path relative to the source's path, `*` crossing `/`), in lexical order; a file with `+argocd:skip-file-rendering` is skipped; a YAML file that does not parse is ignored unless it looks like a manifest; a JSON file must hold one object |
| Type | an explicit `helm`, `kustomize` or `directory` block, else what the path holds (`Chart.yaml` or a `kustomization.yaml` at its root), as Argo CD decides |
| Sources | every source is rendered, in order, and the documents are concatenated; two sources rendering one identity is refused (Argo CD reports it as a comparison error) |

Each git source is fetched once at its target revision and the **peeled commit is recorded**, not the branch; each
chart by the digest of its package. The plugin logs them on stderr (`source 1 Helm <repo>@<commit>`) and the parity
report carries them. They are not part of the tree digest: the tree is the objects, as for the chart mode.

**The Application's own repository comes from Argo CD's checkout (I-83).** Argo CD hands the plugin a checkout of the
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

#### What fails closed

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

#### The parity suite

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
`helm`, `kustomize` and `git` on the PATH, **of the versions Argo CD runs** (finding 1); the report names the ones it
used.

**Result, 2026-11-11** (Argo CD v3.5.0; renderer helm v4.2.1, kustomize v5.8.1; every Application of the Argo CD instances of the first installs; 186 sources rendered: 83 Helm, 65 directory, 37 ref, 1 kustomize found by its
`kustomization.yaml`): 143 Applications, of which 133 were **identical** (2,130 objects hash-identical), 6 **differ**, 3 are **unsupported** and
1 is **not comparable**. The slowest plugin-side render (fetching included, from a laptop) took 8.3 s, against the sidecar's 80 s. The six that
differ and the three that are unsupported are the causes in findings 2 to 4; the one that is not comparable was already rendered by the plugin in chart mode,
and its original sources are not in the cluster.

**Findings.**

1. **The renderer's Helm must be Argo CD's Helm.** Argo CD v3.5.0 ships Helm 4.2.1 and kustomize 5.8.1
   (`hack/tool-versions.sh`); the sidecar image had Helm 3.21.3. With Helm 3 the first run differed on one Application, whose
   config is rendered from a value the Application sets to `null`: Helm 3 kept `opencensus: null` in the
   rendered config, Argo CD's Helm 4 did not. The Dockerfile now pins Helm v4.2.1 and kustomize v5.8.1 (checksum-verified, both
   architectures) and says to move them with Argo CD. This also changes the tool the chart-mode path runs once
   the image is rebuilt, to the one Argo CD uses for the same chart; the 11 Applications on the chart mode's chart above
   (`charts/<application-chart>` from git) are identical.
2. **`annotations: null`.** A chart that renders `annotations:` with no value hashes with a null there (so does the
   Tekton check). Argo CD's repo-server replaces it with a map when it adds the tracking annotation, and the agent
   (G-ARGO-3) recomputes a hash from the live object with an empty annotations map deleted, so the stamp of such an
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
   `clusterScopedKinds` parameter fixes it (`Composition`, `!Cluster`) and the 10c agent fills it from the
   cluster's discovery (Built: [Annotation opt-in](#annotation-opt-in-g-argo-10c-built); the scope rules moved to `internal/argosrc` so the
   agent and the plugin apply the same ones).

What the comparison is not: it compares the repo-server's render, not what a sync applies (hook ordering,
server-side apply, `ignoreDifferences`, pruning), and not the live objects, whose state is not the desired state
(`argocd app manifests --source live` shows those and was not used). It is as of one moment: a branch-tracking source
(131 of the git sources track `main`) renders what its branch is then.

#### Open for G-ARGO-10c and G-ARGO-10e

* **Argo CD's manifest cache does not see the original sources.** Argo CD caches a plugin's output by the plugin
  source's own revision and the parameters. A change on `main` of the chart repository or of a `$ref` repository
  changes neither, so the Application is not re-rendered until the cache expires or someone hard-refreshes. Mitigate by
  putting the resolved commits into the `sources` the agent writes (and re-writing them when they move). **Not built in 10c**: the
  agent takes the plugin source's repository and revision from the first git source (so a change there re-renders) and does not
  resolve commits, which needs the credential and egress below.
* **No credential, and the network.** The sidecar holds no git or registry credential. The Application's own
  repository at the carrier's revision needs none (it is rendered from Argo CD's checkout, above), and may be private;
  every other source must be reachable without one. A private chart or `$ref` repository would need a credential per
  call (mint, do not cache) and egress from the repo-server pod to the git host, the chart repositories and the registry.
* **Tool versions.** They must follow Argo CD's (finding 1): move them together and re-run the parity suite, ideally as
  a drift check against the live Argo CD.
* **The generic mode fetches every time.** The chart fetch cache and the pre-render cache serve the chart mode
  (`chartRepo`). The generic mode's git and Helm fetches (8 s at the slowest; the 80 s budget is shared with a core call)
  are not cached yet: they need the same by-commit keying in `internal/argosrc`, and a chart version has no commit, so a
  Helm or OCI source would be keyed by its package digest after the pull.
* **The hash and the agent disagree on `annotations: null` and on mis-scoped kinds** (findings 2 and 5): settle them
  before an Application that has either is enforced. The mis-scoped kinds are filled by the 10c agent; `annotations: null` is not.
* **Not built:** a private chart repository's credential, `helm.passCredentials`, a version range as a revision,
  `.argocd-source.yaml`, kustomize `patches`, jsonnet, a registry that needs `helm registry login`, and Applications
  with no destination namespace.

### Annotation opt-in (G-ARGO-10c, Built)

Status: **Built** in `internal/providers/argocd/agent` (the opt-in, `optin.go`, `merged.go`, `protect.go`), `internal/gate` and `internal/server`
(the protected pairs), `internal/argosrc` (the scope rules, now shared with the plugin) and `charts/clearance-argocd-agent`, with unit,
table, chart and admission tests (`admission-policy` job). Off by default: an agent started without `--optin` (chart
`optIn.enabled: false`) behaves as it did, and the default chart render is byte-identical to the one before this change
(`internal/tools/charttest`). **Nothing is deployed and nothing here was run against a live cluster: Unverified.** G-ARGO-10d to 10h are
not built (below).

An Application opts in with the annotation `clearance.hangar.io/protect: "true"` (exactly that value; `True`, `yes`, `1` and the
empty string are not it). For such an Application the agent:

1. **reports its pair**: the app and environment go into the set of protected pairs the agent reports to the core;
2. **switches it** to the Clearance plugin, handing the plugin the Application's original sources as `sources` (what 10b renders);
3. **merges the grants**: one `ClearanceGrant`, `clearance-merged`, per destination namespace, from the cleared trees of every
   Application it has switched that targets the namespace;
4. **labels the namespace** `clearance.hangar.io/protected=true` once that grant is active and valid.

Removing the annotation reverses it, in the opposite order: report the removal, take the label off, put the original sources back,
and the merged grant goes. An Application without the annotation is read and never written.

#### Turning it on

| Where | What |
| --- | --- |
| core, `CLEARANCE_PROVIDERS` | the agent's entry gets `"protection": ["<the agent's principal>=<cluster>"]`, e.g. `["prod/clearance-system/clearance-argocd-agent=prod"]` (the principal as the core knows it; the glob must match one of the entry's `principals`). No `protection`, no reports: the agent's pair reports are refused (403) |
| agent chart | `optIn.enabled: true`; `protectedNamespaces` lists every namespace an opted-in Application may target (the chart then also lets the agent get and patch exactly those Namespace objects); `optIn.denyApplications` names Clearance's own Applications (default `clearance`, `clearance-*`, `*-clearance`) |
| the ClearanceGrant CRD | **applied first**: `providers/argocd/crd/clearancegrant-crd.yaml` (schema revision 3, annotation `clearance.hangar.io/schema-revision`) adds `objects[].app` and `objects[].expiresAt`; the order is **CRD, then the agent, then `optIn.enabled`** |
| each opted-in Application's parent | the entry in [What the parent must say](#what-the-parent-must-say) |
| the CMP sidecar | as for 10b (the plugin, its credential and egress); the opt-in does not change it |

**What a plain install must also have in place** (an installer that does not set these up for you meets these first): every namespace in `protectedNamespaces`
exists before the agent chart syncs (the chart creates a `Role` and `RoleBinding` in each, and the agent writes a namespaced `ClearanceGrant`
into it); the core's and clearance-api's `NetworkPolicy` admit the agent and, for the plugin, the repo-server (`networkPolicy.core.from`,
`networkPolicy.api.from`); the core knows both callers (`providers` for the agent with its `principals`, `protection` and `kinds`,
`verifiers` for the repo-server's service account, `feedReaders` for the agent); the agent's `environment` is set (the chart default is
`prod`, which is what an unlabelled protected namespace is cleared as, wrong on a cluster that is not production); and a source the plugin
renders, other than the Application's own repository at the carrier's revision (rendered from the checkout Argo CD hands the
plugin, so it may be private), is reachable without a credential, from a repository listed in the sidecar's `CLEARANCE_CHART_REPOS`
or the Application's own first git source.

The agent's flags (each also an environment variable): `--optin` (`CLEARANCE_OPTIN`), `--optin-plugin-name`, `--optin-deny`,
`--optin-namespaces` (the chart's `protectedNamespaces`), `--optin-interval` (30 s), `--optin-report-every` (5 min),
`--optin-max-grant-bytes` (1,500,000).

**The CRD check.** An API server prunes a field its schema lacks, so an older CRD silently loses `app` (every key would look unowned: contested
keys are left out for both Applications, the rightful owner included) and `expiresAt`, and the stored spec would never equal the desired one
(an update every pass). So the agent reads the CRD's schema at its first opt-in pass (`objects.app`, `objects.expiresAt`, `carried.app`),
and again when a held merged grant looks pruned (objects with no owner), and again every five minutes while it is not satisfied. If a field is
missing, or the CRD cannot be read, **the opt-in does not run at all**: no Application is switched, no pair reported, no merged grant written
or labelled; per-change grants go on as before. The agent logs an error and posts one `deploy.exception` naming the missing fields, and
posts nothing more until the CRD is fixed (`TestAnOlderCRDStopsTheOptInAndIsReportedOnce`, `TestAMergedGrantThatLooksPruned…`). The chart gives
the agent `get` on that one CRD for it.

**A failing schema read does not tear anything down.** A schema that is read and lacks fields is an answer (the opt-in is off, the CRD is read again in
five minutes). A read that fails (forbidden, a timeout, the API briefly down) is not: the opt-in keeps running on the last good answer of this
process, or, with none yet, stays off and the read is retried at the ordinary pass interval with a backoff up to five minutes. While the opt-in is
off, **a namespace that holds a `clearance-merged` grant is left exactly as it is**: no grant of it is deleted or deactivated, no per-change grant is
written for it, no label changes, and the Applications stay on the plugin; the held merged grant still loses what the feed no longer lists and what has
expired, and gains nothing (`TestAFailedSchemaReadKeepsTheHeldMergedGrant…`: forbidden, timing out, fields missing, an agent restart, zero other
writes, recovery). The exception for a failing check is posted only once it has failed continuously for five minutes, and at most once per 24 hours for
the same condition; it names the CRD from the configured group.

**What persists across an agent restart** (the state ConfigMap, `state.json`, beside the feed's epoch and seq): the time of each
Application write in the last ten minutes (the write bound); the merged-grant problems being reported and since when; the pairs the core
last took and the number of the last report. Everything else is read again from the cluster: the incumbents are in the merged grants, the
label marker is on the namespace, the original sources are in the Application. In memory only, and so lost: the failed-write backoff, the
discovery answer, the "warned once" log lines, and which opt-outs the core was told about (a restart tells it once more).

#### Who can set the annotation

Anyone who can edit the Application can opt it in **or out**. The annotation is the opt-in, so it is as trusted as the Application:
keep Application edits in git (the annotation then lives in the parent's manifest, so a hand edit is a drift Argo CD reports, and
a change to it is a reviewed pull request) and in Argo CD's project and RBAC rules. Two things bound what an opt-out costs:

- **it is reported, and recorded, before it takes effect.** The agent leaves the pair out of its next report (the reason names the
  Application) and does not touch the label or the Application until the core has taken that report. The core records it as a
  `protection.report`, naming the pair removed. If the core cannot be reached the Application stays on the plugin and the namespace
  stays labelled: protection is never dropped because a report could not be sent;
- **it cannot take away what the core lists.** A pair whose environment `CLEARANCE_PROTECTED_ENVIRONMENTS` names (or any pair when
  the list is empty) stays protected at the core whatever the agent reports, and the core says so in the record and its answer
  (`static_removed`); the agent logs it. The Application itself is still put back: **an opt-out of a statically listed pair is
  recorded, not refused.** Refusing it would trap an Application on the plugin with no way for its owners to repair it, and the
  agent cannot know the core's list. What an opt-out costs there is what the Application had before it opted in: no stamped
  objects and no namespace label. A delay (a grace period before the label comes off) was considered and is not built: nothing
  reads a record in that time. If a statically listed environment must keep its label, an operator labels the namespace
  (a label without the agent's marker is never removed by the agent).

An Application the deny list names is never switched, and one that was switched is put back, the same way an opt-out is (reported
first). A denied Application that is annotated is not a protected pair.

#### The gate rule (W-42)

The annotation is the tenant's: anyone who can edit the Application can remove it. **The gate rule is the platform's.** It selects
Applications by properties every Application already has, and an Application it selects is gated as if it carried the annotation.
Removing the annotation does not release it. With no rule (the default) nothing here applies and the agent behaves exactly as before.

**Where it lives.** One YAML file, `--gate-rule-file` (`CLEARANCE_GATE_RULE_FILE`; empty: no rule). The agent chart renders it from the
`gateRule` value into the ConfigMap `<fullname>-gate-rule` (key `rule.yaml`), mounts it read-only, and adds a checksum annotation to the
pod template so a change rolls the pod; the agent also re-reads the file every pass. A platform team changes it with a values change,
reviewed as a pull request like any other. The rule needs the opt-in: the chart fails to render `gateRule` without `optIn.enabled`, and
the agent refuses to start with `--gate-rule-file` and no `--optin`. With `gateRule` unset the chart renders byte for byte as before.

```yaml
gateRule:
  version: 1
  select:                         # empty or absent: the rule gates nothing
    - name: tenants-prod          # required, a DNS label; it appears in records and in the status
      projects: [tenants]         # globs on spec.project
      namespaces: ["app-*-prod"]  # globs on spec.destination.namespace
      labels: {tier: prod}        # exact key=value on the Application's labels
    - name: platform
      projects: [platform]        # a project-only entry gates the project in every environment
  exempt:
    - application: argocd/web-prod   # glob on <namespace>/<name>
      reason: "a migration to the new chart"
      expires: "2026-12-19"          # a date (00:00 UTC) or an RFC 3339 time
      ref: PR-123                    # optional: a ticket or pull request
```

**Matching.** Inside one `select` entry the keys present are ANDed; inside one key the values are ORed (`*` and `?` globs, the deny
list's matcher), except `labels`, where every listed label must match exactly; across entries, any entry is enough. An entry with none
of the three keys is refused (it would match everything): to gate every Application the agent can see, write `projects: ["*"]` on
purpose. The rule never widens what the agent may touch. An Application outside `argocd.projects` is not seen at all (the rule is not
evaluated for it). A selected Application whose destination namespace is not in `protectedNamespaces` is `blocked` in the status,
with the reason, and still reported to the core as a protected pair, exactly as a blocked annotated one.

**Precedence**, first that applies wins: the deny list (never gated); an exemption the core has accepted (lifts the rule only); the
rule; the annotation. So an exempt Application that carries the annotation stays gated, and a tenant can add to the rule but never
subtract from it. The agent never writes the annotation for a ruled Application; it evaluates the rule every pass. No Application
field, label or annotation creates an exemption (`clearance.hangar.io/exempt` is not read).

**Releases are bounded.** Narrowing the rule can release many Applications at once, so rule-caused releases (narrowing, or an
exemption) are limited to `--gate-release-max` (`gateRuleOptions.releaseMax`, default 3) per hour, counted in the agent's state so a
restart does not reset it; the rest stay gated and their status says `held: ... release bound`. A release first takes a
reservation, saved in the state before anything is written (one that cannot be saved is not taken, and the Application stays
gated); the reservation counts until the release completes, however long that takes, and the completed release counts for the
hour from when it completed. A release abandoned (the Application is gated again) gives its reservation back. A release follows the normal removal
order: report the removal (reason `<app> the rule no longer matches (<app>/<env>)`, or the exemption), unlabel, restore the source,
remove the grant, and nothing is released while the core has not taken the report.

**A bad or unreadable rule file** keeps the last good rule; nothing is released for it, and one exception is posted a day. The agent
keeps a copy of the last good rule (and its digest) in its state ConfigMap, so a restart with a bad file uses that copy. With neither
it is **not ready**: the opt-in loop and the merged-grant step change nothing (nothing new gated, nothing released, no label or grant
removed) until a good file appears, which is picked up without a restart. The agent has no readiness endpoint; the state ConfigMap's
`gate/rule` status and the exception say so.

**Exemptions.** An `exempt` entry lifts the rule from the Applications its glob names until `expires`. `reason` is 10 to 500
characters; `expires` is at most `--gate-exempt-max` (default 90 days, never more than the core's 90) away; an invalid entry is
ignored on its own (the Application stays gated) and reported. There is no approver field: who added it is the pull request.

- **The core decides every one.** The agent posts a `gate-exemption` record with state `requested` naming the Application's app and
  environment, and honours the exemption only once the core has taken it ([Gate exemptions: the core's decision](#gate-exemptions-the-cores-decision)).
  The core refuses one whose environment `CLEARANCE_PROTECTED_ENVIRONMENTS` protects (`refused: static`; an empty list protects
  everything); the Application then stays gated and its status shows `exemption refused: static`. A core too old to know the kind
  refuses the record (400): every exemption is ignored and one exception says so.
- **The answer is keyed** to the Application, its app and environment pair, the entry as written and the rule file's digest; any change
  asks again before anything is honoured. An honoured exemption is asked again every `--gate-exemption-recheck` (5 minutes), each ask
  with a deadline (`--gate-exemption-recheck-timeout`, 30 s). A refusal revokes it; an unanswered or late ask drops it at once (no
  retention). Either way the Application is gated again at once.
- **Records.** `requested` at each ask (one record a day per key: the core de-duplicates on `source.event_id` after deciding), `active`
  once a day while honoured, `expiring` once, seven days before `expires`, and `expired` when it lapses (`why: lapsed`), is revoked
  (`revoked`) or withdrawn from the file (`withdrawn`); an expired entry left in the file is reported once a day as `stale`. A refusal is
  recorded as `refused`. The removal report that releases an exempt Application names its pair in `exempted`. A record the core cannot be reached
  for (the end of an exemption dropped because the core was down, say) is queued in the state and delivered when it is back,
  with its `source.event_id`, so a retry is the same record. The end of an exemption is kept even when its entry has left
  the file or its Application was deleted. A throttled post (429) or a server error is kept and retried
  like an unreachable core; any other refusal is final. The queue lives in the state ConfigMap, so it is bounded: at most
  500 records and 256 KiB, and no record is queued that would take the serialized state past 768 KiB. Past that, a repeating record (`requested`, `active`, `expiring`, a stale entry's daily
  `expired`) is dropped and logged, and an end or a refusal is **counted**, with its Application (the first 50), and posted
  as one exception, `gate exemption records lost`, once the queue has drained (it names as many of those
  Applications as its 1,000-byte detail holds, and how many more). The gate never waits on the queue: an
  exemption is dropped, and its Application gated again, before its end is queued. If the state cannot be written either,
  a record queued then is lost at a restart, and the log says it was not posted. An end names the rule digest its
  acceptance was for, not the one in force when it ended. A removal report whose answer was lost is sent again with the
  same number and set; the core takes it as the report it already holds: it records nothing more unless the report carries a
  reason, which is recorded (the core does not keep the last reason, so it cannot tell a retry's from a new explanation,
  and recording one twice beats losing one). If
  the set changed before the retry (another exemption, say), the rebuilt report reuses the held number with another set:
  the core answers 409 (its number check runs before the exempted pairs are checked), and the agent reads the core's held
  number **and set** again and builds the next report against them, so its state matches what the core committed (unless
  `CLEARANCE_PROTECTED_ENVIRONMENTS` changed meanwhile to protect an exempted pair: the retry is then refused 409, and the
  Application stays gated). Release reservations are taken and settled by the opt-in loop alone, the one that releases; the
  grant loop only reads them, so a classification made with an older rule cannot cancel one.
- **Gating again does not wait for the core.** A first gating waits for the core to take the pair (as for the annotation). An
  Application an exemption released (the state remembers which) that the rule gates again, because the exemption lapsed or its acceptance
  was revoked or dropped, is switched at once, without that wait: the core being down is exactly when an acceptance is dropped. That the exemption
  released it is saved in the state before its source is put back; if it cannot be saved, it is not put back. Its pair
  is in every report the agent sends from then on, so it reaches the core when the core is back. The switch is what gates it at once (the
  plugin renders nothing the core has not cleared); its merged grant and the namespace label still follow the signed feed, as always.

**ApplicationSet-made Applications.** The rule needs no annotation on the Application, so an ApplicationSet that resets annotations
cannot remove the platform's requirement. The agent's own `clearance.hangar.io/switched` marker is still an annotation it would wipe:
for a ruled Application owned by an ApplicationSet the parent check also asks for `spec.preservedFields.annotations` to include
`clearance.hangar.io/switched`, and the Application is `blocked` until it does. A ruled Application whose marker was wiped anyway (on the
plugin with the agent's parameter, no annotation) is left alone, as any foreign plugin Application, and reported as a `drift`
exception once a day.

**Who can change it.** Whoever can merge a values change to the agent chart. With `gateRule` set, the agent's state Role keeps `get` and
`patch` on its own state ConfigMap only (`resourceNames`), so the agent cannot write the rule's ConfigMap. Tenants have no write path to
the agent's namespace unless their Argo CD projects give them one.

The agent's flags: `--gate-rule-file`, `--gate-exempt-max` (2160h), `--gate-release-max` (3), `--gate-exemption-recheck` (5m),
`--gate-exemption-recheck-timeout` (30s). Every one has a safe default; the rule itself is off until a file is named. The chart's values:
`gateRule` (empty) and `gateRuleOptions` {exemptMax, releaseMax, exemptionRecheck, exemptionRecheckTimeout}.

#### What the agent writes to an Application

One JSON patch, guarded by a test of the `resourceVersion` it read: `spec.source` (or `spec.sources`) and the annotation
`clearance.hangar.io/switched`. Nothing else. A stale version fails the patch (a conflict) and the next pass starts from what is
there.

The switched Application keeps its shape: a `source` becomes a `source`, `sources` becomes a one-element `sources`. The source is

```yaml
repoURL: <the first git source's repoURL>
targetRevision: <its targetRevision>
path: <its path>
plugin:
  name: clearance
  parameters:
    - {name: sources, string: '<the original spec.source(s) as a JSON array, unchanged>'}
    - {name: app, string: <the label `labels.app` names, else the Application's name>}
    - {name: env, string: <the label `labels.env` names, else the agent's environment>}
    - {name: cluster, string: <the agent's cluster>}
    - {name: clusterScopedKinds, string: '!Cluster,Composition'}   # only when the cluster's discovery differs from the plugin's rules
```

The first git source carries the plugin because Argo CD hands the sidecar a checkout of the plugin source and keys its manifest
cache on that source's revision. A chart from an HTTP or OCI repository cannot carry it: an Application whose every source is one
is **not switched** (status `blocked`). `clusterScopedKinds` is the 10b audit made live: the agent reads the cluster's discovery
(`/api`, `/apis`; a kind served with two scopes is left out) every ten minutes and passes the kinds the plugin's built-in rules
(`internal/argosrc`) scope wrongly; nothing is switched until discovery has been read once, and a later failure keeps the last answer. **A change in the cluster's discovered
cluster-scoped kinds (a new CRD) changes the `clusterScopedKinds` parameter of every switched Application: the agent rewrites each (one
patch each), and Argo CD re-renders each.**

**A 422 on the patch.** The write is a JSON patch guarded by a `test` of the resourceVersion. kube-apiserver answers a failed `test`, and an
op on a path that is gone, with the same 422 (`reason: Invalid`, `message: "the server rejected our request due to an error in our request"`,
no `details`: measured against kube-apiserver 1.36.2 with envtest, `providers/argocd/crd`'s harness): the agent reads that as "the object
changed since it was read" and starts again from a fresh read. Any other 422 (a schema or validation refusal names its `causes`) is reported
as invalid and not retried as a conflict. **That shape was measured on one Kubernetes version (1.36.2).** On a version that words a failed patch
differently, a failed `test` is classified as invalid: it is not retried in a loop (the write bound of three per ten minutes applies to attempts, failed or
not) and the status says the write failed; the next pass reads the Application afresh, so the cost is a slower switch, not a fight.

**Restoring.** The original sources are in the `sources` parameter, and the original shape is in the switched annotation, so
an Application is put back with no other memory: `source` back to the original object, `sources` removed (or the reverse), the
annotation removed, in one patch. The test compares the restored Application with the original object by value.

**What is never switched** (status `blocked`, the Application untouched, the reason in the state ConfigMap's `optin.json` and the
log): a source that already uses a plugin; an Application already on the plugin that the agent did not switch (see "The marker has two
halves" below); an Application outside the agent's `--projects` (never read into the opt-in at all); an Application whose
`spec.destination` is not this cluster (a `server` other than `https://kubernetes.default.svc`, a `name` other than `in-cluster`);
an Application whose destination namespace is not one the agent is configured for (`--optin-namespaces`, the chart's
`protectedNamespaces`: it could never be labelled, and its unlabel could never be done); an Application whose environment label (`labels.env`)
disagrees with its namespace's `clearance.hangar.io/environment` label; no destination namespace; an app, environment or cluster name that is not a DNS label (the plugin
requires one; the pair is left out of the report too, because the core would refuse the whole report); every source a chart from
a repository; discovery never read; a parent that would fight (below). An Application that is `blocked` is still reported as a
protected pair: protection is not withheld because the switch was (an Application whose environment is ambiguous cannot name a pair
and is left out of the report).

**The environment an Application is cleared under.** The Application's own environment label (`labels.env`) cannot choose it: whoever can label an
Application could pick a laxer environment, and its tree would be cleared under that policy and merged into a namespace the operator thinks
is prod. For an opted-in Application the environment is its **configured destination namespace's** `clearance.hangar.io/environment` label,
and when that namespace has none, **the agent's `--environment`** (the chart's `environment`). An Application whose own label differs from that is
**blocked and reported** (`TestAnUnlabelledNamespaceIsTheAgentsEnvironment…`); one with no label, or the same, uses it. **Operators should label the
namespaces they protect** with `clearance.hangar.io/environment`; an unlabelled one is the agent's default environment. If the namespace's labels
cannot be read (not "not found": a namespace Argo CD has not created yet has none) the environment is **unknown**, never the default: that
Application is skipped for the pass (no parameter rewritten, no pair removed, no opt-out acted on), and **only its namespace** is left as it is in
the grant pass; every other namespace's grant is reconciled in the same pass (`TestAnUnreadableNamespaceHoldsOnlyItself`). Nothing changes
with the opt-in off: outcomes still read the Application's own label.

**An opt-out that cannot be undone changes nothing.** Before an opt-out unlabels a namespace or the pair is reported removed, the agent checks
that the original sources in the plugin's `sources` parameter are present and well formed in the shape the marker names. If not, the
Application stays on the plugin, **stays a protected pair and stays labelled**, the status says it is blocked, and one exception is posted
(`TestAnOptOutWhoseOriginalCannotBeReadBack…`).

**Leaving the agent's projects is an opt-out.** An Application the agent switched that is no longer in `--projects` is still visible in the Argo CD
namespace: it is put back first, then the pair, label and grant follow, with the reason "left the agent's projects". One that was never
switched is not read at all.

**The marker has two halves.** The annotation `clearance.hangar.io/switched` can be written by anyone who can annotate; the plugin
source's own `switched` parameter can only be written by editing the spec. The agent treats an Application as its own, and restores it,
only when both are present and agree (`source` or `sources`). An Application on the plugin without both (set up by hand, by the
chart-mode parameters of G-ARGO-4, or with a forged annotation) is **left alone** and said so once in the status; otherwise an annotate-only
user could take a hand-made plugin Application off the plugin.

#### What the parent must say

An Application created by an app-of-apps, or by an ApplicationSet, is reset to what git says. Argo CD reads that as drift and,
with self-heal, puts the original back; the agent would switch it again, and so on. The card's answer is an `ignoreDifferences`
entry, and it has to be on **the parent**:

```yaml
# the parent Application (the app-of-apps)
spec:
  syncPolicy:
    syncOptions: [RespectIgnoreDifferences=true]
  ignoreDifferences:
    - group: argoproj.io
      kind: Application
      jsonPointers: [/spec/source, /spec/sources]     # optionally with `name:` for one child
---
# or, when an ApplicationSet creates the Application
spec:
  ignoreApplicationDifferences:
    - jsonPointers: [/spec/source, /spec/sources]
  preservedFields:
    annotations: [clearance.hangar.io/switched]
  template:
    metadata:
      annotations:
        clearance.hangar.io/protect: "true"     # the opt-in itself lives in the template, not on the generated Application
```

`RespectIgnoreDifferences=true` matters: `ignoreDifferences` alone only hides the difference from the comparison, and any sync of
the parent would still write the original over the switched source. The annotation `clearance.hangar.io/switched` is not in git, so
Argo CD leaves it alone; the `clearance.hangar.io/protect` annotation, if it is in git, is not ignored and stays what git says.

**An ApplicationSet needs one more entry, and its annotations are not the app-of-apps's.** An app-of-apps leaves an annotation that
is not in git alone. An ApplicationSet does not: its controller sets a generated Application's annotations to the template's
(plus the ones it preserves: refresh, hydrate and notification state), so an annotation added to the generated Application by hand
or by the agent is removed on the next reconcile (Argo CD v3.5.0, `applicationset_controller.go`: `found.Annotations =
generatedApp.Annotations`; the controller reconciles again whenever one of its Applications changes). Two consequences:

- the opt-in annotation (`clearance.hangar.io/protect`) must be in the template (as above). One added to the generated Application
  with `kubectl annotate` is dropped at once, and the opt-in with it;
- the agent's own marker (`clearance.hangar.io/switched`) must be listed under `spec.preservedFields.annotations`. Without it the
  controller removes the marker after the agent writes it; the agent then sees an Application on the plugin whose marker has only
  one half (see "The marker has two halves"), calls it its own no longer, and **leaves it on the plugin** (it cannot restore it, and
  an opt-out has nothing to put back): the checks on the parent below do not look for this entry. (Read from the code of both Argo CD and
the agent; **Unverified** on a live cluster until the opt-in is first run.)

`ignoreApplicationDifferences` also stays in force after the opt-out: the restored source is what the plugin's `sources` parameter
held (the snapshot the agent took when it switched the Application, or the last parent-source value it followed; see "A switched
Application follows its parent" below), and a later change to the template's source is not applied to the live Application until the Application
is deleted and generated again (or the entry is removed). Deleting the Application also deletes its managed workloads, because the generated
Application carries the resources finalizer unless the ApplicationSet sets `syncPolicy.preserveResourcesOnDeletion: true`: prefer removing the
entry. Scope the entry with `name:` to the Applications that opt in.

**This check is a guard against fighting the app-of-apps, not a security boundary.** The tracking annotation and the instance label are
written by whoever created the child, so a child can name a parent of its own making. The check prefers an owner reference to the labels,
and refuses a parent that is itself tracked by the child (a cycle), but anyone who can create an Application can still build a parent that
passes it. What protects a namespace is the grant and admission, not this check.

**The agent does not edit the parent.** An app-of-apps is itself owned by git, so a live edit would be reverted by the Application
above it or would start the fight the entry exists to prevent, and giving the agent `patch` on every Application and
ApplicationSet it must not touch widens its RBAC for nothing. It does the check instead: before it first writes an Application it
finds the owner (an `ApplicationSet` owner reference; else the Application named by Argo CD's tracking annotation or the
`app.kubernetes.io/instance` label) and reads it. If the entry is missing (the pointers, the `RespectIgnoreDifferences=true` option,
the owner not readable, or an owner in another namespace) the Application is **not switched**, and the state ConfigMap's status for
it names the owner and what is missing, e.g. `blocked: the parent Application root has no spec.ignoreDifferences entry for group
argoproj.io, kind Application, jsonPointers /spec/source and /spec/sources: it would put the original back`. The operator adds
the entry above to the parent's source in git; the next pass switches the Application.

**What the entry costs.** While an Application is opted in, an edit to its `spec.source` in the parent's git
(a chart version bump, say) is ignored: the live Application keeps the sources it was switched with and the parent shows `Synced`.
**The fix is the parent-source annotation** (next section): a parent that sets it on each child has its source changes followed.
The manual procedure below is for a parent that does not set it. To change them, the parent's ignore entry has to be out of the way while the new source is written, because the entry stays in force
after an opt-out and the restored source is only the snapshot taken at the switch. Under an **app-of-apps** (turn off automated sync on the child, in the parent's git, and wait until the live child shows it
off before step (1); if the parent ignores `/spec` or `/spec/syncPolicy` the git change cannot reach the child: first replace an
entry with no `name:` by entries scoped by `name:` to each child (as below), then narrow only this child's entry to
`/spec/source` and `/spec/sources`, so no sibling's sync policy changes; restore it only once the child is on the plugin again, not when step (6) adds the annotation, since the
agent switches on a later pass: step (4) writes the new source and an automated sync would deploy it before the switch): (1) remove the annotation and
wait until the original is put back; (2) remove the parent's `ignoreDifferences` entry for `/spec/source` and `/spec/sources`; (3) edit the
child's source in the parent's git; (4) sync the parent and wait until the child shows the new source; (5) restore the entry; (6) annotate
again (the agent refuses to switch while the entry is missing). Under an **ApplicationSet** (turn off automated sync on that child for the whole procedure, through the template, for
example a per-child generator value its `syncPolicy` reads: a hand edit of the child's `spec.syncPolicy` is reverted by the
controller on its next reconcile. Wait until the live child shows automated sync off before step (1), and restore it only once
the child is on the plugin again (the agent switches on a pass after the annotation returns). While the child's ignore entry is out of the way the controller writes whatever source the
template holds, which may be an intermediate one, and an automated sync would deploy it): (1) remove the opt-in annotation from the
changed child only and wait until its original is put back. The annotation in a shared template opts in every child, so removing it
there opts them all out: make it per child first with a template condition on a generator field (do not split the
ApplicationSet to get there: deleting the original deletes its generated Applications, and with the default resources
finalizer their workloads too) and
remove it only for the child being changed; (2) remove the `ignoreApplicationDifferences` entry and wait for the controller to write the
template's source; (3) edit the source for that child only (a per-child generator value the template reads, not the
literal template source, which every child and every new child would take) and wait until the edited source is on the generated Application; (4) put the entry back and
add the annotation again. Without that order a new opt-in switches the old snapshot, and the parent can still show `Synced`. Without the annotation the agent does not
adopt the new sources: it has no way to read the parent's rendered manifest. **If the entry has no `name:` it covers every child of the parent**:
before step (2) replace it with entries scoped by `name:` to each child that stays opted in, keep those through the sync, and only the changed
child's entry is out of the way; otherwise the sync writes the original source over every other switched child.

#### A switched Application follows its parent: the parent-source annotation (CF-19)

The agent cannot work out what a parent would render (an ApplicationSet template holds generator placeholders only Argo CD
fills in), so the parent says it. It sets one more annotation on each child, **`clearance.hangar.io/parent-source`**, whose value
is the child's intended sources: a JSON array of Argo CD source objects, the same format as the plugin's `sources` parameter.
With a product domain `D` set ([product-domain.md](product-domain.md)) the name is `D/parent-source`; the agent reads both,
the primary prefix first. The annotation is not ignored and not preserved, so Argo CD keeps it current on every change of the
parent, while `/spec/source` and `/spec/sources` stay ignored.

What the agent does with it, on each pass, for an Application that asks to be protected:

- **Switched, with a parent** (the owner the parent check reads: an ApplicationSet owner reference, else the Application named
  by Argo CD's tracking): if the value differs from the plugin's `sources` parameter (compared as JSON), the agent builds the
  plugin source from it and writes it through the usual path: the parent check, the write bound, one update of the Application.
  The `switched` marker keeps its shape. The log says `Application source followed from its parent` with the Application; the
  status stays `switched`. The new sources render through the plugin and are gated like any change: the plugin registers the
  new tree, and nothing new is admitted until it is cleared. The same value: nothing is written.
- **Not switched yet**, or **no parent**: the annotation is not read. The status says so (`switched (the parent-source
  annotation is ...)`), and nothing is written for it. An Application that is not switched yet is switched from its own spec,
  which is what the parent wrote; on a later pass it follows the annotation like any switched Application.
- **Refused**, keeping the current sources, with the status `blocked: the parent-source annotation is refused, ...` and one
  warning: a value that is not a JSON array of one or more objects, over 64 KiB, with a source that uses a plugin, with no git
  source to carry the plugin (every source a chart from an HTTP or OCI repository), or with more than one source for an
  Application switched from `spec.source` (its restore puts back exactly one).

**Who can set it.** Anyone who can annotate the Application can change what it renders through this annotation, as anyone who
can edit its spec can change its source ("Who can set the annotation" above applies). It does not open the gate: the new
sources render through the plugin, the plugin registers what they render, and admission refuses it until a clearance of that
change is in the grant. Under an ApplicationSet a hand edit is put back by the controller on its next reconcile; under an
app-of-apps it is drift that a sync of the parent reverts.

The opt-out is unchanged: it puts back what the `sources` parameter holds, which after a follow is the parent's current
sources. A parent that sets the annotation needs nothing else from the procedure above.

**An ApplicationSet.** Keep the source once, in a generator value, and write both the source and the annotation from it in
`templatePatch` (`goTemplate`, Argo CD 2.10 or later; `toJson` and `list` are the template's own functions):

<!-- parent-source example: applicationset -->
```yaml
apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata:
  name: tenants
  namespace: argocd
spec:
  goTemplate: true
  goTemplateOptions: ["missingkey=error"]
  generators:
    - list:
        elements:
          - name: web
            source:
              repoURL: https://git.example.test/org/gitops.git
              path: charts/web
              targetRevision: 2.0.0
              helm:
                parameters:
                  - name: image.tag
                    value: "9.9.9"
  ignoreApplicationDifferences:
    - jsonPointers: [/spec/source, /spec/sources]
  preservedFields:
    annotations: [clearance.hangar.io/switched]   # not parent-source: a preserved annotation is never updated
  template:
    metadata:
      name: '{{ .name }}-prod'
      annotations:
        clearance.hangar.io/protect: "true"
    spec:
      project: tenants
      destination:
        server: https://kubernetes.default.svc
        namespace: 'app-{{ .name }}-prod'
  templatePatch: |
    metadata:
      annotations:
        clearance.hangar.io/parent-source: {{ list .source | toJson | quote }}
    spec:
      source: {{ toJson .source }}
```

A new chart version is a change to `targetRevision` in the element: the controller writes the new annotation (the source it
also writes is ignored), and the agent follows it on its next pass.

**An app-of-apps.** The child's manifest in the parent's git carries the same sources twice, in `spec.source` (what the child
is created with) and in the annotation; change both together:

<!-- parent-source example: app-of-apps -->
```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: web-prod
  namespace: argocd
  annotations:
    clearance.hangar.io/protect: "true"
    clearance.hangar.io/parent-source: >-
      [{"repoURL":"https://git.example.test/org/gitops.git","path":"charts/web","targetRevision":"2.0.0"}]
spec:
  project: tenants
  source:
    repoURL: https://git.example.test/org/gitops.git
    path: charts/web
    targetRevision: 2.0.0
  destination:
    server: https://kubernetes.default.svc
    namespace: app-web-prod
```

The parent's `ignoreDifferences` entry and `RespectIgnoreDifferences=true` stay as in "What the parent must say": they cover
only `/spec/source` and `/spec/sources`, so a sync of the parent writes the annotation. An entry that ignores `/metadata` or
the annotations, or an ApplicationSet that preserves `parent-source`, freezes the annotation, and the child no longer
follows. `TestParentSourceDocExamples` reads both examples and checks them with the agent's own parser.

#### The merged grant

For each namespace a switched Application targets, `clearance-merged` is built from the signed feed the agent has already verified:

- for each switched Application (it asks, carries the marker and is on the plugin), the objects of **its newest live clearance**
  (the change the core cleared for its app and environment on this cluster) **that are in the Application's own destination
  namespace**, keyed `<group>/<kind>/<name>`, each with its rendered hash. An object a clearance lists in another namespace is not
  granted by this Application, so an Application gets objects into a namespace only through its own destination;
- its older live clearances ride along as `carried` trees, as for per-change grants (only objects whose hash differs, newest first, at
  most 16), minus any object another Application claims in its newest clearance;
- nothing from a clearance of an Application that does not ask, is not switched, is in another environment, or is not in the feed.

`expiresAt` is the latest expiry of the clearances in it; the agent rebuilds the grant every pass. `subject.tree` is the sha256 of the included
`<Application>|<change>|<tree>` lines (the CRD wants 64 digits); `clearance.id` is `merged`, `tier` the highest of the included. Each object
names its owner in `app` (display; admission does not read it).

**The rule: while the feed is readable, a merged grant never holds an object or a carried tree that is not in the verified feed.** Whenever a held grant is
kept (a conflict, a size refusal, nothing to merge) it is kept **intersected with what is live**: an object stays only if a clearance in
the feed lists it at that hash in the namespace, a carried tree only if its change is in the feed, and then only the objects that change
lists. A clearance the core revoked, or whose change went to `exception`, leaves the feed, and so leaves the grant on the
next pass (`TestARevokedSoleClearance…`, `TestAChangeThatLeavesTheFeedForAnyReason…`, `TestARevokeDuringAConflict…`,
`TestARevokeDuringASizeRefusal…`; the fake cluster fails any test in which an active merged grant holds a hash the published feed does not
list). When nothing is left after a **revoke with the feed readable**, **the grant is written empty, active and valid** (it admits nothing) **and the namespace keeps its label**:
unlabelling would open the namespace, and a stale grant would admit a revoked hash. The label comes off only through the opt-out.
**Expiry ends differently:** when every clearance in a protected namespace has *expired*, the grant's own expiry (the latest of its
objects') passes, the agent marks the merged grant **inactive and invalid**, the namespace stays labelled, and the admission policy refuses
every write there until a new clearance arrives. Both states refuse everything; they are two states, not one. The
exception scan then reports an object still running at the revoked hash as out-of-band. This is stricter than the per-change path
(which removes the grant and, in a labelled namespace, leaves the same effect: nothing admitted).

"Live" means the same thing here as in the merge: a clearance **of the Application that owns the object** (`app`), for that Application's
environment and this cluster. Another Application's clearance that happens to list the same key at the same hash does not keep a revoked
object alive (`TestAnotherApplicationsClearanceDoesNotKeepARevokedObjectAlive`).

**What holds during a feed or core outage.** The agent keeps the grants as they are while it cannot read the feed, so a clearance revoked
*during* the outage is not seen until it ends: that is the same for per-change grants. What still holds without the feed is each object's
own expiry: every object in a merged grant carries `expiresAt`, the expiry of the clearance it came from (a field beside `app`; per-object
rather than per-Application entries because carried trees and the conflict rule already work per key), and `expireGrants` drops it on the
agent's clock at every pass, feed or no feed. So nothing new is admitted during an outage and each object runs out at its own expiry, not
at the longest sibling's (`TestEachObjectRunsOutAtItsOwnClearancesExpiryWhileTheFeedIsUnreadable`). **Admission cannot enforce this itself:**
Kubernetes CEL in admission has no clock, so the policy never reads `expiresAt`; the bound is the agent's pass interval
(`--grant-interval`, 30 s) and it holds only while the agent runs. If the agent is down, nothing expires (as for per-change grants),
unless the [grant-expiry webhook](#the-grant-expiry-webhook-i-44-built) enforces: it compares each object's `expiresAt` with its own clock.

- **Two Applications, one key.** The rule is: **the Application that already holds a key in the grant keeps it** (the incumbent, read
  from `app` in the held grant), at its own newest live hash, and the newcomer's claim on that key is left out. **A key that two
  Applications claim for the first time in the same pass is left out for both.** This applies whatever the hashes. **Every other key merges normally**, so a team that claims an
  object another team owns can neither freeze the namespace nor stop the owner's next deploy (`TestAConflictOnOneKey…`; the first Application
  cleared to a key owns it). The agent posts a `deploy.exception` (`out-of-band`, the existing path) naming the key and both Applications:
  **once when the conflict starts, again every 24 hours while it lasts (saying for how long), and once when it clears.** Since when,
  and when last, are in the agent's state (key `problems`), so a restart neither forgets a problem nor reports it again at once. The
  incumbent is in the grant itself, so a restart loses nothing; with no held grant (a first merge) there is no incumbent.
- **Size.** A merged grant over 1,500,000 bytes of JSON (`--optin-max-grant-bytes`; etcd refuses a request near 1.5 MiB) or over the
  CRD's 2000 `objects` is refused: the held grant stays, intersected with the feed as above, and the agent reports it the same way
  (start, every 24 hours, clear). Nothing is dropped to make it fit (leaving out `carried` would refuse the running tree's objects while
  a rollout is in progress). With no held grant the namespace keeps its per-change grants and is not labelled.
- **Per-change grants.** A namespace with a switched Application and a merged grant has the merged grant and no per-change
  grant. A namespace with no merged grant to write or hold keeps what it had, so a namespace an operator already labelled is not left
  without a grant while the first clearance is awaited.
- **After an opt-out the namespace gets its per-change grant back (I-46).** When the last Application that asked for protection in a
  namespace opts out, the label comes off, the merged grant is removed, and in the same pass the namespace's per-change grant (the
  one the feed names for its live clearance, `ch-<id>`) is written and activated, because per-change grants are written for every
  namespace the feed names, labelled or not (the grant-before-label rule above). This is intended and harmless: the admission policy's
  `namespaceSelector` matches only `clearance.hangar.io/protected: "true"`, so a grant in a namespace the agent unlabelled is never read and
  nothing there is enforced or refused. (A namespace an operator labelled keeps its label through an opt-out, as above, and stays enforced
  under this grant: the case this grant is for.) The agent expires it on its own pass after its `expiresAt`, so with the agent stopped it
  can outlast its clearance, as any grant can; it removes it when the change leaves the feed. It is what a namespace an operator labels later would need anyway. The agent never labels a
  namespace because of it; only a switched Application's merged grant does.
- **The flip to or from a merged grant activates the new grant before it deactivates the old.** For a moment both are active; the policy
  needs an object to pass *each* active grant (an intersection, not a union), so what is admitted in that moment is what both list, never
  more than either, and nothing that ran under the old grant is refused, because the merged grant lists every object of its
  Applications' clearances. Between per-change grants the existing flip (out, then in, with its gap) is unchanged. The test fake fails any
  test in which a labelled namespace that has had an active grant has none at any step.
- **What holds, exactly.** While the agent's label is on, a merged grant nothing else replaces stays (intersected with the feed). A grant
  past its `expiresAt` is marked invalid by the agent and the policy then refuses every write in a labelled namespace: that is the intended
  failure (fail closed), not a gap. What is **not** promised: that a labelled namespace has an active, valid grant at every instant (the
  per-change flip has its gap, and an expired grant refuses), only that the agent never removes the grant of, or the active label from, a
  namespace that is still labelled except by the flip above.

Every Application that writes into a namespace a protected Application targets must be protected too: once the namespace is labelled the
admission policy refuses an object no grant lists, whoever's Application it is.

#### Order of operations

| | Order | State after each step |
| --- | --- | --- |
| **add** | report the pair; switch the Application; the plugin registers the tree and it is cleared; the signed feed lists it; the merged grant is written (not active) and marked valid; it is made active; **then** the namespace is labelled | before the label nothing is enforced, as before; the label is written only when the grant is read back active, valid and unexpired, never from an uncleared tree |
| **remove** | report the removal (the core records it); **label off**; the Application put back; the merged grant removed | the grant is never removed from a namespace that is still labelled; a label an operator put is not touched |

A namespace the agent labelled carries `clearance.hangar.io/protected-by: optin` (put in the same patch as the label); only a
namespace with that marker is unlabelled. The agent patches a namespace only when its label would change.

#### Protected pairs from the agent

`PUT /v1/protection/{cluster}` (`docs/core.md`). The agent reports the whole set every `--optin-report-every` and at once when the set
changes. The core protects a pair if `CLEARANCE_PROTECTED_ENVIRONMENTS` or the cluster's agent says so, so an install that sets
nobody's annotation behaves as before, and the variable keeps working as an additional static source.

- **who may report**: the provider's `protection` entries pair a principal with a cluster; the cluster in the path must be the
  cluster of an entry the caller matches. An agent on cluster A that sends cluster B's path gets 403, and so does another provider
  that also lists B (a cluster belongs to the first provider that lists it).
- **a report is a record**: a changed set is one `protection.report` in the evidence chain (who, the pairs added and removed,
  the reason as claimed). An unchanged one records nothing and renews the report's time, **unless it carries a reason**, which is an event:
  opting out of one of two Applications that share a pair changes no set and is still recorded, with the other Application named. Deleting
  an annotated Application is an opt-out too: the pair is left out of the next report with the reason `application deleted (<app>/<env>)`
  (the pairs the core last took are in the agent's state, so this survives a restart).
- **a flipping tenant cannot delay another team's pair**: a report that only ADDS pairs is never refused by the hourly bound and is not counted
  against it (additions have their own bound: 300 addition records per cluster per hour, 429 beyond; removals never spend it, so a legitimate addition is never refused
  because of removals, and a compromised agent cannot write 5000 additions one by one); removals, mixed reports and reasons are bounded as below. The agent sends a pure
  addition at once, debounces a report that removes (changes within one minute are coalesced), and splits a report that both adds and removes
  so the additions go first on their own. It does not switch an Application until the core has taken its pair. A report the core has refused for more than
  10 minutes is in the agent's status and one exception is posted.
- **old or replayed reports cannot replace newer ones**: each report carries a number that only goes up per cluster (kept in the agent's
  state; the same set again, the heartbeat, repeats the number). The core refuses a number not above the held one that carries another set
  (409, recorded once as `protection.refused`; the "once" is memory, so a restart records a repeated refusal once more, inside the bound
  below). After a state loss the agent starts from the core's last number (`GET /v1/protection` returns it). The core also bounds how often
  a removal or an explained report is recorded: 30 per cluster per hour (429 beyond), so a compromised agent cannot flood the ledger. A heartbeat is not a
  record. **A report must carry `seq` of 1 or more (400 otherwise)**: this route is new in this release, so there is no older client to keep. The
  refused-report memory is bounded (1000 entries, oldest forgotten). **Two agents for one cluster are not supported**: they number their reports
  independently, the one with the lower numbers gets 409s on every change, resets from the core's number and then races the other, and their
  sets overwrite each other. Run one agent per cluster (the chart runs one replica with the Recreate strategy).
- **an agent that stops reporting changes nothing**: the last set stays in force. `GET /v1/protection` (read by the agent that reports the cluster: it needs its last sequence number, and gets only its own cluster's entry and the static
  list; an admin reads all; any other provider principal gets 403) shows each cluster's
  `reported_at`, its age, and `stale` once it is over 15 minutes old. That is all staleness does; nothing is acted on it, and clearance-api
  and a portal UI do not show it yet.
- **removal is explicit**: a pair leaves only in a report that omits it. The agent never reports from an Application list that failed
  (an empty list would remove every pair), and it does not act on an opt-out until the core has taken the report.

#### What each crash leaves

The agent keeps nothing the cluster does not: a restart starts from the Applications, the namespaces' labels and the grants.

| It stops after | State left | The next pass |
| --- | --- | --- |
| the pair is reported, before the Application is patched | pair protected at the core; Application unchanged | switches it |
| the Application is patched | on the plugin, the original in its parameter; the plugin holds a tree nobody cleared, or applies one that was | the feed lists the cleared tree; grant, then label |
| the merged grant is written (not active) or marked valid | the old active grant (or none) still rules; no label | flips it active |
| the merged grant is active, before the label | grant active and valid; the namespace not labelled | labels it |
| the label is written | protected, with its grant | nothing |
| opt-out: the removal is reported, nothing else | pair gone at the core; Application on the plugin; namespace labelled (over-protected, never under) | label off, then the Application, then the grant |
| opt-out: label off, Application not yet put back | not enforced (the agent's label is off); the plugin's stamped objects are harmless without a label | puts it back; the grant is removed |
| opt-out: Application put back, grant not yet removed | not enforced (when the agent removed the label); a grant with no label | removes it (a per-change grant of a live clearance then takes its place, never read without the label) |
| a label that cannot come off | the Application is not put back and the grant is not removed | retries |
| the core cannot be reached | no removal acted on and **no new Application switched** (a pair is added at the core before its Application is switched); Applications already switched stay | reports, then switches and removes |
| the core refuses reports (429, 409) | removals wait; additions are never refused by the bound; after 10 minutes the status says so and one exception is posted | retries |
| the CRD lacks the opt-in fields | the opt-in does not run; one exception | rechecks every 5 minutes |
| an opt-out whose original cannot be restored | nothing changes: still on the plugin, protected, labelled; one exception | waits for a person |
| the Application list cannot be read | nothing is written, reported or removed; the grant loop leaves the grants as they are | reads again |
| a destination namespace's labels cannot be read | that Application skipped: no rewrite, no pair removed, no opt-out acted on; the grant pass changes nothing | reads again |
| a clearance is revoked or goes to exception (feed readable) | the next grant pass removes its objects from the merged grant; with none left the grant is **empty, active and valid** and the label stays | nothing |
| every clearance in the namespace has expired | each object goes at its own expiry; at the last one the grant is **inactive and invalid**, the label stays, every write is refused | a new clearance |
| an Application's env label disagrees with its namespace's (a relabel) | it is `blocked` and not rewritten; the pair its plugin source still carries (`PARAM_APP`, `PARAM_ENV`) stays in every report, so changes the plugin registers under it stay protected; the pair leaves once a rewrite has landed and been read back | fix the label, or the namespace's |
| the Application is deleted | its pair is left out of the next report, reason `application deleted`; the namespace is unlabelled once the core has it, then the grant goes | label off, grant removed |
| a refused unlabel of a namespace the agent is not configured for | not held against the opt-out: the Application is put back | puts it back |
| a refused unlabel of a configured namespace | the Application is not put back, the grant stays | retries |

Tests that pin these: `TestEveryCrashPointIsRepairedByTheNextPass`, `TestOptOutCrashPointsLeaveTheNamespaceProtectedOrUnenforcedNeverHalfway`,
`TestIfTheLabelCannotComeOffTheGrantStays`, `TestAnOptOutWaitsForTheCoreAndAdditionsDoNot`, and the fake cluster, which fails any test in which a
namespace the agent labelled has no active, valid grant at any step.

#### Not fighting

A pass that finds nothing to change writes nothing (`TestASecondReconcileMakesNoWrites`: no Application, namespace or ConfigMap write and no
report). A failed write backs off (1, 2, 4, 8, 16 intervals); an Application is written (attempted) at most three times in ten minutes,
however it got back to the original, **counted in the agent's state, so a restart or a crash loop does not reset it** (the worst case is
three writes per Application in any ten minutes, tested across a restart), so a parent, an ApplicationSet or a person that puts it back is met with a log line and a status
(`held: written 3 times in 10 minutes: something keeps changing it back`) rather than a loop. The loop wakes on an Application change
but waits at least five seconds between passes.

#### RBAC the opt-in adds

Only when `optIn.enabled`; the default render has none of it.

| Resource | Verbs | Why | Narrowed by |
| --- | --- | --- | --- |
| `applications.argoproj.io`, the Argo CD namespace | `patch` (added to get, list, watch) | the one JSON patch above | Kubernetes cannot restrict a patch to fields; the agent writes `spec.source`, `spec.sources` and its annotation only. No `update`, `create` or `delete` |
| `applicationsets.argoproj.io`, the Argo CD namespace | `get` | the parent check | |
| `customresourcedefinitions.apiextensions.k8s.io` | `get` | the schema check | `resourceNames`: the ClearanceGrant CRD only |
| `namespaces` | `get`, `patch` | the protected label | `resourceNames`: the chart's `protectedNamespaces` (with `scope: namespaces`, the default), so it cannot label `kube-system` or a tenant it was not told. With `scope: cluster` there is no `resourceNames`: [every namespace](#cluster-wide-scope-scope-cluster). `patch` can still change any label of those namespaces; the agent changes only its two |

**Blast radius, plainly.** Kubernetes cannot restrict a `patch` to a field, so a compromised agent can change **any field of any Application in
the Argo CD namespace** (including pointing it at another repository) and **any label or annotation of the named namespaces** (including
removing `clearance.hangar.io/protected` from them). With `scope: namespaces` it cannot touch a namespace not in `protectedNamespaces`; with `scope: cluster` it can reach every namespace ([Cluster-wide scope](#cluster-wide-scope-scope-cluster)). It cannot read a Secret, or write a
ClearanceGrant except through the grant rules the agent already had. The grant-writer admission policy still names only the agent's service
account as the writer of grants.

No Secret, no wildcard in a rule's resources or verbs (`scope: cluster` drops the namespace `resourceNames` and nothing else), no new delete. Discovery needs no rule. Observe-k8s attributes writes by `rules.grantAgentSubject` to grants only:
the agent's Application and Namespace writes are not yet a named rule there and will show as unattributed writes until one is added.

#### Left for 10d to 10h, and not done here

- 10d (several Argo CD instances: one agent reads one Argo CD namespace), 10e (load test), 10f and 10g (the platform instance's
  rollout), 10h (cluster-scoped grants: a cluster-scoped object is never in a merged grant).
- **Argo CD's manifest cache** still does not see the original sources' repositories (10b's finding): the plugin source's revision is the
  first source's, so a change in that repository re-renders, but one in a chart repository or a `$ref` repository does not until a hard
  refresh. The agent does not resolve and write commits into `sources` (that needs a credential and egress it does not hold).
- A private repository's credential and the sidecar's egress (10b's finding), unchanged.
- Applications with no destination namespace are blocked, not decided.
- clearance-api and a portal UI do not show a cluster's reported pairs or their age yet; the core route does.

#### Rules chosen where the card left a choice

1. The annotation value is exactly `true`. 2. The first git source carries the plugin; a shape is kept. 3. The agent never edits a parent;
it checks and blocks, and the check is a guard, not a boundary. 4. A blocked Application is still a protected pair (unless its environment
is ambiguous). 5. Nothing is switched until the cluster's discovery has been read once. 6. A merged grant takes the **newest** live
clearance of each Application and carries its older ones. 7. Only objects in the Application's own destination namespace are granted.
8. **A merged grant never holds anything the verified feed does not list now**; a kept grant is the held grant intersected with the feed;
when a revoke leaves nothing the grant is empty, active and valid and the label stays (when everything has expired it is inactive and invalid, the label stays). 9. **A conflict freezes nothing**: the incumbent keeps
its key at its newest hash, the newcomer's claim is left out, other keys merge; reported at the start, every 24 hours and at the end.
Overflow keeps the held grant (intersected) and is reported the same way. 10. The label is written only after the merged grant is read back
active, valid and unexpired; removed before the grant; only a namespace with the agent's marker is ever unlabelled. 11. The core's pair
protection is app and environment, added to the environment list; a report never removes what the list gives. 12. Cluster binding is
`<principal glob>=<cluster>` in the provider entry. 13. A report is a record when the set changes or it carries a reason; reports are
numbered and an old one is refused (409), at most 30 records per cluster per hour (429); a stale report is shown, never acted on.
14. An opt-out is recorded before it is acted on, and is not refused for a statically listed pair. 15. At most three writes per
Application in ten minutes, kept in the state; backoff on failure. 16. The deny list defaults to `clearance`, `clearance-*`,
`*-clearance`. 17. The environment an Application is cleared under is its namespace's label when there is one; a disagreeing Application is
blocked; an unreadable namespace is unknown, never the default. 18. The marker is two halves, the annotation and the plugin source's own
`switched` parameter. 19. Applications outside `--projects`, for another cluster, or for a namespace the agent is not configured for are
never switched; a refused unlabel of an unconfigured namespace does not hold an opt-out. 20. The flip to or from a merged grant activates the
new grant first (the overlap is an intersection).

### Wiring for the manager (workload cluster to core cluster; D29)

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
| admission (G-ARGO-2's policy) | exempt Jobs labelled `clearance.hangar.io/injected: wait` from "no stamp, refused": the injected Job is not in the tree and carries no grant entry; without the exemption the PreSync hook is refused |
| the images | `clearance-cmp` and `clearance-wait` published and pinned (a release workflow step, not in this change) |

### Checking it on the workload cluster (steps for the manager)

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
   applies the manifests: with G-ARGO-2's admission enforcing, the apply is refused for want of a grant (Warn mode:
   logged). This is the documented bypass the admission policy backstops.

## A person's resolution of an observation (O-5)

`POST /v1/observations/{seq}/resolution` on the core, for an observation record (`GET /v1/observations` lists them).
The caller is a person who is an admin (`CLEARANCE_ADMINS`), signed in, or a delegate (a portal's backend, say) naming one in
the on-behalf-of header: the same authentication and the same `person` resolution as `deny` and break-glass, so a
service, an agent or a person who is not an admin is refused (403). The body is `{state, cause?, note?}` and nothing
else (a field the route does not take is 400): `state` one of `reverted`, `ratified`, `declared-break-glass`,
`still-live`; `cause` only for `reverted`, and one of the seven (`agent-caused`, `policy-triggered`, `human-initiated`,
`automated-remediation`, `requirement-changed`, `external-dependency`, `unattributed`): the same check
(`observe.Check`) a collector's resolution gets, so no other value is stored. An unknown seq, or a seq that is not an
observation, is 404.

It writes a `resolution` record about the observation's seq, in the observation's scope, in one transaction, and answers
`{seq, about, scope, state, cause, note, by, via, ts}`. The record names the person: `principal` is the person,
`initiator` is `{sub, iss}` (`iss` is `delegate:<delegate>` when a delegate asked), `resolution.by` is the person; when the
person signed in themselves the core marks `initiator` verified, and when a delegate named them it does not. Append-only:
an edit is another record about the same seq, the newest wins when read, and the earlier ones stay in the chain
([evidence.md](evidence.md#observations-clearanceevidencev11-o-1)). Tested: `TestAPersonSetsAResolutionCauseAndTheRecordNamesThem`.

### Bulk resolution

`POST /v1/observations/resolutions` on the core resolves many at once, for a person with a long list of old exceptions to
ratify. Same caller (an admin, or a delegate naming one; anyone else is 403 `DG-RESOLUTION`), and the body is `{items:
[seq...], state, cause?, note?}`: 1 to 200 seqs (an empty list or more than 200 is 400; send larger selections as several
calls), and the single route's state, cause and note for every one. The validation is the single route's: a `state` or
`cause` outside the vocabulary, or `reverted` without a cause, refuses the whole call (400) before anything is written.

**One record per item, never one for many.** Each recorded item gets a `resolution` record of its own, exactly as the
single route would write it (about that seq, in its scope, `principal`, `initiator` and `resolution.by` naming the
person, the same `verified` rule for a delegate), so the newest-wins reading, the packet and the verifier see nothing new.
What is new is `resolution.batch` = `{id, size}` on every record of the call: the same `id` (`bulk-<hex>`), and `size`
the number of records the call wrote. They are written in one transaction (all or none).

The answer is `{batch, state, cause, note, by, via, ts, recorded: [{seq, record_seq, scope}], skipped: [{seq, reason}],
failed: [{seq, error}]}`. An item is **skipped**, not failed, when it is not an observation or a resolvable exception (the
single route's 404 reasons: a refused or monitoring-protection exception, an unknown seq) or when it is named twice. The
core does not look up each item's newest resolution (that would walk the chain inside the gate's lock): a repeated call
records again, which is harmless because the newest resolution wins; a caller that wants to skip unchanged rows (a portal UI
can) compares with the history it already read. `failed` is an
item whose record the vocabulary check refused after the call-level check passed; a store error rolls the whole call back
and is an error response. Tested: `TestBulkResolutionWritesOneRecordPerItem`.

### A gate exception is resolved the same way

The same route takes the seq of a gate `deploy.exception` (`GET /v1/exceptions` lists them): the Argo CD agent's
out-of-band report ("a hash no grant lists") has no change id, so no later clearance ever resolves it, and a report that is
false would print "none recorded" in the packet forever. Same caller (an admin, or a delegate naming one; anyone else is
403 `DG-RESOLUTION`), same body, same validation, same append-only `resolution` record naming the person, newest wins. Two
rules are specific to an exception:

- **Which kinds.** `out-of-band`, `drift`, `untraced-apply` and `digest-mismatch`: a change landed and a person can say
  what it was. `attempted-refused` (nothing landed) and `monitoring-protection` (a tier 3 operation on the controls
  themselves) are 404: a person does not wave those through, and the packet keeps showing them as they are.
- **Scope.** An exception carries no `scope`, so the resolution is written in the scope of its `destination`: the
  cluster, else the Terraform workspace as `backend/key#name` (the name the packet gives it). That is the scope
  `GET /v1/observations?scope=<cluster>&kind=resolution` lists it in. An exception that names neither is 404. A
  provider that writes a `resolution` through `POST /v1/records` about a `deploy.exception` seq is held to the same
  rule: the record's `scope` must be the exception's destination scope.

The packet's Exceptions row for that exception then shows the newest resolution (`resolution`, `cause`, `resolved_by`,
`resolution_seq`) instead of "none recorded", beside any break-glass window it was inside. Tested:
`TestAPersonResolvesAGateException`, `TestAPersonsResolutionOfAGateExceptionIsTheRowsResolution`.

For example, to ratify a false out-of-band report (seq 9723 on the prod cluster):

```
curl -sS -X POST "$CLEARANCE_CORE/v1/observations/9723/resolution" \
  -H "Authorization: Bearer $PERSON_TOKEN" -H "Content-Type: application/json" \
  -d '{"state": "ratified", "note": "false out-of-band report: the hash is listed by the grant"}'
```
