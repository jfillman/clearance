---
summary: "The deployment gate's design as reviewed: vocabulary, the four tiers, who clears, soft and hard enforcement, the record, API, screens and phases."
brief: >-
  The gate decides whether a change may land in a protected environment and records the decision as a grant. A
  change is tiered 0 to 3 from the rendered diff, as the maximum over everything it touches. Tiers 0 and 1 clear
  by policy when the checks hold; tier 2 needs one person from the owner group; tier 3 needs two people, one from
  outside the group, never the proposer. Enforcement is soft at merge, through a CI check, and hard at admission,
  through a pulled grant. The page holds the design review of 2026-10-31, the decisions taken, the phases and what
  phase 1a built. It opens with a status line checked against version 0.75.0.
audience: [author, operate]
depth: 3
component: gate
---

# The deployment gate: design and tiers


Status (checked against the code at v0.75.0): **built**, from the deployment gate's core to hard enforcement at
admission. The core (`internal/gate`) tiers a change, holds or clears it and writes the `deploy.*` records. It is fed
by the CI system's `clearance-gate-` check (advisory until a deployment makes it required) and by `clearance register`,
and answered to GitHub Actions deployments by the App's protection rule
([provenance-app.md](../provenance-app.md)). Admission is built: the Argo CD agent chart ships a native
ValidatingAdmissionPolicy (`clearance-protected-writes`, with `clearance-argocd-limits`) that admits a write to a
protected namespace only under an active grant, not the Kyverno policy the first draft below names; the grant-expiry
webhook (`internal/providers/argocd/grantexpiry`) is built and off by default. Exceptions are built: `deploy.exception`
records from the Argo CD agent, and from the AWS collector for Terraform workspaces. Outcome records are built:
`deploy.outcome` from the Argo CD agent, and `POST /v1/clearances/{id}/outcome` for a Terraform plan, after which the
core signs a `deploy.attestation`. Several live checks are still owed, and the Built sections say which. The
[Phase 2 design pass](argo-design.md#phase-2-design-pass-g-argo-1-2026-11-03) is the design record; the sections
headed Built say what exists. The design below is as reviewed on 2026-10-31.
G-TF-1 adds a second subject beside the manifest tree, a saved Terraform plan, with its
own tier table ([The terraform-plan subject](subjects.md#the-terraform-plan-subject-g-tf-1)), and defines the digest a manifest
change binds to ([The manifest-tree digest](subjects.md#the-manifest-tree-digest-built)).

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
a worked file in [`docs/examples/clearance.yaml`](../examples/clearance.yaml). It follows the gate's parser (`Policy.Tightened`):
a test holds the two to the same verdict. It states the baseline's numbers (people required, the 7-day TTL, the outage
table). Three things the parser does that
this page does not otherwise say: `tiers.2` accepts `kinds` and `fields` and ignores them (only its `paths` are applied); a
falsy `tiers`, `approvers`, `workspaces` or `workspaces.tiers` (null, `{}`, `[]`, `0`, `false`, `""`) is no block (write null or `{}`); and a role may be set to
the baseline's own number, not only above it.

| Tier | What it covers (baseline) | Cleared by |
|---|---|---|
| **0** | Docs, tests, comments, labels and annotations without effect, anything outside a runtime path | policy, at once, when the `render` check is `ok`; else it becomes tier 2 (`checks:render`) |
| **1** | An image bump on a trusted-registry image (a release file such as `release.yaml`, the Rollout's image) with CI green, provenance confirmed, at most 400 changed lines; ConfigMap data a Rollout does not mount as config of a tier-2 object | policy, at once, when every check holds; else it becomes tier 2 |
| **2** | Runtime shape: replicas, resources, Rollout strategy, `values-<env>.yaml`, NetworkPolicy, HTTPRoute, environment variables, probes | **one** person from the app's owner group, not the proposer or anyone else behind the change ([source people](people.md#the-people-behind-a-change-built)) |
| **3** | Secrets and their references (Secret, ExternalSecret, SecretStore), RBAC (Role, RoleBinding, ServiceAccount), AppProject, migrations/jobs that write data, anything in `clearance.yaml` itself | **two** people: one from the owner group, one from an outside group (named for the whole install in `gate.outsideGroups`; `clearance.yaml` cannot name one), neither the proposer |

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
held at tier 3 for two people instead, when the verifier says so ([Unvouched commits](people.md#unvouched-commits-built)).

## Who clears, and how

- **By policy**: tiers 0 and 1, when the checks hold: CI green on the PR, provenance confirmed (agent or human, per
  commit-signature verification and the agent gates; `unattested`, AI-co-authored work outside Clearance, counts as `not-agent`: a warning,
  never a tier, [provenance-app.md](../provenance-app.md#ai-co-author-trailers-agent-unattested-built)), the tree renders, admission policies pass offline. Recorded as
  `deploy.clear` with `principal: policy`.
- **By people**: the delegate model, as every person write in Clearance (decision 2026-10-31): the person clears
  from the portal, the portal's backend (Backstage, for example) calls the gateway as itself naming them, Clearance checks the person against the
  requirement (owner group, the outside group, not the proposer, not the same person twice) and records
  `deploy.clear` naming person and delegate. `Deny` is `deploy.deny` with a reason. A person may also sign in themselves
  and call the core directly (the [CLI](../cli/commands.md#writes)); either way the core checks the same rules, and a deployment can
  require a recent sign-in for tier 2 and tier 3 clears and for break-glass ([core.md](../core/tokens.md#fresh-sign-in-and-the-surface-g3-g4)). The proposer of a change (the PR's
  author, or the person whose session an agent acted in) **cannot clear it**; the UI hides Clear from them rather than
  letting the gate refuse it.
- **An owner group with no members.** When a change is held for an owner seat and the directory says the owner group
  has no members, the reason recorded with the change (`deploy.request`) ends with `owner group <ref> has no members; the
  owner seat cannot be filled (fix the owner in the catalog, or break-glass)`, and the core logs a warning with the change id
  and the group. It is a warning only: the change is registered and held exactly as before. The usual cause is an owner
  that names a group nobody is in (a bare `spec.owner` becomes `group:default/<name>`). Fix the owner (the app's
  catalog entry, or the directory file; [how an owner is chosen and changed](../directory.md#where-a-changes-owner-comes-from-and-how-it-changes)), or put people in the group; otherwise the change can only be broken-glass or left to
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
| `deploy.request` | the check registers a change, or registers a holding one again and that changes its state, its tier or who must clear it | app, env, repo, pr, commit, tree digest, objects, tier and why, provenance, requirement |
| `deploy.clear` | policy or a person clears | principal (policy or the person), via, which requirement it satisfies; `approvals` (each person's IdP `sub` and `iss`, `via`, `role`, `at`), `cleared_by`, and `token` (the clearance token's nonce) when it cleared the change (C-1) |
| `deploy.revoke` | a cleared change's token is revoked: a new head supersedes it, a later change is applied, an exception names it, or its cluster's agent says that it is not in use | the revoked token's nonce and why, such as the head that superseded it (C-1) |
| `deploy.attestation` | the core signed the change's attestation after an applied `deploy.outcome` (C-2) | `attestation` {digest (sha256 of the DSSE envelope), backend, outcome_seq, rekor_log_index, rekor_uuid, key_id}; [core.md](../core/tokens.md#change-attestations); one change's records, in order: `GET /v1/clearances/{id}/records`; the signed list and server-side verification: [clearance-api.md](../clearance-api/reference.md#change-history-and-attestations) |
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
  `image-bump`, `image:not-trusted-registry`, `metadata-only`, `release-stamp`, `non-runtime`, `lines>400`, `fields>=400`, `paths>=4000`, `checks:ci,render`,
  `provenance:agent`), then the decision: tiers 0 and 1 clear by policy, 2 and 3 hold for a `Requirement`
  (owner-group people, outside-group people), an unknown proposer is denied (`DG-PROVENANCE`; held at tier 3 when the
  verifier's reason is `unvouched-commits`, [Unvouched commits](people.md#unvouched-commits-built)). `Change`: the record,
  with `role_for()` (owner first, then outside; `DG-PROPOSER`, `DG-TWICE`, `DG-NO-OWNER`, `DG-FILLED` (naming only the part still unfilled), `DG-FORBIDDEN` ("no outside group is configured" when there is none), `DG-STATE`; since C-14 also `DG-APPROVER-AUTOMATION` and `DG-APPROVER-SAME`, [rule GATE-APPROVER-001](people.md#tier-3-approvers-are-people-c-14-built)).
- **Gateway**: `register_change` (a verifier's call; idempotent by repo, PR, head, app, environment and cluster ([the
  change id](subjects.md#the-change-id)); a holding change is re-evaluated
  with the new check results and clears by policy once they hold; a new head supersedes the heads still holding),
  `clear_change` and `deny_change` (the delegate model; the owner group is the request's, or the catalog's through
  `AppOwners`, or the owner fallback when nobody knows, or the first outside group when no fallback is set), `expire_changes` in the expiry sweep. Records in the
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
