---
summary: "What the Clearance releases 0.69.1 to 0.75.0 change for an upgrader, and what to do before and after upgrading."
brief: >-
  One section for each change in behaviour that an upgrader has to know about, from release 0.69.1 to 0.75.0, in
  release order. Among them: from 0.75.0 every install names its product domain before it upgrades. The notes from
  0.76.0 onward are on two other pages.
audience: [operate]
depth: 3
component: install
---

# Upgrading: notes for 0.69.1 to 0.75.0

Newer releases: [notes for 0.76.0 to 0.77.0](notes-0-76-to-0-77.md), then [notes for each release](notes-by-release.md).

## 0.69.1: the change id covers the app, environment and cluster

From 0.69.1 a change's id is of its repository, pull request, commit, app, environment and cluster
([gate.md](../gate/subjects.md#the-change-id)); before, it was of the repository, pull request and commit alone. No migration
runs and no stored change is rewritten:

- A change registered by an older release keeps its id, and is read, cleared and denied under it as before.
- A change an older release denied is not returned to a registration of the same request: that registration computes
  the new id and opens a new change, which starts over. It is classified again, so a denial by policy is reached
  again from the same request; a change a person denied holds and must be denied again. The old denial stays under
  its id and in the evidence chain. No lookup under the old id is made.
- A new registration of the same commit gets the new id, so it is a new change, not the stored one.
- A change cleared for its own app stays cleared: a registration without a pull request (the Argo CD plugin's) is
  matched to it by app, environment, cluster and tree, as before. A pull request's check that registers a head again
  opens a new change, classified as any new change is.
- An app that was only covered by another app's change at the same commit is held for review like any change no one
  has cleared.
- Changes still holding from before the upgrade are superseded by a new head or expire at their TTL, as today.
- A registration whose id names a stored change of another app, environment, cluster or repository (a Terraform
  plan excepted), or a decided change of another tree, is refused `DG-CHANGE-MISMATCH` (409) and changes nothing.
- A holding change registered again with another tree takes that tree, and the approvals it had are set aside: the
  new tree needs its full requirement again.
- A PreSync wait Job created before the upgrade waits on the change id it was rendered with until Argo CD renders the
  Application again. After upgrading, hard-refresh every protected Application (`argocd app get <app> --hard-refresh`,
  or Refresh, Hard Refresh in the UI) so each one registers under its own id.

## 0.71.0: an app held during the upgrade keeps its old wait Job

From 0.71.0 the Argo CD plugin names its PreSync wait Job per Application, `clearance-awaiting-approval-<10 hex>`,
instead of `clearance-awaiting-approval`. An Application that is held while you upgrade keeps the Job it already has:
the new Job is created beside it, and the old one can stay until its deadline, `CLEARANCE_WAIT_TIMEOUT` plus 5 minutes
after it started (24 hours and 5 minutes by default).

0.71.0 and 0.72.0 still recognise the old name, so the out-of-band scan does not report that Job. 0.73.0 does not.
Before you upgrade to 0.73.0, let the old wait Jobs end, then delete any that remain: Argo CD removes a wait Job that
succeeds, but a failed one stays.

```sh
kubectl get jobs --all-namespaces --field-selector metadata.name=clearance-awaiting-approval
kubectl delete job clearance-awaiting-approval --namespace <namespace>
```

## 0.73.0: more agent-definition edits wait for a person

From 0.73.0 a definition review (`POST /v1/definitions/review`) and the gate count some edits to an agent definition as
tier 2 that they used to report as tier 0, "no change in authority", or as tier 1
([clearance-api.md](../clearance-api/design.md#reviewing-a-definition-and-its-release-v0200)). The gate holds a release with such
an edit until a person clears it, where it used to clear it by policy:

- A RabbitMQ `event` trigger replaced by a different one whose fields read the same once joined as text, such as the
  binding key `k|brokerRef=b` replaced by the binding key `k` with the `brokerRef` `b`.
- A repeated trigger of a known type: adding one more, or raising the `maxPerHour` of any of them. Only the last of
  several that differ in `maxPerHour` alone used to count.
- A profile section Clearance does not read (a key the agent-definition schema does not name) added, changed or removed.
- For a section a policy bundle names in `profile_sections`, a change to any field but `apps`; and removing the section,
  emptying its `apps` list, dropping the `apps` key, or changing a missing `apps` to an empty list or back. Removing the
  last app used to be tier 1, which policy also cleared. Removing one app from a list that still names others stays
  tier 1, and adding one stays tier 3.

A person's own edit to such a section waits too, at the agent's release, until it is cleared. If your pipeline or a tool
edits such sections, expect each of those releases to wait for a person. Reordering the keys
of a section is not a change.

Nothing is stored differently and no definition is refused that was accepted before. A change already cleared stays
cleared.

## 0.73.0: Argo CD may not delete a protected namespace

From 0.73.0 the admission policy `clearance-argocd-limits` refuses the Argo CD application controller's delete of a Namespace
that carries the protected label. It is the same rule as for the label, which the controller may not remove: a namespace
deleted and created again without the label would be out of the gate. With `gate.enforce: false` the delete goes through with a
warning and an audit entry. Nobody else's delete is affected, and neither is a namespace without the label.

You are affected if an Application that Argo CD deletes with its resources, or prunes, has a protected Namespace among them.
Before you delete such an Application, a person removes the label; otherwise the Application stays stuck deleting
until someone does. If the agent labelled the namespace, opt the Application out instead, or the agent puts the label back.
The command and the order are in [gate.md](../gate.md), "Unprotecting a namespace" and "Retiring a protected namespace". An Application already being deleted during the upgrade is held to the
same rule. An installer that renders the policy itself from `providers/argocd/crd/admission.yaml` gets the rule when it takes the new file.

## 0.73.0: the old wait Job name is no longer recognised

0.73.0 no longer recognises a wait Job with the fixed name `clearance-awaiting-approval`, which releases before 0.71.0 used. One that is
still there is reported as out-of-band. Before you upgrade, look for such Jobs and delete them as described in
[0.71.0](#0710-an-app-held-during-the-upgrade-keeps-its-old-wait-job). If you upgrade from 0.70.0 or older with Applications held, go to
0.72.0 first and let the old Jobs end.

## 0.74.0: name the product domain before the next minor release

Nothing changes its names in 0.74.0. From 0.75.0 no install runs without a [product domain](../product-domain.md): set the
legacy domain by name, on 0.74.0, **before** you upgrade past it. The lines are the "existing install" row of the table in
[0.75.0](#0750-name-the-product-domain-on-every-install).

- On 0.74.0 the line changes nothing but the setting: the charts render the same objects and the programs do what they do with it
  unset. The pods it is set on restart once.
- An install that already set another domain keeps it. If you left observe-k8s or the plugin on the legacy names because you are
  at step 1 of the migration, give it the legacy domain by name too.
- If you set `grantAPI` on the observe-k8s chart to another group, set `productDomain` there to that group, not to the legacy
  one. Its start warning and its install notes print the right line.
- The observe-aws and witness charts have no such setting.
- Set it on 0.74.0, not on an older release: with `admission.enabled`, older agent charts refuse the legacy domain by name.

To find what is left, look for `the product domain is not set`: each program logs it once at start, and the plugin writes it
to its stderr each time Argo CD runs it. The install notes of the three charts say it too. Once every place is set, the line
is gone.

## 0.74.0: a change of an agent's first model waits for a person

A launcher runs an agent on the first model its definition lists. From 0.74.0 a definition review (`POST /v1/definitions/review`) and the
gate count any edit that changes which model is first as tier 2, the same as adding a model
([clearance-api.md](../clearance-api/design.md#reviewing-a-definition-and-its-release-v0200)). The gate holds a release with such
an edit until a person clears it. Two edits used to clear by policy:

- Reordering `profile.models` so that another model is first, which was tier 0, "no change in authority".
- Removing the first model so that the next one takes its place, which was tier 1.

A reorder that keeps the first model is still no change. Removing a model that is not the first, or every model, is still
tier 1. A change already cleared stays cleared.

## 0.75.0: name the product domain on every install

**Before you upgrade to 0.75.0, every install names its product domain.** No chart and no program takes a default any more:

| | the clearance, clearance-argocd-agent and clearance-observe-k8s charts | the agent chart, also | the Argo CD plugin sidecar (no chart sets it) | the grant-expiry webhook | a program run without a chart (core, api, agent, webhook, observe-k8s) |
| --- | --- | --- | --- | --- | --- |
| **an existing install** (keeps its names) | `productDomain: clearance.hangar.io` | nothing more | `CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io` | set by the agent chart | `CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io` |
| **a new install** | `productDomain: clearancehq.dev` | `domainMigration: {step: 3}` | `CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev` and `CLEARANCE_DOMAIN_STEP=3` | set by the agent chart | `CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev` (agent and webhook: and `CLEARANCE_DOMAIN_STEP=3`) |

An install that added the line on 0.74.0 (above) has nothing to do: with the legacy domain named each chart renders the
objects 0.74.0 rendered, apart from the setting itself and the install notes, and every name stays (the API group, the
labels and annotations, the predicate type the core signs with).

What happens without the line:

- **The charts refuse to render.** `helm upgrade` (or Argo CD's sync) fails before it touches an object: the running pods,
  their images and every object stay as they were, and the error gives both lines. Add the line and run the upgrade again.
  This matters because the core, the agent (without `ha.enabled`) and observe-k8s are `Recreate`: a new pod that refused
  to start would already have cost the old one.
- **The agent chart also refuses a new domain without a step.** `domainMigration.step` has no default (it was 1). An install
  that is moving to a new domain and ran step 1 by default writes `domainMigration: {step: 1}`.
- **A custom `grantAPI`.** `grantAPI` is empty by default on the agent and observe-k8s charts (the domain's group at `v1`). An
  install whose `grantAPI` names a ClearanceGrant group of its own keeps that group's names and needs no `productDomain`;
  one that set `grantAPI` to the legacy group needs the line like any other.
- **Programs run without a chart** (the core, the api, the agent, the grant-expiry webhook and observe-k8s) exit at start with the
  same two lines, unless they are given a ClearanceGrant group of their own (`--grant-api`). They do not look in the store or on
  the cluster to guess which kind of install they are in.
- **The plugin does not exit**: a sidecar that exits leaves the whole repo-server unready, ungoverned apps included. It
  refuses each render with the lines to add (`CMP-FAULT-CONFIG`), serves no last-known-good render in its place, and renders
  again once the sidecar has the line. `clearance-cmp doctor` fails the setting until then.

What else changes with the default (`clearancehq.dev`, [ADR 0004](../adr/0004-permanent-identifiers-on-the-product-domain.md)):
the change description schemas' `$id`s move to `https://clearancehq.dev/schemas/` (the statement, change-request,
change-attestation and evidence schemas keep theirs), the SDK's reserved first-party kind prefix is
`dev.clearancehq.`, and `clearance verify` and `clearance attest verify` accept `https://clearancehq.dev/change-attestation/v1`
beside the legacy predicate type, which every verifier keeps accepting: packets signed before verify as they did.

**Not moved in 0.75.0, on a new install too:** the namespace labels `/protected`, `/environment` and `/protected-by`, the
Application annotations `/protect` and `/switched` (all under the legacy prefix), and the grant-expiry webhook's name. Moving
them is a second change, with its own release before 1.0.
