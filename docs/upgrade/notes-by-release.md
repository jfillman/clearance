---
summary: "What each Clearance release from 0.69.1 changes for an upgrader, and what to do before and after upgrading."
brief: >-
  One section for each change in behaviour that an upgrader has to know about, from release 0.69.1 onward, in
  release order. Among them: from 0.75.0 every install names its product domain before it upgrades.
audience: [operate]
depth: 3
component: install
---

# Upgrading: notes for each release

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
([clearance-api.md](../clearance-api.md#reviewing-a-definition-and-its-release-v0200)). The gate holds a release with such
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
([clearance-api.md](../clearance-api.md#reviewing-a-definition-and-its-release-v0200)). The gate holds a release with such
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
the SDK-1 schemas' `$id`s move to `https://clearancehq.dev/schemas/` (the statement, change-request,
change-attestation and evidence schemas keep theirs), the SDK's reserved first-party kind prefix is
`dev.clearancehq.`, and `clearance verify` and `clearance attest verify` accept `https://clearancehq.dev/change-attestation/v1`
beside the legacy predicate type, which every verifier keeps accepting: packets signed before verify as they did.

**Not moved in 0.75.0, on a new install too:** the namespace labels `/protected`, `/environment` and `/protected-by`, the
Application annotations `/protect` and `/switched` (all under the legacy prefix), and the grant-expiry webhook's name. Moving
them is a second change, with its own release before 1.0.

## 0.76.0: the gate's remaining keys follow the migration step

SEP-18 moves the keys 0.75.0 left on the legacy prefix (the namespace labels `/protected`, `/environment`, `/protected-by`;
the Application annotations `/protect`, `/switched`; the wait Job's `/injected` label; the agent pod's `/gate-rule-checksum`;
the grant-expiry webhook's name; observe-k8s's own `observe-k8s.<domain>/beat`, `/body-stripped`, `/body-dropped-oversize`)
onto the same three steps as the grants ([product-domain.md](../product-domain.md#the-migration-of-a-running-install)).
**Readers accept both prefixes at every step; only step 3 writes the domain's keys alone.**

- **The migration step is optional, and the default changes nothing.** An existing install that names the legacy domain
  (the 0.75.0 line) has nothing to add: each chart renders what 0.75.0 rendered and every step setting is ignored.
  Moving to the domain's keys, one step at a time, is up to you: 0.76.0 does not require it. The one line some
  installs must add is observe-k8s's own step when it runs with a domain other than the legacy one (below).
- **The required rename comes later.** The rename that every Go importer must follow (the Go module path) ships in a
  later release, with its own note there. Nothing in 0.76.0 renames a module, an import path, an image or a chart.

| | the legacy domain named | step 1 | step 2 | step 3 |
| --- | --- | --- | --- | --- |
| what you add | nothing | on `clearance-observe-k8s` with a new domain: `domainMigration: {step: N}` (any step; see below) | the same | the same; a new install writes `domainMigration: {step: 3}` on the agent and observe-k8s charts |
| what changes on the cluster | nothing: each chart renders what 0.75.0 rendered | a namespace labelled protected **only** under the domain is protected too (a second webhook entry; `clearance product-domain policy` adds a copy of the legacy policy for it) | the agent writes its labels, the switched marker and the wait Job's label under both prefixes | the domain's keys alone are written; the agent adds them to the namespaces it labelled; the policy is bound once per key; the webhook is named `grant-expiry.<domain>` |
| a key read under the legacy prefix | as before | accepted | accepted | accepted, and counted as deprecated (`D-legacy-gate-keys`, [deprecations.md](../deprecations.md)) |

- **The step is per install, and per chart.** `clearance-observe-k8s` gains its own `domainMigration.step`: with a domain other
  than the legacy one (and other than a custom `grantAPI`'s group) the chart refuses to render until it is set, and the
  error says which to write. Clusters may sit at different steps (one at 2, another at 1), and the agent chart and
  observe-k8s in one cluster may differ, because every reader accepts both prefixes.
- **Fail closed.** A namespace labelled `protected=true` under either prefix is protected at every step: through step 2
  the legacy policy selects the legacy label and `clearance product-domain policy`'s copy selects the domain's where the
  legacy one is not `true`; at step 3 `clearance-protected-writes.<domain>` has two bindings, its own (the domain's label)
  and `clearance-protected-writes-legacy-label.<domain>` (the legacy label where the domain's is not `true`). The webhook
  has one entry per key the same way, so no write is checked twice.
- **Audit annotations.** Through step 2 the webhook keeps its legacy name, so its audit annotation does not change; at step 3
  the entry for the domain's label is `grant-expiry.<domain>` (a webhook name needs three segments, so the domain alone
  cannot be one), and its annotation is `grant-expiry.<domain>/expired-grant`. Alerts or audit queries on the old key
  change at step 3.
- **An ApplicationSet** that owns a gated Application preserves the agent's `switched` marker under a key the step writes
  (`spec.preservedFields.annotations`): add `<domain>/switched` before step 3.
- **Your own manifests that name these keys.** Before any cluster reaches step 3, search the repositories you deploy from
  for the legacy keys and add the domain's form beside them. The usual places: an Argo CD `ignoreDifferences` on
  observe-k8s's `/beat` annotation; an ApplicationSet template that sets `/protect` on the Applications it generates (and
  preserves `/switched`, above); a NetworkPolicy whose `podSelector` matches the wait Job's `/injected` label. At step 3
  the wait Job carries only the domain's label, so a selector on the legacy key stops matching and the Job loses its
  network path.
- **Tenants** keep writing `/protect: "true"` under either prefix; the docs show the domain's form. A legacy annotation read
  at step 3 is counted, and stays accepted through every 1.0.x release.
- **Steps 1 and 2 of the installer's policies.** Render `clearance product-domain policy` again for the step: the output
  now holds the legacy policy's copy for the domain's label (`clearance-protected-writes-domain-label.<domain>`). It reads
  the legacy grants, so step 3's removal guard waits until the step-3 render replaces it.

## 0.76.0: upgrade the core and the agent before the wait image

From 0.76.0 the PreSync wait exits 0 on a cleared change only once the agent has reported that an active grant lists it
(CF-38, [the PreSync wait](../gate/plugin.md)). Upgrade in this order: the core, then the agent, then the wait image (the
plugin's `CLEARANCE_WAIT_IMAGE`). A new wait image with an older core is not affected (that core answers no `granted` field, so the wait
does not wait for it). A new wait image with an older agent, which does not report, waits out `--granted-timeout`
(default 2 minutes) on every change it waits for and then exits 0 with a warning: syncs are slower, never refused.

## 0.76.0: an opted-in namespace is reported on before its first clear

With the opt-in on, the Argo CD agent's exception scan now watches every in-cluster namespace an Application opts into (the
annotation or the gate rule) that the agent is configured for, from the opt-in, not only from the namespace's first clear. The
label, and so admission's refusal, still waits for the merged grant: only the report starts earlier
([argo-agent.md](../gate/argo-agent.md)). No value, flag or field changes.

- **An install that opted in and has no clear yet starts seeing `out-of-band` records** after the upgrade: one
  `deploy.exception` per namespace, reason and writer for the objects already there that no controller owns, including
  what the first sync will later replace: `result` "no grant annotation" for an object with no stamp (except one last
  written by a field manager in `exceptions.ignoreManagers`), "hash listed by no grant" for one that carries a stamp.
  The detail says the namespace is opted in and has no clear yet. Each is reported once; an object that a clear later covers is forgotten.
- To keep that first batch short, clear one change for each opted-in namespace before the upgrade, and list the platform
  controllers that write there in `exceptions.ignoreManagers`.

## 0.76.1: request fields have a fixed size

The core holds these request fields to a size, counted in bytes of UTF-8. No setting, chart value or schema version changes.

| Field | At most |
|---|---|
| `resource.id` and an agent's name on `POST /access/v1/evaluation` | 512 bytes |
| `subject.id` and other principals there | 2048 bytes |
| `context.hold.reason` | 4096 bytes |
| session and task ids | 256 bytes |
| `repo` on `POST /v1/clearances` and `POST /v1/provenance`, `effect.repo` on `POST /v1/decisions/{id}/outcome` | 512 bytes |
| `owner` on `POST /v1/clearances` | 200 bytes |

- **What a caller sees.** A longer value is a `400` that names the field and the limit, and nothing is recorded. From a
  `foreign` provider it is a deny, recorded with the rule `unparsable-request`.
- **A session that is already open with a session or task id over 256 bytes** has its later calls refused. Open a new session
  with a shorter id.
- **A long message is cut, not refused.** A decision's message or a record's `result` over 8192 bytes ends with a mark that
  says so.
- Records written before the upgrade are not changed: they are read, verified and exported as before.

([agent-path.md](../agent-path.md))

## 0.77.0: each registering principal gets a config record at its first registration

The core now writes a `deploy.config` record on the first registration it sees from any principal that registers a change
(the Argo CD plugin's, a CI check's, a Terraform gate's or an SDK client's), in either enforcement mode. Before, a principal
that only ever ran in `enforce` never had its mode on the chain ([the config record](../gate/plugin.md)). No value, flag or
field changes.

- **An existing install gets one `deploy.config` record for each registering principal that has none yet**, at that
  principal's first registration after the upgrade: `enforcement` is set, there is no `previous_enforcement`, and the result
  reads "enforcement is enforce (first registration from this principal)" (or `record-only`). A principal that already has
  one gets no first record: it gets a record only when its mode changes, as before.
- A stored config record with no `enforcement` string counts as no record, so that principal's next registration writes a
  first record.

## 0.77.0: a filter with no value stops the command

`changes list`, `exceptions list`, `exceptions resolve`, `evidence`, `coverage`, `watch` and `breakglass list` refuse a
filter that is given with no value, such as `--app ""`: exit 2, before any call. Until now such a filter was left out, so the
command took everything. **A script that passes an empty filter on purpose to mean "everything" now stops**: leave the flag
out there ([cli.md](../cli.md)).

## 0.77.0: trusted keys for Argo CD

Optional. The Argo CD plugin, its wait Job and the agent can be given the core's public signing key, and then act only on
a clearance token it signed ([trust-model.md](../gate/trust-model.md#argo-cd-the-plugin-the-wait-job-and-the-agent)). An install
that sets no key works as before, with one warning on each plugin run and one when the agent starts. Upgrade in this order:

1. **The core.** From 0.77.0 a registration's answer carries the token. A plugin with a trusted key refuses every change of an
   older core, or of a core without a signing key (`tokenSigning.enabled` in `/readyz`).
2. **The agent chart**, with the admission policy and the grant-expiry webhook: they then accept the wait Job a plugin with
   a trusted key writes.
3. **The wait image** (`CLEARANCE_WAIT_IMAGE`, `waitJob.image`). An older image does not know the new arguments and fails the sync.
4. **The plugin**, still without a key. Run `clearance-cmp doctor`.
5. **The key**: on the agent (`trustedKeys`), then on one plugin, then on all. Take it from the key's source, not from the
   core you are about to check ([getting the pin](../gate/trust-model.md#getting-the-pin)).

To go back, remove the key first, from the plugins and then from the agent, and only then downgrade.

Three plugin checks need no key and apply to every install: an answer about another app, environment, cluster, repository or
tree is refused (`CMP-REFUSED-ANSWER`); while the core is unreachable a remembered tree is served only at tiers 0 and 1; and
nothing is served more than 24 hours after the core last confirmed it. **An install whose own outage policy set tier 2 or 3 to
`allow-and-record` holds those tiers in an outage from this release.**

If you generate a client from `contract/clearance-core.json`: the answer of `POST /v1/clearances` has a new type name,
`GateRegisteredChange`. It has every field of `GateChange`, unchanged, and more optional ones.

## 0.77.0: calls from remote parts

For an install that lets only listed paths through to the core, such as an allow-list in a proxy. **With no trusted key and no
required token, the agent, the plugin, the wait Job, the grant-expiry webhook and the observers make no call that 0.76.0's did
not make.** What an option adds:

| Part | When | It also calls on the core |
|---|---|---|
| The Argo CD plugin | a trusted thumbprint, or a required token without a trusted key | `GET /v1/keys`; not when it holds the signing key in a file |
| The wait Job | the plugin has a trusted key, also one in a file | `GET /v1/keys` |
| `clearance-cmp doctor` | a trusted key | `GET /readyz`, and `GET /v1/keys` when the core does not name its signing key there |
| `clearance hold`, `release` and `register` | a trusted key or a required token | `GET /v1/keys`, unless the key is in a file; `hold` and `register` also `GET /v1/clearances/{id}` |
| `clearance gate drift`, and `gate report` with a `readback` block | always | `GET /v1/clearances` |

From 0.75 or older: 0.76.0 added `PUT /v1/grant-reports/{cluster}` on the core, which the agent calls. Where that path is
not let through, the agent's report fails, and the wait Job waits until its time limit for a grant that is already there.

## 0.77.0: `core.correlation.businessKey` needs an HMAC key

Only an install that sets `core.correlation.businessKey` (`CLEARANCE_CORRELATION_BUSINESS_KEY`) has to act. `business_ref`
is now an HMAC-SHA-256 under a key you hold, and there is no unkeyed fallback: without the key the chart does not render
and the core does not start. **Add the Secret before you upgrade:**

```sh
openssl rand 32 > hmac-key
kubectl -n <namespace> create secret generic clearance-correlation --from-file=hmac-key
rm hmac-key
```

and set `core.correlation.hmacKey.existingSecret: clearance-correlation`. A program run without the chart sets
`CLEARANCE_CORRELATION_HMAC_KEY_FILE` to a file of at least 32 random bytes, on the core and on clearance-api. Records
already written keep their unsalted SHA-256, and `?business=` does not find them
([evidence.md](../evidence.md#trace-and-business-correlation-oc-1)).

## 0.77.0: clearance-extauthz bounds the calls of a pod

Only an install with `extauthz.enabled` has to look at this. A pod now holds at most 16 calls at once over all its
connections, and takes at most 128 connections. Before, only each connection was bounded, to 16 calls. **A gateway that opens
several busy connections to one pod can now get denials it did not get before.** They are not recorded: the adapter logs
`denied: the limit of calls in flight is reached`.

If the log shows them under ordinary load, raise `extauthz.maxCallsInFlight`, and `extauthz.resources.limits.memory` by about
`8Mi` for each call more ([extauthz.md](../core/extauthz.md)).

## 0.77.0: `clearance packet` needs a place for temporary files

Only a job that runs `clearance packet` with a read-only root file system, or with little disk, has to look at this. The
command no longer holds the chain in memory: it writes the records from the window's start on to temporary files in
`$TMPDIR` (`/tmp` when unset). **Where it cannot write there, it fails.** In a pod, mount an `emptyDir` there, one not backed by
memory, with room for about the size of those records ([packet.md](../packet.md#memory-and-disk)).

## 0.77.0: mirrored streams are indexed after the first start

Migration 9 (`sync-index`, expand) adds `clearance_sync_index` and `clearance_sync_index_state`, for
[search and coverage over a mirrored stream](../sync/search.md). An install with no stream sees no
change.

- **With streams**, the core indexes the records it holds in the background after it starts. It serves and takes batches
  meanwhile; search and coverage of a stream answer `503` with `Retry-After` until that stream is done.
- **If you manage the database grants yourself**, add the two tables: the core's role needs `INSERT` and `SELECT` on the index
  and `INSERT`, `SELECT` and `UPDATE` on its state, and clearance-api's role `SELECT` on both.
- **Upgrade the core before clearance-api**: a newer api on an older schema has no index to read and answers `503` for a
  stream that holds records.
- **Rollback** is open. An older core leaves the two tables alone; after the next upgrade the core indexes what it took
  meanwhile.

## 0.78.0: the chart's database outlives the release

This is for an install with `cnpg.enabled: true`. From 0.78.0 an uninstall, `cnpg.enabled` set back to `false`, an Argo CD
prune and the deletion of the Argo CD Application leave the database in place
([chart.md](../install/chart.md#removing-the-release-keeps-the-database)). Before, each of them deleted it with the evidence.

- **Upgrade with `cnpg.enabled` unchanged.** An upgrade that also turns it off still deletes the database, because the new
  chart then does not render it and cannot protect it. Turn it off, or uninstall, only after the upgrade, when this command
  shows `helm.sh/resource-policy`:

    ```shell
    kubectl -n clearance get cluster.postgresql.cnpg.io clearance-pg -o jsonpath='{.metadata.annotations}'
    ```

- **Under Argo CD the same holds for three volume claims**: the ledger's, the witness's and the Kubernetes observer's. Do not
  turn one off in the sync that brings 0.78.0.
- An uninstall now leaves the database behind. If you do not want it, delete it by name.

## 0.78.0: check your own policy bundle, kind packs and observer rules first {#check-your-own-rules-cel}

This is for an install with CEL rules of its own. Without them there is nothing to do.

**If the new core refuses your policy bundle, the core stays down.** The chart stops the old pod before it starts the new one
(`Recreate`), so nothing decides until you correct the bundle or roll the release back. An observer with a refused rule set
does not start either, and records nothing meanwhile.

The new CEL library estimates the worst-case cost of some expressions higher, and a rule whose estimate is over the limit is
refused at the start. The limits are the same as before: 100,000 for a decision rule, and `cost_limit` (default 10,000) for an
observer rule. In the rules that ship with Clearance the largest rise was from 451 to 515.

Check with the new release before you upgrade:

- **Policy bundle.** Start the new core on a workstation with your bundle files (readable by every user). It keeps everything in memory and needs no
  database:

  ```
  docker run --rm -v "$PWD/bundle.json:/bundle.json:ro" \
    -e CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev -e CLEARANCE_BUNDLES=/bundle.json \
    ghcr.io/jfillman/clearance:vX.Y.Z core --memory
  ```

  The bundle is accepted when the log says `clearance core serving` and lists its name under `bundles`; stop it with Ctrl-C.
  `policy bundle loaded` comes earlier and is not enough: the rules are checked after it. A refusal ends the program with the
  rule and its cost:

  ```
  core: core: loading the policy: decide: rule EX001: worst-case cost 120345 is over the limit 100000
  ```

  Name every bundle you load, separated by commas, because they are compiled together. For a bundle with `sources`, also pass
  `CLEARANCE_BUNDLE_SOURCES` as your core has it. The sources need not answer: the log then says `policy bundle degraded`, and
  the rules are checked all the same.
- **Kind packs.** `clearance kinds lint <pack.json>...` compiles every rule and runs the pack's fixture tests.
  A kind's rule has no estimate at load. One that reaches its limit while it runs raises the change to tier 3, so the change
  is held for a person; it is never let through.
- **Observer rules.** `clearance observe replay --rules <rules.yaml> <events.jsonl>` refuses a rule set the observer would refuse.
  An empty events file is enough for that; recorded events also show what the rules decide.

To correct a rule that is over the limit, make it do less work: one pass over a list instead of one inside another.

## 0.78.0: the owner fallback comes before the outside group {#owner-fallback-wins}

This is for an install that sets both `vocabulary.gateOwnerFallback` and `vocabulary.gateOutsideGroups`, and only for apps that
have no owner in the change request or the directory. Until now such a change was owned by the first outside group, and the
fallback was ignored. From 0.78.0 the fallback owns it.

- **If the fallback group is empty, or your directory does not know it**, such a change cannot get its owner clear, and it stays
  held.
- **Before you upgrade**, check that the fallback group exists in your directory and has people in it: they give the owner clear
  from now on. People who are only in the outside group can no longer give it; they still give the outside clear of a tier 3
  change. To keep the old behaviour, remove `vocabulary.gateOwnerFallback`.
- **A holding change** keeps its owner until it is registered again, and then takes the fallback group. A change that is already
  decided keeps its owner and its decision.

## 0.78.0: the charts refuse a name they do not know {#chart-refuses-unknown}

This is for every install. Each chart now names every setting with its type and refuses the rest. Until now a name it did
not know was ignored, so a misspelt setting did nothing. The upgrade stops before it changes anything.

**Check before you upgrade.** Render the new chart with the values you have now:

```shell
helm template clearance oci://ghcr.io/jfillman/charts/clearance --version 0.78.0 -n clearance -f values.yaml > /dev/null
```

No output means the values are accepted. Do the same for each other Clearance chart you run, with its name and its
values. Two settings of the clearance chart are gone in this release: `signing.kms` and
`gate.requireVerifiedApplyPath`. Both were reserved for features that are not built. A values file that still holds them,
even empty, prints:

```text
Error: values don't meet the specifications of the schema(s) in the following chart(s):
clearance:
- at '/signing': additional properties 'kms' not allowed
- at '/gate': additional properties 'requireVerifiedApplyPath' not allowed
```

`at` is the map that holds the name, and `''` is the top level. Remove the name or correct its spelling. A value of the
wrong type is refused the same way, for example a word where the chart wants true or false, or `"true"` in quotes.

- **With Argo CD** the Application shows a `ComparisonError` that starts with `Failed to load target state:` and holds
  Helm's message. An Application in that state is not synced automatically, and what runs now keeps running. To check first,
  copy the Application's `valuesObject` into a file and render it with the command above, with `--set` for each entry of
  `parameters`. An Application with `skipSchemaValidation: true` skips this check, and a misspelt name is ignored as before.
- **`helm upgrade --reuse-values`** carries the old chart's defaults, which include `signing.kms` and
  `gate.requireVerifiedApplyPath`, so it is refused. Use `--reset-then-reuse-values` (Helm 3.14 or later), or pass your values file.
- **`global`** is shared between charts, so your own names under it are accepted.
- **A chart that has this one as a dependency** passes its values under the dependency's key (`clearance:`, or its
  alias). `enabled` is accepted there, for the `condition`. Any other name the chart does not have is refused.

## 0.78.0: a core with the ledger on asks its witnesses at every start {#witnesses-at-start}

Before its first write the core asks each witness whether the chain lacks records that it cosigned. If it does, the core
refuses every write ([what it asks](../core/ledger.md#the-witnesses-are-asked-at-every-start)).

- **If `ledger.state` in `/readyz` says `witness-rejected` or `stalled` now**, this can be you: for example, records
  were lost in a restore, and the marker was cleared. Before you upgrade, run [`clearance restore
  verify`](../cli.md#clearance-restore-verify-beta) of the version you run now. If it reports a finding, it writes a
  marker, so the next restart refuses writes on the old version too. Restore the records, or follow [When the records
  are gone for good](../backup.md#when-the-records-are-gone-for-good) before the upgrade.
- **For everybody else with the ledger on**, a start takes one more round trip to the witnesses, and up to 20 seconds if
  one hangs. With the ledger off nothing changes.
