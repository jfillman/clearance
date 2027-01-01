---
summary: "What the Clearance releases 0.76.0 to 0.77.0 change for an upgrader, and what to do before and after upgrading."
brief: >-
  One section for each change in behaviour that an upgrader has to know about, from release 0.76.0 to 0.77.0, in
  release order. Among them: 0.77.0 has no GitHub release, so upgrade to 0.78.0 instead. The notes from 0.78.0
  onward are on three other pages.
audience: [operate]
depth: 3
component: install
---

# Upgrading: notes for 0.76.0 to 0.77.0

Newer releases: [notes for 0.78.0](notes-0-78.md), [notes for 0.79.0](notes-0-79.md), [notes for 0.80.0 to 0.81.0](notes-0-80-to-0-81.md), then [notes for each release](notes-by-release.md). Older ones: [notes for 0.69.1 to 0.75.0](notes-0-69-to-0-75.md).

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

## 0.77.0: go to 0.78.0 instead

0.77.0 has images and charts, but no GitHub release and none of the files attached to one. Upgrade to 0.78.0, and read the notes
of both versions: what 0.77.0 changed is in 0.78.0 too.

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
([evidence.md](../evidence/fields-by-revision.md#trace-and-business-correlation-oc-1)).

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
