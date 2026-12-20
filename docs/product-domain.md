---
summary: "The product domain setting that derives Clearance's API group, labels, annotations and attestation type, and how a running install migrates to clearancehq.dev."
brief: >-
  Clearance still carries the names of the platform it was built in: the ClearanceGrant API group, the gate's
  label and annotation prefix and the change-attestation predicate type. The chosen product domain,
  clearancehq.dev, replaces them. One setting, the product domain, derives every name; no chart takes a default, so every install must name
  its domain, except that a custom grantAPI needs none. The CLIs, if unset, fall back to the built-in domain. A new install names clearancehq.dev. An existing install
  names the legacy domain and keeps its names until it migrates. The migration runs in three reversible steps:
  both CRD groups side by side, then the new group primary, then the new group only. Verifiers accept the legacy
  predicate type forever, because signed packets already carry it. A test guards against new legacy names.
audience: [operate]
depth: 3
component: install
ids: [N-7]
---

# The product domain

Clearance still carries the names of the platform it was built in: the ClearanceGrant API group and the gate's label and
annotation prefix `clearance.hangar.io`, and the change-attestation predicate type
`https://clearance.hangarplatform.dev/change-attestation/v1`. The owner decided (N-Q2, 2026-11-28) that Clearance gets a
domain of its own, used for the API group, the predicate type and the SDK's reserved first-party kind prefix. That
domain is `clearancehq.dev` ([ADR 0004](adr/0004-permanent-identifiers-on-the-product-domain.md)), the compiled-in default
since 0.75.0. **Every install names its domain: no chart and no program takes a default** ([what to set](#naming-the-domain)).
A new install names `clearancehq.dev`; an existing install names the legacy domain and keeps its names.

This page is the setting that carries that domain, how every name is derived from it, the three-step migration of a
running install, and the cutover that remains.

**Status: Built** (the setting, the dual-group machinery, both-accepting verifiers, the guard, and step 2 of
[the cutover](#the-cutover), the release that makes `clearancehq.dev` the default: 0.75.0), tested with the example domain
`clearance.example` and with `clearancehq.dev`. **Each install's own cutover is its own**: an install on the legacy names keeps
them until it runs the migration below.

## One setting

| Where | Setting | Default |
| --- | --- | --- |
| Go | `product.DefaultDomain` (`internal/product`) | `clearancehq.dev`: the published schema ids, the SDK's kind prefix, and the predicate type the CLIs accept beside the legacy one |
| Every component's environment | `CLEARANCE_PRODUCT_DOMAIN`, and `CLEARANCE_DOMAIN_STEP` (1, 2 or 3; default 1) | none: a service exits at start without a domain |
| The core and api chart (`charts/clearance`) | `productDomain` | none: the chart refuses to render |
| The agent chart (`charts/clearance-argocd-agent`) | `productDomain`, `domainMigration.step`, `grantAPI` | none: the chart refuses to render; no step (required with a new domain); `grantAPI` empty, the legacy group at `v1` |
| The Argo CD plugin sidecar | `CLEARANCE_PRODUCT_DOMAIN`, `CLEARANCE_DOMAIN_STEP` ([install-argocd-plugin.md](install-argocd-plugin.md)) | none: each render is refused |
| The Kubernetes observer chart (`charts/clearance-observe-k8s`) | `productDomain`, `grantAPI` | none: the chart refuses to render; `grantAPI` empty, the domain's group at `v1` |
| The CLIs (`clearance verify`, `clearance attest verify`) | `--product-domain` (default `$CLEARANCE_PRODUCT_DOMAIN`) | unset: `DefaultDomain`, beside the legacy type |

Set to the legacy group by name (`productDomain: clearance.hangar.io`, or `CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io`),
the setting means the legacy names and no migration, at every `domainMigration.step`: the charts render what 0.74.0 rendered
with no domain set, apart from the setting itself (a chart test holds every `ci/` file to it).

### Naming the domain

No default is taken: a default would change the names of an install that relied on it. Each place that reads the domain
needs it, and stops without it, giving both answers:

| | the clearance, agent and observe-k8s charts | the agent chart, also | the Argo CD plugin sidecar |
| --- | --- | --- | --- |
| a new install (only the new names) | `productDomain: clearancehq.dev` | `domainMigration: {step: 3}` | `CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev`, `CLEARANCE_DOMAIN_STEP=3` |
| an existing install (keeps its names) | the legacy domain by name ([upgrade.md](upgrade.md#0750-name-the-product-domain-on-every-install) gives the line) | nothing more | the same domain |

- **The charts** fail to render with `productDomain` empty, so Helm and Argo CD stop before they touch an object. The core,
  the agent (without `ha.enabled`) and observe-k8s are `Recreate`, so the stop belongs before anything changes, not in a
  new pod. The agent chart also fails with a new domain and no `domainMigration.step`: step 1, the old default, is the
  first step of a migration and still writes and stamps the old names. An install that ran step 1 by default writes it down.
- **A custom `grantAPI`** on the agent or observe-k8s chart (a ClearanceGrant group of the install's own) keeps that group's
  names and needs no `productDomain`. Naming that group as the domain renders what the custom `grantAPI` alone does.
- **Programs run without a chart**, the core, the api, the agent, the grant-expiry webhook and observe-k8s, exit at start
  with the same lines when neither a domain nor a ClearanceGrant group of their own (`--grant-api`) is given. They do not
  look in the store or on the cluster to guess which kind of install they are in.
- **The plugin** does not exit: it is a sidecar, and one that exits leaves the whole repo-server unready, ungoverned apps
  included. It starts, refuses each render with the lines to add, and serves no last-known-good render in its place.
  `clearance-cmp doctor` fails the setting.

The observe-aws and witness charts have no such setting.

### How each name is derived

From the domain `D` (`clearance product-domain names --domain D` prints them):

| Name | Legacy (no domain) | With `D` (`clearance.example`) |
| --- | --- | --- |
| API group of the ClearanceGrant CRD | `clearance.hangar.io` | `D` (`clearancegrants.clearance.example`) |
| Gate label and annotation prefix | `clearance.hangar.io/` | `D/` (`clearance.example/rendered`, `/active`, ...) |
| Change-attestation predicate type | `https://clearance.hangarplatform.dev/change-attestation/v1` | `https://D/change-attestation/v1` |
| Reserved first-party kind prefix (SDK) | `dev.clearance.` (the legacy prefix; the default domain gives `dev.clearancehq.`) | the reverse of `D` plus a dot (`example.clearance.`) |
| The SDK-1 schemas' `$id` base (from the compiled-in default only) | `https://clearance.hangarplatform.dev/schemas/` | `https://D/schemas/` |
| Admission policies | `clearance-protected-writes`, `clearance-argocd-limits`, `clearance-grant-writer` | the same names with `.D` appended |

`D` is a lower-case DNS name of two or more labels. `product.Names` holds the derivations, and nothing else spells a
product name. The legacy names are spelled in `internal/product/product.go` only, which is recorded as the one
exception to the core's no-Hangar-names check.

**SDK-1 (clearance#240).** `kinds.FirstPartyPrefix` is `product.Default().KindPrefix()`, and `schemas.SchemaBase` is
`product.Default().SchemaBase()`, so the cutover stays one constant (`DefaultDomain`). The two SDK-1 schema files carry
their `$id` as text. After the cutover sets `DefaultDomain`, run `go test ./schemas -update` (it rewrites both `$id`)
and `go generate ./internal/server` (the contract's `x-clearance-published-schemas`). `TestTheSchemaIDsComeFromTheBase`
and `TestContractIsCurrent` fail until both are done.

### The predicate type

The core signs with `https://D/change-attestation/v1` once its `productDomain` is set, and with the legacy type until
then. Every verifier accepts the legacy type forever, because packets already signed carry it. It also accepts the
compiled-in default's type, and the type of a domain it is given: the api's `CLEARANCE_PRODUCT_DOMAIN`, and the CLIs'
`--product-domain`. A statement under any other domain's type is refused. The person form,
`clearance attest verify <change-id>`, takes no `--product-domain`: the api verifies under its own setting, and the
offline route (`--trust-root`, `--key`) reads `CLEARANCE_PRODUCT_DOMAIN`. The schema
(`schemas/change-attestation.schema.json`) takes any `https://<dns name>/change-attestation/v1`.

### The GitHub App manifest

`contract/github-app-manifest.json` is named `CLEARANCE_ORG Clearance`, with the homepage `https://CLEARANCE_HOST/`.
`CLEARANCE_ORG` is replaced in the manifest flow, as `CLEARANCE_HOST` is. The plain name `Clearance` is taken on
GitHub ([provenance-app.md](provenance-app.md)).

## The migration of a running install

A CRD has exactly one group, so the move runs two CRDs side by side. Each step is its own release (a value change), and
each can be rolled back to the one before it by setting the step back.

| | Step 1 | Step 2 | Step 3 |
| --- | --- | --- | --- |
| CRDs | legacy (the installer's) and `D` (the agent chart's) | both | `D`. The legacy one is removed by the agent, guarded |
| Grants | the agent writes both groups from one pass over the signed feed | both. `D` is the primary | `D` only |
| Stamp (the plugin) | legacy | both, one value | `D` only |
| Admission | legacy policies, plus `D`'s, which check only objects carrying `D/rendered` | the same | `D`'s alone, checking every object |
| Grant-expiry webhook | reads the legacy grants | reads `D`'s | reads `D`'s |
| An unstamped object | refused (legacy policy) | refused (legacy policy) | refused (`D`'s policy) |

**Grants are a projection of the feed.** Through step 2 the agent writes every grant to both groups. The same desired
set, from the same verified pass over the core's signed grant feed, is reconciled into each group (`reconcile` in
`internal/providers/argocd/agent/grants.go`). Expiry runs on both. No object is copied from one group to the other, and no grant
is migrated by hand. The `D` group's grants carry their labels under `D/` (the agent's REST layer translates at the
boundary). A failure writing the second group never holds the first.

**The stamp is read under either prefix.** The agent's exception scan and outcomes, and the grant-expiry webhook, read
an object's stamp under the primary prefix first, then the other. The plugin strips both prefixes before it hashes, so
an object's hash is the same at every step.

**Why `D`'s policy checks only what carries its stamp (steps 1 and 2).** The legacy policy stays exactly the installer's
file, and it checks every object's legacy stamp, which the plugin writes through step 2. `D`'s policy adds a second
check on objects stamped under `D`, and its binding's `parameterNotFoundAction` is `Allow`, so a namespace whose `D`
grant the agent has not written yet is governed by the legacy policy alone, not frozen. The legacy policy was
deliberately not given the matching "skip what carries only `D`'s stamp" condition. With that condition, a cluster that
had the legacy policy but lost `D`'s would admit any object stamped `D`-only, unchecked (fail open). As built, a
`D`-only object before step 3 is refused (fail closed). The plugin never makes one before step 3.

### Step 3's removal, and its guard

At step 3 the agent stops writing the legacy group. It removes the legacy grants, then the legacy CRD, **only when it
finds, at that moment on its own cluster**:

1. no object stamped only with the legacy prefix (the legacy `rendered` annotation and not `D`'s), in any protected
   namespace or any namespace a grant of either group is in, over the kinds its exception scan reads; and
2. no ValidatingAdmissionPolicy that takes its parameters from the legacy ClearanceGrant (a policy still bound to it would
   refuse every write once its grants were gone).

It makes both checks again **before each delete**: every grant, then the CRD. A check that fails, or cannot be made (a
list that errors), leaves everything in place: an unknown count is never zero. This is what makes a rollback safe. If
the plugin goes back to step 1 after doctor passed, it stamps legacy-only objects again, and this check, not the earlier
doctor run, stops the removal. Its chart rules (step 3 only) are `delete` on that one CRD by name and `list` on admission
policies.

### What doctor reads (N-3)

N-3 is not built. Until it is, the agent publishes what N-3's doctor check needs in its state ConfigMap
(`clearance-argocd-agent-state`), under the key `product-domain.json`, on every exception-scan interval:

```json
{"domain": "clearance.example", "step": 3, "primaryGroup": "clearance.example", "legacyGroup": "clearance.hangar.io",
 "legacyCRDPresent": true, "legacyOnlyObjects": 1, "legacyOnlyExamples": ["app-a/Deployment/old"],
 "retire": "waiting: 1 object(s) stamped only with the legacy prefix, e.g. [app-a/Deployment/old]",
 "checkedAt": "2026-11-28T12:00:00Z"}
```

`legacyOnlyObjects` is null when the count could not be made (`error` says why). The file reports no grant sets: it
holds the domain, the step, the groups, the legacy CRD and the legacy-only count, and nothing about which grants exist.
N-3's check per cluster is: before step 3, `legacyOnlyObjects` falling to 0 after the plugin moves to step 2; at step 3,
`legacyCRDPresent` false.

### Rollbacks

- **3 to 2.** The installer renders the legacy CRD and policies again. The agent, at step 2, re-creates every legacy
  grant from the signed feed on its next pass. Until it has, the legacy policy finds no grant and refuses (fail closed,
  Argo CD retries). Nothing is restored by hand.
- **2 to 1.** The primary is the legacy group again, which the agent kept written at step 2. The plugin stamps the
  legacy prefix only. `D`'s policy stays in its step-1 form.
- **1 to the legacy domain.** Set `productDomain` to the legacy domain by name (an empty `productDomain` no longer
  renders from 0.75.0). `D`'s CRD stays: the chart keeps it on uninstall (`helm.sh/resource-policy: keep`, Argo CD
  `Prune=false`), because deleting a CRD deletes every grant in it. Delete it by hand once nothing reads it.

### What the installer does

The legacy CRD and policies stay the installer's (Apron renders them from `providers/argocd/crd/`). For a domain, the
installer also renders:

- `D`'s admission policies, from its own rendered legacy file, for the step:
  `clearance product-domain policy --domain D --step N --policy admission.yaml`. The command refuses a file it does not
  recognise rather than emit a policy that checks less.
- At step 3: the legacy policies and the legacy CRD are no longer rendered. The legacy CRD is marked `Prune=false` first,
  so dropping it from git leaves it in the cluster for the agent's guarded removal instead of Argo CD deleting it.

`clearance product-domain crd --domain D` prints `D`'s CRD, which the agent chart already renders.

### Not migrated in this package

These keys keep the legacy prefix at every step, on a new install too, and are follow-ups. Moving them is a second breaking
change, with its own release before 1.0:

- the namespace labels the policies select on and the agent writes (`clearance.hangar.io/protected`, `/environment`,
  `/protected-by`);
- the Application opt-in annotations tenants write (`clearance.hangar.io/protect`, `/switched`);
- the wait Job's `/injected` label;
- the grant-expiry webhook's name (the audit annotation's prefix) and the chart's pod annotation
  `clearance.hangar.io/gate-rule-checksum`;
- observe-k8s: `productDomain` moves its grant API (at `grantAPI`'s version) and its annotation names to `D` and `D/...`; an annotation
  name set in `rules.annotations` is used as written. At step 1 set `productDomain` to the legacy domain by name (an empty
  `productDomain` refuses to render from 0.75.0, unless `grantAPI` names a group of the install's own: then that group stays
  until step 2), and set it to `D` at step 2, before step 3 removes the legacy grants;
- observe-k8s's own annotations, which do not follow `productDomain`: `observe-k8s.clearance.hangar.io/beat` (the heartbeat),
  `/body-stripped` and `/body-dropped-oversize` (what its receiver did to an audit event's body);

## The cutover

1. **Decide `D`.** Done: `clearancehq.dev` ([ADR 0004](adr/0004-permanent-identifiers-on-the-product-domain.md)). The decision
   is permanent.
2. **Clearance release.** Done in 0.75.0: `product.DefaultDomain` is `clearancehq.dev`, SDK-1's schema base and
   `FirstPartyPrefix` follow it, and every chart and program requires the domain to be named ([above](#naming-the-domain)).
   Release notes: verifiers accept both predicate types.
3. **Core and api.** Set `productDomain: D` on the clearance chart. New attestations carry `https://D/change-attestation/v1`.
   Check that a packet signed before the change still verifies (`clearance verify` on an old packet; the unit test is
   `internal/attest/product_test.go`).
4. **Step 1, per protected cluster.** Agent chart `productDomain: D`, `domainMigration.step: 1`. The installer renders
   `D`'s policies for step 1. Wait until the agent logs no mirror error and `D`'s grants match the legacy ones (`product-domain.json` shows no
   grant sets; it reports the step and the legacy-only count).
5. **Step 2.** The plugin sidecar `CLEARANCE_PRODUCT_DOMAIN=D`, `CLEARANCE_DOMAIN_STEP=2`. The agent chart's step is 2,
   and `D`'s policies are rendered for step 2. Move observe-k8s's values to `D`. Sync every protected app once (the hard
   refresh re-stamps), until `legacyOnlyObjects` is 0.
6. **Step 3.** The plugin and agent go to step 3. `D`'s policies are rendered for step 3. The installer stops rendering
   the legacy policies and (after marking it `Prune=false`) the legacy CRD. Watch `retire` reach `removed`, then `done`.
7. **Evidence.** On a kind cluster in CI, and on a kind or other test cluster run by hand: the gate holds and admits through
   the switch, live (no unstamped admission); `kubectl get crd` shows only `clearancegrants.D`; a packet signed before the
   change still verifies. Production clusters follow once the test cluster has passed.

The tests in CI cover every step with the example domain: `providers/argocd/crd/test_domain.py` (a real kube-apiserver:
steps 1, 2 and 3, the rollbacks, the guard refusing while a legacy-only object exists and while a policy reads the
legacy CRD), the agent's unit tests (`internal/providers/argocd/agent/domain_test.go`), the plugin's
(`providers/argocd/cmp/domain_test.go`), the webhook's and the chart's.

A new install with `clearancehq.dev` is checked on a kind cluster in CI (`.github/workflows/chart.yaml`). The `install`
job installs the core and the agent chart with the two lines (`tools/chart-install-test/run.sh`): the cluster then holds
`clearancegrants.clearancehq.dev` and no other ClearanceGrant CRD, and the change attestation the core signs carries
`https://clearancehq.dev/change-attestation/v1`. The `gate` job is a second install with the admission policy on and the
gate enforcing (`tools/chart-install-test/gate.sh`): the protected namespace refuses an app's write while no clearance
covers it, and admits the same write once the change is cleared and the agent has written its grant. A packet signed by
the previous release (`testdata/packets/v0.74.0`, legacy predicate type) still verifies
(`cmd/clearance/verify_previous_release_test.go`).

## The guard against new Hangar names

`internal/tools/namecheck` fails CI on any line naming Hangar (`hangar.io`, `hangarplatform`, `Hangar ` as a word) beyond a
per-file line count in one of two allowlists. `internal/tools/namecheck/allow.txt` covers everything outside the docs, the
changelog and the test fixtures: the legacy defaults and the references that predate the guard. A new legacy name goes
through `internal/product`, never as a new literal. `internal/tools/namecheck/allow-docs.txt` covers every file under `docs/`
and `README.md`. The changelog (`CHANGELOG.md`, `changes/`) is history and is not scanned.

Both lists only ever shrink. The test also fails when a count is higher than the file's real count, so a stale allowance
cannot hide a later regression, and when a list names a file that is gone: a pull request that removes a name lowers the
count in the same change (`NAMECHECK_UPDATE=1 go test ./internal/tools/namecheck` rewrites both lists). CI's verbose run
of the package prints the totals (`namecheck: total code=..., docs=...`).
