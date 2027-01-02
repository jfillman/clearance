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
| The Kubernetes observer chart (`charts/clearance-observe-k8s`) | `productDomain`, `domainMigration.step` (its own: [its keys](#the-migration-of-a-running-install)), `grantAPI` | none: the chart refuses to render; no step (required with a new domain); `grantAPI` empty, the domain's group at `v1` |
| The CLIs (`clearance verify`, `clearance attest verify`) | `--product-domain` (default `$CLEARANCE_PRODUCT_DOMAIN`) | unset: `DefaultDomain`, beside the legacy type |

Set to the legacy group by name (`productDomain: clearance.hangar.io`, or `CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io`),
the setting means the legacy names and no migration, at every `domainMigration.step`: the charts render what 0.74.0 rendered
with no domain set, apart from the setting itself (a chart test holds every `ci/` file to it).

### Naming the domain

No default is taken: a default would change the names of an install that relied on it. Each place that reads the domain
needs it, and stops without it, giving both answers:

| | the clearance, agent and observe-k8s charts | the agent and observe-k8s charts, also | the Argo CD plugin sidecar |
| --- | --- | --- | --- |
| a new install (only the new names) | `productDomain: clearancehq.dev` | `domainMigration: {step: 3}` | `CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev`, `CLEARANCE_DOMAIN_STEP=3` |
| an existing install (keeps its names) | the legacy domain by name ([upgrade.md](upgrade/notes-0-69-to-0-75.md#0750-name-the-product-domain-on-every-install) gives the line) | nothing more | the same domain |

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
| The change description schemas' `$id` base (from the compiled-in default only) | `https://clearance.hangarplatform.dev/schemas/` | `https://D/schemas/` |
| Admission policies | `clearance-protected-writes`, `clearance-argocd-limits`, `clearance-grant-writer`, `clearance-protected-namespace` | the same names with `.D` appended |

`D` is a lower-case DNS name of two or more labels. `product.Names` holds the derivations, and nothing else spells a
product name. The legacy names are spelled in `internal/product/product.go` only, which is recorded as the one
exception to the core's no-Hangar-names check.

**The change description (clearance#240).** `kinds.FirstPartyPrefix` is `product.Default().KindPrefix()`, and `schemas.SchemaBase` is
`product.Default().SchemaBase()`, so the cutover stays one constant (`DefaultDomain`). The two change description schema files carry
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
| Namespace labels `/protected`, `/protected-by` (the agent's) and `/environment` | the agent writes legacy | both | `D` only; the agent adds `D`'s to the namespaces it labelled |
| Application annotations `/protect` (tenants) and `/switched` (the agent's marker) | the agent writes legacy | both | `D` only; a legacy marker moves to `D` on the agent's next switch or restore |
| The wait Job's `/injected` label (and its `/change`, `/injected`, `/wait-tree` annotations) | legacy | both | `D` only |
| The agent pod's `/gate-rule-checksum` | legacy | both | `D` only |
| Namespaces the gate protects (admission, webhook) | labelled `protected=true` under either prefix | the same | the same |
| The webhook's name (its audit annotations' prefix) | the legacy name | the legacy name | `grant-expiry.D` |
| observe-k8s's own annotations (`observe-k8s.D/beat`, `/body-stripped`, `/body-dropped-oversize`), at **its own** step | legacy | both | `D` only |
| Reads of every key above | both prefixes, the primary's first | the same | the same; a legacy read is deprecated (`D-legacy-gate-keys`) |

**Grants are a projection of the feed.** Through step 2 the agent writes every grant to both groups. The same desired
set, from the same verified pass over the core's signed grant feed, is reconciled into each group (`reconcile` in
`internal/providers/argocd/agent/grants.go`). Expiry runs on both. No object is copied from one group to the other, and no grant
is migrated by hand. The `D` group's grants carry their labels under `D/` (the agent's REST layer translates at the
boundary). A failure writing the second group never holds the first.

**The stamp is read under either prefix.** The agent's exception scan and outcomes, and the grant-expiry webhook, read
an object's stamp under the primary prefix first, then the other. The plugin strips both prefixes before it hashes, so
an object's hash is the same at every step.

**Why `D`'s policy checks only what carries its stamp (steps 1 and 2).** The legacy policy stays the installer's
file (with one list extended, see step 1 below), and it checks every object's legacy stamp, which the plugin writes through step 2. `D`'s policy adds a second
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

### What doctor reads {#what-doctor-reads-n-3}

The doctor check is not built; until it is, the agent publishes what it needs in its state ConfigMap
(`clearance-argocd-agent-state`), under the key `product-domain.json`, on every exception-scan interval:

```json
{"domain": "clearance.example", "step": 3, "primaryGroup": "clearance.example", "legacyGroup": "clearance.hangar.io",
 "legacyCRDPresent": true, "legacyOnlyObjects": 1, "legacyOnlyExamples": ["app-a/Deployment/old"],
 "retire": "waiting: 1 object(s) stamped only with the legacy prefix, e.g. [app-a/Deployment/old]",
 "checkedAt": "2026-11-28T12:00:00Z"}
```

`legacyOnlyObjects` is null when the count could not be made (`error` says why). The file reports no grant sets: it
holds the domain, the step, the groups, the legacy CRD and the legacy-only count, and nothing about which grants exist.
The doctor check per cluster is: before step 3, `legacyOnlyObjects` falling to 0 after the plugin moves to step 2; at step 3,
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

### The labels and annotations {#the-labels-and-annotations-sep-18}

The keys in the lower rows of the table follow the same three steps as the grants: **readers accept both prefixes at
every step**, the primary's first (a key that turns protection on, `/protected` or `/protect`, is on when either prefix says
`true`); writers set the legacy key at step 1, both at step 2 and `D`'s alone at step 3. A key read under the legacy prefix
at step 3 is a deprecated read: it logs one warning per process and counts in
`clearance_deprecated_use_total{item="D-legacy-gate-keys"}` (the agent, which serves no metrics, publishes its count as
`legacyKeyReads` in `product-domain.json`). The readers keep accepting them through 1.0.x ([deprecations.md](deprecations.md)).
Tenants' `/protect` annotations are read under both prefixes for the whole of 1.x; write `D/protect: "true"`.

- **Fail closed, one binding per key.** A namespace selector cannot OR two keys, so the policy is bound once per key, and the
  webhook has one entry per key. Through step 2 the legacy policy (the installer's file) selects the legacy label, and
  `clearance product-domain policy` adds `clearance-protected-writes-domain-label.D`: a copy of the legacy policy and its
  binding that selects `D/protected=true` where the legacy label is not `true`. At step 3 `clearance-protected-writes.D` has no
  selector of its own: its binding selects `D/protected=true`, and a second, `clearance-protected-writes-legacy-label.D`,
  selects the legacy label where `D`'s is not `true`. `clearance-argocd-limits.D` reads the label under both, and the wait
  Job's exemption takes its label under either. `clearance-protected-namespace` has the same second names (`-domain-label.D`
  through step 2, `-legacy-label.D` at step 3). Each second binding or entry selects only what the first does not, so no
  write is checked twice.
- **The webhook's name.** The entry for the step's primary key keeps its name: the legacy name through step 2, so no audit
  annotation changes until an install chooses step 3, and `grant-expiry.D` at step 3 (a webhook's name needs three
  segments). The other entry has the other name.
- **The agent's own labels catch up.** A namespace the agent labelled (its `protected-by: optin` marker) that lacks the
  label under a key the step writes is labelled again with only the missing keys. An operator's label is never touched.
- **observe-k8s has its own step** (`domainMigration.step` on its chart, `CLEARANCE_DOMAIN_STEP` for the collector), required
  with a new domain. Its own annotations are read only by observe-k8s, so it may sit at another step than the agent chart;
  clusters may sit at different steps too. `productDomain` still moves its grant API and the gate's annotation names it reads
  ([observe-k8s.md](observe-k8s.md)): an existing install sets `D` there at step 2 of the agent's migration.

## The cutover

1. **Decide `D`.** Done: `clearancehq.dev` ([ADR 0004](adr/0004-permanent-identifiers-on-the-product-domain.md)). The decision
   is permanent.
2. **Clearance release.** Done in 0.75.0: `product.DefaultDomain` is `clearancehq.dev`, the change description's schema base and
   `FirstPartyPrefix` follow it, and every chart and program requires the domain to be named ([above](#naming-the-domain)).
   Release notes: verifiers accept both predicate types.
3. **Core and api.** Set `productDomain: D` on the clearance chart. New attestations carry `https://D/change-attestation/v1`.
   Check that a packet signed before the change still verifies (`clearance verify` on an old packet; the unit test is
   `internal/attest/product_test.go`).
4. **Step 1, per protected cluster.** Agent chart `productDomain: D`, `domainMigration.step: 1`. The installer renders
   `D`'s policies for step 1. Wait until the agent logs no mirror error and `D`'s grants match the legacy ones (`product-domain.json` shows no
   grant sets; it reports the step and the legacy-only count).
   In your own legacy policies, add `D/rendered`, `D/tree`, `D/grant` and `D/release` to the variable `ignored` of
   `clearance-protected-namespace`. The plugin writes them from step 2, and `D/tree` changes with nearly every sync: without the four
   names, an unchanged Namespace then needs the grant too, and is refused when no valid active grant lists it at its hash.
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
