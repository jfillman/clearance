---
summary: "What a change can be: OpenShift and KServe platform kinds, registering from GitLab CI, the change id, the manifest-tree digest and the Terraform plan subject."
brief: >-
  Kinds are matched on API group and kind, so two different ClusterPolicy kinds are told apart, and platform kinds
  for OpenShift and KServe have their own tiers. clearance register accepts a GitLab CI job's OIDC token. A
  change's id is ch- followed by 16 hex characters of a hash of its identifying fields, and the manifest-tree
  digest binds a change to what will be applied. A saved Terraform plan is a second subject with its own tier
  table, and its hold, release and outcome are recorded by the core. Several live checks are listed as pending.
audience: [author, operate]
depth: 3
component: gate
---

# The deployment gate: platform kinds, the change id and the Terraform plan

## OpenShift and KServe support: platform kinds (Built; live check pending) {#openshift-and-kserve-support-platform-kinds-os-4-built-live-check-pending}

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
  `objects[].values`, each model field's new value (`from` empty). `clearance register` shows old and new, because it
  diffs the two rendered trees. Every other kind is tiered as before, and the plugin's values are not a new trust source:
  the core classifies the object as it always did.
- **The model an added `InferenceService` replaces.** Every registration record (`deploy.request`, and
  `deploy.recorded` in record-only mode) carries `serving_models`: per `InferenceService` of the change, its key and each
  model field's new value, redacted as above
  ([evidence.md](../evidence/fields-by-revision.md#the-serving-models-of-a-registration-revision-14-cf-43)). When the plugin registers a
  pushed commit (`pr: 0`, a manifest tree) with an added `InferenceService` and no `from`, the core reads, for that
  object (group, kind, namespace and name, across API versions), the newest registration of a pushed commit of the same
  app, environment and cluster whose `serving_models` names it and whose model ran: a `deploy.request` whose change was
  ever cleared (cleared and later superseded counts), or a record-only `deploy.recorded`. A pull request's check
  registration, a registration whose change was never cleared (held and then denied, expired or superseded) and the change's own
  earlier records (a re-registration of the same commit) are not read, and a newer registration that names only other
  objects does not hide it. For each model field that record names, the core fills `from` with the value recorded
  there. The reason then reads `InferenceService ns/name: model changed from "s3://…/v2" to "s3://…/v3"
  (/spec/predictor/model/storageUri; from the model last registered, ch-…)`, or `last recorded in record-only mode, ch-…`
  when the record was a record-only one. No such record, none naming the field, or the same value: `model is` as above.
  The read is bounded: it looks only at the target's newest 500 registrations that carry `serving_models`
  (`store.LatestModelWindow`), so an object last named further back also reads `model is`. The tier and the hold do not
  depend on this read.
  A `from` the verifier sent is never replaced. The filled `from` is stored on the change's objects like any other.

**Unknown cluster-scoped kinds.** A changed object with no namespace whose kind no table names (not a tier-3 kind, not a kind
in `opclass.json`) is tier 2 by default, as before. `CLEARANCE_UNKNOWN_CLUSTER_TIER=3` (chart value
`gate.unknownClusterScopedTier: 3`) makes it tier 3, rule `cluster-scoped:unknown-kind`, for platforms that are mostly
cluster-scoped configuration. A `clearance.yaml` cannot lower it. The OpenShift values preset sets 3 (the preset ships with
the OpenShift chart work).

**Raising a kind from a repo.** A repo's `clearance.yaml` raises a kind or a field with the same keys as any other:

```yaml
tiers:
  3:
    kinds: ["serving.kserve.io/InferenceService", "route.openshift.io/Route"]   # group/Kind, or a bare Kind
    fields: ["nvidia.com~1gpu"]                                                  # a JSON-pointer fragment ("/" is ~1)
```

It can only add; it cannot lower a kind below the baseline.

## Register from GitLab CI (Built; live check not run) {#register-from-gitlab-ci-os-9-built-live-check-not-run}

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
`repo#pr@head`; a change stored under such an id keeps it ([upgrade.md](../upgrade.md)). The same request registered
again computes the new id, so it is not answered with that stored change: a change denied before 0.69.1 is not
returned to it, and the registration opens a new change that is classified again and must be decided again (a
denial by a person included). No lookup under the old id is made.

`POST /v1/clearances` answers a registration with the change stored under its id only when that change is of the
same kind (a definition release and a manifest tree of one commit, app, environment and cluster have one id; the one
registered first keeps it), of the same agent when it is a definition release (the id does not name the agent, so release each agent
from a pull request of its own), of the same app, environment, cluster and repository (not compared for a saved Terraform plan, whose id is per plan), and,
when the change is decided (not holding), of the same bound tree digest (a placeholder digest on either side is not
compared). A saved plan must also be described as doing the same
([below](#hold-release-and-outcome-for-a-plan-g-tf-2-built)). Otherwise it is refused `DG-CHANGE-MISMATCH` (409) and nothing is registered or recorded. A holding change
re-registered with another bound tree takes the new request and its tree (the digest, subject, paths and objects)
and is classified again, so it is cleared, and later matched by tree, as the tree it names. An approval clears the
tree it was given for: the approvals the change had are set aside (kept in its history with the reason, recorded as
`deploy.people`, and not counted), so the new tree needs its full requirement again, and a person whose approval was
set aside this way may approve the new tree. A holding change denied because the new request's `clearance.yaml`
loosens the baseline takes the new tree too, so the denial describes the tree it denied and the same request again
is answered with it.

A registration that changes the decision on a holding change (its state, its tier or who must clear it) is recorded as a
`deploy.request` of its own, whose principal is the verifier that sent it and whose result begins `registered again:`. One
that changes none of them writes no record.

## The manifest-tree digest (Built)

A change binds to what will be applied through one digest, the **manifest-tree digest** of the rendered "after"
tree. `clearance register` computes it from `--after`, a CI check that registers changes computes the same value
for the same render, and the Argo CD plugin is to stamp the same value; the core keeps it as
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
a parity test holds the Go to them. Before the terraform-plan subject, `clearance register` hashed the canonical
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

**A placeholder does not change a held tree.** When a holding change has a rendered tree and is registered again with a
placeholder, the core answers with the change as it stands, whatever the rest of the registration says: its tree, objects,
owner, checks, tier and approvals stay, and it is neither cleared nor denied. Only the people that the registration names are
added to [the people behind the change](people.md#the-people-behind-a-change-built). The other way round, a change that is held on a placeholder takes a
rendered tree when it is registered with one, and is tiered again for that.

`clearance register` itself refuses an `--after` that holds no manifests (exit 2) rather than send the empty tree.

The manifest-tree digest is the `tree/1` root function of the [generic change description](../change-description.md):
the definition above, unchanged, implemented once in `internal/describe` (`Tree1`) and called by
`render.TreeDigest`.

## The terraform-plan subject {#the-terraform-plan-subject-g-tf-1}

Status: **Built** in the core (classification, the request and the record); the hold, release and outcome on the
core API are in the next section (Built). The CLI and CI step that post it are `clearance hold`, `release` and `report`
([docs/terraform-gate.md](../terraform-gate.md), Built); detection of applies that went around the gate come next.

A change's **subject** is what it binds to. Beside the Kubernetes object diff (kind `manifest-tree`, described by
`treeDigest` and `objects`) and an agent definition's release (kind `definition`), a change can now be a saved
Terraform plan. The verifier sends it as the request's `subject` (`schemas/change-request.schema.json`, the whole
request's schema; `POST /v1/clearances` from a verifier, `CLEARANCE_VERIFIERS`, or from a GitHub Actions workflow's
OIDC token, which registers for its own repository only, `DG-REPO`). A release of an agent's definition lists no objects:
a request with a `definition` and a non-empty `objects` is refused (400), as one with a plan is:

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
  changes have one description whatever their kind, the core keeps the summary it derives from `resources`, never the caller's: the caller's is only compared
  with it (the stored `destroyedAddresses` are in resource order). See
  [the generic change description](../change-description.md).
- `targeted` says the plan was made with `-target`.
- With a plan subject, `cluster` and `treeDigest` may be omitted (a `treeDigest` that is not the plan's digest is
  refused), `objects` must be empty and `definition` absent. The change's `tree_digest` is `planDigest`, so the
  provider protocol's outcome check reads the same field for both kinds.
- Every digest is sha256 (bare hex or `sha256:`); a placeholder plan, plan-JSON or variable-set digest is refused
  `DG-UNBOUND`. **Secret variable values are never sent or stored:** the record carries the redacted plan JSON's
  digest and the variable set's hash; `fields` are attribute names, never values.

**The Terraform baseline** (`GatePolicy`: `TFTier3Types`, `TFTagFields`), the maximum over the plan's resource
changes (no-op and read entries are skipped) and its paths (the path rules apply: a `clearance.yaml` in the infra
repo is tier 3). The table is the rules of the embedded kind `terraform-plan`
(`internal/kinds/builtin/terraform-plan.json`), run by the same engine as a kind loaded from a pack: `clearance kinds
lint` runs its fixtures. Each resource change gives one reason, the first item rule that fires on it (the rules are
in order of tier), or `tf:<action>` at the default tier 2 when none fires. A policy that sets other `TFTier3Types`,
`TFTagFields` or tier-2 types (a `clearance.yaml`'s `workspaces.tiers`) replaces the `tf-type` rows and the
`tf:tag-only` fields of the kind, so it has exactly the effect it had. The core sets the fact `protected` itself; a
caller's value is never read.

| Rule | Tier | Reason (subject, rule) |
|---|---|---|
| destroy (`["delete"]`) | 3 | the address, `tf:destroy` |
| replace (`delete`+`create`, either order) | 3 | the address, `tf:replace` |
| any change to an IAM, security-group, network-ACL, KMS or database type, a tag included | 3 | the address, `tf-type:iam` / `security-group` / `network-acl` / `kms` / `database` |
| an update whose every changed attribute is under `/tags`, `/tags_all`, `/labels` or `/description` | 1 | the address, `tf:tag-only` |
| everything else (create, other updates, an update naming no attributes) | 2 | the address, `tf:create` / `tf:update` |
| a plan that changes nothing | 1 | `the plan`, `tf:no-change` |
| `-target` (`targeted`) or a `-replace` (`actionReason: replace_by_request`): one tier up, at least 2, at most 3 | +1, floor 2 | `the plan`, `tf:targeted`; the address, `tf:replace-requested` |

Then, as for manifests: an unknown proposer is denied (`DG-PROVENANCE`); a tier-1 plan clears by policy only with
`ci: pass` and `provenance` confirmed, not-agent or unattested (there is no `render` check for a plan), else it is tier 2
(`checks:...`); tier 2 holds for one owner, tier 3 for one owner and one outside person. Tier 3 is never cleared by
policy, so **a destroy never clears by policy**. The decision's `result` names the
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
`clearance kinds explain terraform-plan --table` prints this table as rule rows
([Rule tables](../change-description.md#rule-tables-sdk-13)); a test checks the two agree.

**Protected workspaces.** A Terraform change is protected by its environment, as a GitOps change is: the core decides
from `gate.protectedEnvironments`, a request that says `protected: false` is refused (`DG-PROTECTED`), and a change to
an environment the deployment does not protect is cleared at tier 0 (`unprotected`) before the plan is read. A change
to a protected environment is classified as a plan in a protected workspace, always: the destroy and replace rows
above apply to every plan that reaches classification. `clearance.yaml` gains a `workspaces:` block, tighten-only
like the gitops tiers. **`workspaces.protected` (served as `protectedWorkspaces`) is accepted and currently has no
effect:** it never changes a tier ([issue 526](https://github.com/jfillman/clearance/issues/526)). Do not rely on it. `tiers` does work.

```yaml
workspaces:
  protected: ["network/*", "prod"]        # accepted, currently no effect (issue 526)
  tiers:
    "3": {types: ["aws_route53_*"]}       # more tier-3 types (reason tf-type:clearance.yaml)
    "2": {types: ["aws_vpc"]}             # types whose tag-only update is still tier 2 (tf-type:tier2)
```

Anything else in the block (an `unprotected` list, `tiers` 0 or 1, a key other than `types`, a value that is not a
list of strings, a `types` glob over 256 characters) is `DG-POLICY`, and, as for the gitops block, the change is denied by policy rather than the file
ignored. Approvers and the TTL are the file's top-level `approvers` and `ttlDays`, shared by both kinds.

**The record.** The change on record (`GET /v1/clearances`, `/v1/clearances/{id}`) carries `subject`: the request's
plan subject plus `digests` (`sha256` = the plan, `planJson`, `variableSet`, `gitCommit` = the head). Each
`deploy.*` record's subject is `{kind: terraform-plan, name: app/env, digests}` (claimed: the verifier described the
plan). A manifest change's subject is `{kind: manifest-tree, digests: {sha256, gitCommit}}`, a definition release's
`{kind: definition, name: <agent>, digests}`; a change stored before the terraform-plan subject reads back as `manifest-tree` from its
`tree_digest`. clearance-api returns the stored change as it is, so the list shows `subject.kind` for every change
registered by 0.31.0 or later (and for older ones once they are written again). A cleared plan's clearance token
has `subjects.kind: terraform-plan` and binds the plan's digest as `subjects.plan_digest` (no `tree_root`).

## Hold, release and outcome for a plan (Built) {#hold-release-and-outcome-for-a-plan-g-tf-2-built}

Status: **Built** in the core (`internal/gate/outcome.go`, `terraform.go`, `request.go`); its caller is
`clearance hold`, `release` and `report` ([docs/terraform-gate.md](../terraform-gate.md), Built); the example workflow is a two-job one ([terraform-gate.md](../terraform-gate.md#a-two-job-workflow-g-tf-4-draft), Draft).

**Registration is idempotent by repository, workspace and plan.** A terraform-plan change's id is `ch-` and the first
16 hex of sha256 over the JSON array `["terraform-plan", repo, backend, key, name, planDigest]`, not the
[change id](#the-change-id) of a manifest tree. The same saved plan registered again (a re-run, another job, the merge commit) is the same change:
a holding one is re-evaluated with the new checks, a decided one returned as it stands, with one
`deploy.request` unless the decision changes ([the change id](#the-change-id)). One plan does one thing, so each registration
must list the same resources (in any order, with the same actions, fields and action reasons) and the same `targeted`. One that
does not is refused `DG-CHANGE-MISMATCH` (409), which names the verifier that registered the plan first, and the stored change stays as it is: make a new plan. The
change keeps the app, environment and cluster it was registered for first. A registration for others
keeps the change's owner group, and is judged as protected when either of the two environments is. A plan that was cleared because its environment is not protected does not answer a
registration for a protected one (`DG-CHANGE-MISMATCH` too). A [verifier bound to an app](people.md#the-people-behind-a-change-built)
may register the plan again only when the plan is for its app or a verifier of its app registered it first (`DG-VERIFIER-APP`, 403).
Another workspace, state key or plan is another change, so two workspaces planned at one commit no longer collide.
Superseding is unchanged: a new head on the same pull request supersedes the heads still holding.

**The hold is 24 hours.** A plan goes stale as the state moves, so a terraform-plan change expires one day after it
is registered (`GatePolicy.PlanTTLDays`, `DefaultPlanTTLDays = 1`; `GET /v1/clearance-policy` serves
`terraform.ttlHours: 24`). A gitops change keeps the 7-day TTL. A `clearance.yaml` `ttlDays` still only shortens:
the plan's TTL is the shorter of the two. The expiry loop writes `deploy.expire` (`result: "not cleared within 24
hours"`, principal `policy`), and the token horizon follows the same TTL after the clear.

**Waiting and release.** There is no plan-specific wait route: the provider long-polls the core's
`GET /v1/clearances/{id}/wait?state=holding&timeout=60` as the registering principal, and on `cleared` the answer
carries the clearance token, whose `subjects.kind` is `terraform-plan` and `subjects.plan_digest` the plan's digest
(`token.Expect.PlanDigest` refuses a token for another plan). The release step re-hashes the saved plan and applies
only when it equals the cleared digest.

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
- on a mismatch also writes **`deploy.exception`** of kind `digest-mismatch`, in the gate's exception shape: `exception {kind,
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

**A mismatch takes the clearance away.** In the same transaction as the two records, the change moves from
`cleared` to `exception` along the gate's state machine (`gate.Transitions`), its `ended` names the `deploy.exception`
(seq, tool, kind `digest-mismatch`), and its token is revoked: a `deploy.revoke` record, "token revoked: exception:
digest-mismatch". A GitHub deployment of it is then rejected. A matched outcome leaves the change `cleared` with its
token live until its horizon. A second outcome is `DG-STATE` either way (the change has an outcome, and a mismatched
one is no longer cleared). The core writes this exception itself, so it is not checked by `gate.CheckReport` and is
not tagged with a break-glass window: a plan names no cluster.
