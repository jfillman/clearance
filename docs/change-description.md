---
summary: "The one shape for describing any change, the clearance.kind/v1 format for subject kinds as data, the root functions and the golden vectors."
brief: >-
  A subject kind is what a change binds to: a rendered manifest tree, a saved Terraform plan or a database
  migration. SDK-1 gives a change one shape, the change description, whatever its kind, and makes a kind a
  document of a schema and CEL, never an executable. The page defines the description, the versioned root
  functions available to rules, canonicalization with golden test vectors, and the clearance.kind/v1 format.
  Today the core tiers only its two built-in kinds, manifest-tree and terraform-plan, through the description.
  Loading kinds from signed policy bundles, the Go gate SDK, conformance per kind, the generic CLI gate and the
  CEL library are not built yet, so a third party cannot add a kind.
audience: [author]
depth: 3
component: sdk
ids: [SDK-1]
---

# The change description and subject kinds

Status: **Built** (SDK-1): the description, the `clearance.kind/v1` format, the root functions and the golden
vectors, and the built-in kinds tiered through the description. **Not built yet:** loading kinds from signed policy
bundles and their trust rules, protected targets (SDK-2); conformance per kind
(SDK-4); the generic CLI gate (SDK-8). **Built (SDK-9, beta):** the CEL library, `clearance kinds lint`,
`clearance gate test` and `POST /v1/clearance-policy/explain`. **Built (SDK-3, beta):** the Go gate SDK
([gate-sdk.md](gate-sdk.md)). Until SDK-2, the core tiers only its built-in kinds,
`manifest-tree` and `terraform-plan`, and a third party cannot add one.

A **subject kind** is what a change binds to: a rendered manifest tree, a saved Terraform plan, a database
migration. (Glidepath's **change kinds**, which pick the CI gates a pull request runs, are a different thing; this
page means subject kinds throughout.) Until SDK-1 the subject kinds were a closed list in the core's code. SDK-1
makes a change one shape whatever its subject kind, and a subject kind a document: a schema and CEL, never an
executable.

## Names from the product domain

Two names in this format come from Clearance's product domain, `clearancehq.dev` since 0.75.0. Both derive from N-7's one
product-domain setting, `internal/product` ([the product domain](product-domain.md)):

- **The schema base URL**, `schemas.SchemaBase` = `product.Default().SchemaBase()`, now `https://clearancehq.dev/schemas/`.
  The `$id` of `change-description.schema.json`, `kind.schema.json` and the other schemas in `schemas.SDK1Schemas` is
  `SchemaBase + name + "/v1.json"`, and the contract's `x-clearance-published-schemas` is read from those files.
  `TestTheSchemaIDsComeFromTheBase` and `TestContractIsCurrent` fail when either drifts from the setting.
- **The first-party kind prefix**, `kinds.FirstPartyPrefix` = `product.Default().KindPrefix()`, now `dev.clearancehq.`.

Before 0.75.0 both were placeholders under the legacy names. The schemas published before SDK-1 (the evidence record's,
for one) keep their own `$id`.

## The description

`schemas/change-description.schema.json` (`clearance.change-description/v1`), `internal/describe`, and in the core's
contract as the `DescribeDescription` component (listed under `x-clearance-published-schemas`;
`TestPublishedSchemasMatchTheContract` holds the two equal):

```json
{
  "subject": {"kind": "io.example.db-migration", "version": 1, "rootFn": "merkle/1",
              "root": "<sha256>", "facts": {"engine": "postgres"}},
  "target": {"scope": "db-main", "environment": "prod"},
  "items": [
    {"type": "table", "id": "public.users", "op": "update", "fields": ["/columns/email"],
     "attrs": {"rows": 1200}, "hash": "<sha256 of the item's redacted content>"}
  ],
  "source": {"repo": "example/migrations", "commit": "<40 hex>", "pr": 3},
  "describedBy": {"provider": "example-gate", "version": "1.0.0"}
}
```

| Member | What it is |
|---|---|
| `subject.kind`, `subject.version` | The subject kind (reverse-DNS, `io.acme.db-migration`; the built-in kinds keep their names) and the kind's version. |
| `subject.rootFn`, `subject.root` | The root function the kind declares and the root it gives (bare lowercase hex sha256). |
| `subject.facts` | Change-level facts the kind's `subjectSchema` declares: Terraform's workspace, versions, `-target`. |
| `target` | `scope` (a cluster, an account, a database; empty when there is none), `environment`, and `app`, whose owner group clears the change. |
| `items[]` | One per thing the change touches: `type` (as the kind's `itemTypes` name it), `id` (unique per type), `op` (`create`, `update`, `delete`, `replace`, nothing else), `fields` (JSON pointers of what an update changes: names, never values), `attrs` (only what the kind declares for the type), `hash` (the item's content hash, when there is one). |
| `source` | The repository, the commit, the base, the pull request (0 or absent: a pushed commit). |
| `describedBy` | The provider that described the change, and its version. `clearance-core` means the core mapped a built-in kind's request. |

**The core derives every summary from the items** (create, update, delete and replace counts, and the ids deleted)
and never takes one from a caller, so a summary cannot say something the items do not. Parsing is strict: unknown
members are refused, and so is an item listed twice. An optional member is absent or has a value: `null` is refused,
as the schema refuses it. `fields` are RFC 6901 JSON pointers (`~` only as `~0` or `~1`). A number with no finite
value (`1e400`) is refused. Facts and attrs are hashed in the form they are written in (a Go `float64(1)` hashes as
the `1` it serializes to), so a `merkle/1` root a gate computes is the root the core recomputes. (`tree/1` and
`plan/1` roots are carried: the core checks their form only, as the table below says.) Kind versions run from 1 to
1048576. Limits: 2000 items (a larger change will page its items;
`merkle/1` makes that possible, paging is not built), 400 fields per item, 64 attrs and 64 facts.

## Root functions

A subject's root is computed by the root function its kind declares, and the description names it. A kind changes
its root function only through a new kind version, never in place, so a recorded root keeps its meaning.

| Root function | Kinds | Root | Recomputed by the core |
|---|---|---|---|
| `merkle/1` | every new kind | `sha256("clearance.subject/v1" ‖ M ‖ F)` | yes, from the items and facts |
| `tree/1` | `manifest-tree` | the [manifest-tree digest](gate/subjects.md#the-manifest-tree-digest-built), unchanged | no: it is the digest of the whole render, the items are the objects that change |
| `plan/1` | `terraform-plan` | `planDigest`, the sha256 of the saved plan file, unchanged | no: the core holds no plan file |

**`merkle/1`**, byte for byte:

1. Each item's digest is the sha256 of the canonical JSON (below) of the item with all six members present:
   `{"attrs": {}, "fields": [], "hash": "", "id": ..., "op": ..., "type": ...}` when empty. An absent member and an
   empty one hash the same.
2. `M` is the RFC 6962 Merkle tree hash over the item digests sorted byte-wise, each taken as an RFC 6962 leaf
   (`sha256(0x00 ‖ digest)`; interior nodes `sha256(0x01 ‖ left ‖ right)`; no items: `sha256("")`). The order a gate
   lists items in does not matter; two items with one digest are refused.
3. `F` is the sha256 of the canonical facts, or of `{}` when there are none.
4. The root is the hex sha256 of the 20 ASCII bytes `clearance.subject/v1`, then the 32 bytes of `M`, then the 32
   bytes of `F`.

An item's inclusion is proved against a cleared root by its index among the sorted digests, the tree size, the RFC
6962 audit path, and `F` (`Description.ProveItem`, `describe.VerifyItem`). A platform that enforces per item, such as
admission, holds only the item and its proof. Per-item enforcement itself is not built (it is W-34 X3's).

## Canonicalization and the golden vectors

`merkle/1` (item digests and the facts digest) and the evidence chain hash `internal/canon`'s canonical JSON: Python's
`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`, keys sorted by code point, floats as
Python's `repr`, only `"`, `\` and control characters escaped. It is the reference. The built-in roots do not use it:
`tree/1` hashes each object's ASCII-escaped canonical JSON ([the manifest-tree digest](gate/subjects.md#the-manifest-tree-digest-built)),
and `plan/1` hashes the saved plan file's bytes.

`schemas/vectors/canon-v1.json` and `schemas/vectors/merkle-v1.json` are the golden vectors every SDK, in any
language, must reproduce byte for byte: canonical JSON and its sha256 for inputs given as JSON text (number literals
are part of a case), and for `merkle/1` the item digests, `M`, `F`, the root and every item's inclusion proof.
`internal/describe` checks them in Go; `clients/python/tests/test_vectors.py` checks them again in Python from the
standard library alone, written from this page. A vector is added, never changed: a changed value breaks every SDK.

## `clearance.kind/v1`

`schemas/kind.schema.json`, `internal/kinds`. A worked third-party kind:

```json
{
  "apiVersion": "clearance.kind/v1",
  "name": "io.example.db-migration",
  "version": 1,
  "root": "merkle/1",
  "defaultTier": 1,
  "itemTypes": [
    {"type": "table", "attrs": {"type": "object", "additionalProperties": false,
                                "properties": {"rows": {"type": "integer", "minimum": 0}}}},
    {"type": "index", "ops": ["create", "delete"]},
    {"type": "grant.*"}
  ],
  "subjectSchema": {"type": "object", "additionalProperties": false, "required": ["engine"],
                    "properties": {"engine": {"enum": ["postgres", "mysql"]}, "targeted": {"type": "boolean"}}},
  "itemRules": [
    {"name": "db:drop", "types": ["table"], "when": "item.op == 'delete'", "tier": 3, "class": ["data-integrity"]},
    {"name": "db:index", "types": ["index"], "when": "true", "tier": 2}
  ],
  "changeRules": [
    {"name": "db:targeted", "when": "has(change.subject.facts.targeted) && change.subject.facts.targeted", "raise": 1, "floor": 2}
  ],
  "consistency": [
    {"name": "db:engine", "expr": "has(change.subject.facts.engine)", "message": "the engine is named"}
  ],
  "tests": [
    {"name": "a drop is tier 3",
     "description": {"subject": {"kind": "io.example.db-migration", "version": 1, "rootFn": "merkle/1",
                                 "root": "c04546143ddc8ea0360e4afcae7d8dcab3380d776429c9f22d6645a0c2e8cb90",
                                 "facts": {"engine": "postgres"}},
                     "target": {"environment": "prod"},
                     "items": [{"type": "table", "id": "public.users", "op": "delete"}],
                     "source": {"repo": "example/migrations", "commit": "0123456789abcdef0123456789abcdef01234567"},
                     "describedBy": {"provider": "example-gate"}},
     "expect": {"tier": 3, "rules": ["db:drop"]}}
  ]
}
```

- **`name`** is reverse-DNS. `dev.clearancehq.*`, the reversed product domain, is reserved for first-party kinds
  (`kinds.FirstPartyPrefix`, from `internal/product`).
  `manifest-tree` and `terraform-plan` are the built-in kinds' names.
- **`root`** is `merkle/1` for every kind but the built-ins: `manifest-tree` version 1 declares `tree/1`, and
  `terraform-plan` version 1 declares `plan/1`.
- **`itemTypes`** lists the types an item may have, as fnmatch globs if needed (`aws_iam_*`), each with the ops it
  allows (default: all four) and the JSON Schema (2020-12) of its `attrs`, an object schema with
  `"additionalProperties": false`. A type with no `attrs` schema takes none. `"*"` is allowed only with a
  `defaultTier` of at least 2, so an unexpected type is never cleared by policy.
- **Items not in the kind are refused.** An item whose type the kind does not list, whose op is not one of the four
  (or not one its type allows), or whose attrs the schema does not declare, is refused `DG-UNBOUND`
  (`Compiled.Bind`). It is never given `defaultTier`, so a mapping bug cannot under-tier a change.
- **`subjectSchema`** is the JSON Schema of `subject.facts`, an object schema that refuses undeclared facts. A schema
  may not reference anything outside itself.
- **`defaultTier`** is the tier of a known item no item rule fires on: 1, 2 or 3, never 0.
- **`itemRules`**: CEL over `item` and `change`. An item's tier is the highest tier of the rules that fire on it, or
  `defaultTier` when none does. `types` limits a rule to some item types. `class` names operational classes from
  I-1's versioned list (checked at load by SDK-2).
- **`changeRules`**: CEL over the whole description. They run after the item maximum and only raise it. A rule with
  `tier` makes the change at least that tier (1 to 3). The rules with `raise` that fire then lift it by their largest
  `raise`, to at least their largest `floor`, at most 3. Terraform's "`-target`: one tier up, at least 2" is
  `{"raise": 1, "floor": 2}`. A change rule never lowers a tier, and the core invariants run last.
- **`consistency`**: CEL that must hold, or the description is refused with `message`.
- **`tests`**: fixture tests, a description and the tier and rules it must give, or the refusal it must get. SDK-9
  runs them. A fixture that expects a tier must carry a valid description of this kind, its version and its root
  function (checked at load). A refusal fixture may carry one that is meant to fail.
- **Schemas** (`subjectSchema`, `attrs`) are draft 2020-12 and refer only to themselves: another `$schema`, an
  embedded `$id`, or a `$ref` that is not `#...` is refused.
- **`builtin: true`** says the kind's tiers are the core's Go code, not rules. Only a built-in kind may say so, and
  then it has no rules. SDK-6 moves Terraform's tier table into rules and drops it.

`kinds.Parse` checks names, the root function, the types and globs, the schemas (they compile), tiers, the shape of
every rule, and rule names unique across the kind. It also compiles every rule's CEL with the library below and checks
each `class` against the operational classes in `internal/opclass/opclass.json` (`availability`, `privilege`,
`data-integrity`, `security-boundary`, `credential-exposure`, `model-change`; `none` is a result, not a class a rule
names). A kind whose CEL does not compile, is not a boolean, or names another class is refused `DG-KIND`, naming the kind
and the rule. Loading a kind from a signed pack and the trust rules for third-party signers are SDK-2.

### The CEL library (beta)

Rules are CEL over two variables: `item` (the item a rule tiers: `type`, `id`, `op`, `fields`, `attrs`, `hash`) and
`change` (the whole description: `subject` with its `facts`, `target`, `items`, `source`, `describedBy`), both JSON
objects. A fact or attr a description leaves out is an error in CEL when read, so guard it with `has(...)`: a rule that
errors at run time fires at tier 3, never lower. Beside CEL's own functions, five more, in `internal/kinds/cel`:

| Function | Result |
|---|---|
| `glob(s, patterns)` | `s` matches any fnmatch pattern of the list (the matcher of the rest of the core, case-sensitive) |
| `diffPointers(before, after)` | the JSON pointers (RFC 6901) at which two values differ, sorted: objects member by member, lists by position when the lengths are equal and as one value when not |
| `allUnder(pointers, prefixes)` | every pointer is a prefix or lies under one, by whole tokens (`/a/b` is under `/a`, `/ab` is not); **true for no pointers**, as CEL's `[].all()` is |
| `sha256(bytes \| string)` | the bare lowercase hex digest, the form a description's roots and hashes take |
| `redact(value, keep)` | the value's structure with every scalar not at or under a `keep` pointer replaced by `"(redacted)"`: the Terraform gate's redaction (`internal/tfplan`), as a function of the pointers it keeps |

**Bad input is an error, never a boolean.** An argument of the wrong shape (a non-string in a pattern list), or over a bound
(100,000 values in one argument, 10,000 pointers, 256 prefixes or keep pointers), makes the rule fail to evaluate, and
the rule then fires at tier 3. So `!glob(...)` cannot become true on a bad list and clear a change.

**The empty-list trap.** `diffPointers` of two equal values is `[]`, and `allUnder([], safe)` is true, so
`allUnder(diffPointers(item.attrs.before, item.attrs.after), ["/replicas"])` is true for an update whose real change is
outside the attrs you compared. Write `size(p) > 0 && allUnder(p, safe)`, for example
`size(diffPointers(a, b)) > 0 && allUnder(diffPointers(a, b), ["/replicas"])`.

Each function has a cost estimate and a runtime cost; an expression is limited to `MaxCost` (1,000,000) cost units and
`MaxCEL` stays 4096 characters.

### Fixture tests, explain, lint and test (beta) {#explain-lint-and-test-beta}

`tests` fixtures are `{name, description, expect}` with `expect` a `tier` (and, optionally, the exact `rules` that fire)
or a `refused` code (`DG-UNBOUND` for a description the kind cannot bind, `DG-CONSISTENCY` for a failed check).
`Compiled.Evaluate` runs a kind's rules over a description: each item's tier is its highest firing item rule's, or
`defaultTier`; the change's is the items' maximum, raised by the change rules; the repository's overrides and the core's
invariants are the core's, after it.

- `clearance kinds lint <pack.json>...` checks a pack offline: the schema, the CEL of every rule, the classes, and runs
  the fixtures. Exit 0 only when every pack passes, 1 when one fails, 2 on a usage error.
- `clearance gate test --kind <pack.json> --input <description.json>` binds a description to a pack and prints each
  item's tier and the rules that fired, with no core. A built-in kind's tiers are the core's Go code, so for those it
  prints the bound items and says the tiers are not evaluated here.
- `POST /v1/clearance-policy/explain` takes a description and returns `{kind, version, tier, reasons, scope}`: the tier
  the core's baseline rules give it and every rule that set one, each with the subject it fired on. It answers for
  `manifest-tree` and `terraform-plan` (another kind is `DG-UNBOUND` until packs load) and an environment the core does
  not protect gives tier 0, reason `unprotected`, as a registration would. Protection is decided exactly as at
  registration: `CLEARANCE_PROTECTED_ENVIRONMENTS`, plus the app/environment pairs the cluster's agent reported (the
  target's `app`; with no `app`, any pair in the environment), and a store that cannot be read counts as protected.
  It is stateless and writes no record. It does not include a repository's `clearance.yaml`, the changed paths, the
  proposer or the checks, which only a registration has. Callers: a person, or a delegate naming one. The core serves
  it (clearance-api's reads take no body), from its own baseline policy, so a hosted recorder, which decides nothing,
  answers `501 not-in-this-mode`.

**Two routes called explain.** `POST /v1/clearance-policy/explain` explains a change's tier: a change description in,
the tier and the rules that set it out. `GET /v1/policy/explain` is the agent policy's dry run: it says what the policy
would decide for an agent's tool call. They share a name and nothing else.

## The built-in kinds on the description

The embedded first-party kinds are `internal/kinds/builtin/manifest-tree.json` and `terraform-plan.json`. A verifier
still registers in the request it always sent (`schemas/change-request.schema.json`). The core maps the request onto a
description (`internal/gate` `Describe`) and tiers its items:

| | manifest-tree | terraform-plan |
|---|---|---|
| item | an object the change adds, changes or removes (`create`, `update`, `delete`); an object listed as `unchanged` is in the tree, not the change, and is not an item | a resource change; `no-op` and `read` change nothing and are not items |
| `type`, `id` | `apiVersion/Kind`, `namespace/name` (the name alone when cluster-scoped; `/` and `~` inside a part are escaped as in a JSON pointer, `~1` and `~0`, which no real object needs) | the resource type, the address |
| `op` | `added`, `changed`, `removed` as `create`, `update`, `delete` | `delete` for a destroy, `replace` for either replace order |
| `attrs` | `images`; `digest` only when the object's digest is not a bare sha256 (a sha256 is the item's `hash`) | `actions` (Terraform's list), `actionReason` |
| facts | none | `workspace`, `versions`, `targeted`, `planJsonDigest`, `variableSetDigest` |
| root | `tree/1`: the request's `treeDigest` | `plan/1`: `planDigest` |

There is no behaviour change. `testdata/golden/subjects.jsonl` holds 56 manifest-tree and terraform-plan
registrations recorded at v0.57.3, before the mapping: each one's tier, decision, reasons, why, requirement, change id,
recorded subject and token subjects. `TestSubjectCorpus` replays them through the mapping and fails on any
difference. `TestTheBuiltinKindsMapOntoTheDescription` checks that every mapped description is valid, matches the
schema, binds to its built-in kind and maps back to exactly what tiering reads. The one visible difference: a
terraform-plan change stores the summary the core derives, so its `destroyedAddresses` are in resource order rather
than the order the caller sent. The caller's summary is still required and still refused when it differs.

An agent definition's release (`definition`) is not on the description. `review.Classify` tiers it as before.

The evidence record's subject (`{kind, name, digests}`) is unchanged. For a built-in kind the root function is fixed
by the kind and its version 1, so a record names it implicitly. The record field for the kind's version and pack
digest is SDK-2's.

### Replaying a chain

`TestReplayStoredChanges` re-describes and re-tiers a live core's recorded changes. Export the changes table and
point the test at it:

```sh
psql "$DSN" -Atc "select record from changes" > changes.jsonl
CLEARANCE_SUBJECT_REPLAY=$PWD/changes.jsonl go test -run TestReplayStoredChanges -v ./internal/gate
```

Every manifest-tree and terraform-plan change must give its stored root, tier and reasons under the lab baseline. A
change registered with a `clearance.yaml` or a provenance reason is skipped and counted, because neither is stored in
full. A change re-tiered under an older baseline shows as a difference to read, not as a mapping failure. The replay
over hangar-dev's and hangar-prod's recorded changes is still owed. Then `clearance chain verify` over the same chain
(SDK-1 writes nothing to it).
