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
vectors, and the built-in kinds tiered through the description. **Built (SDK-9, beta):** the CEL library,
`clearance kinds lint`, `clearance gate test` and `POST /v1/clearance-policy/explain`. **Built (SDK-3, beta):** the Go
gate SDK ([gate-sdk.md](gate-sdk.md)). **Built (SDK-2, beta):** kinds loaded from signed packs, their signers, rule
evaluation for a registered change, kind-qualified protection, `tiers.N.items` overrides and the `kind` record field
([Kind packs](#kind-packs-sdk-2-beta)). **Built (SDK-8, beta):** the generic CLI gate, `clearance gate hold`, `release`,
`report` and `run` with a `gate.yaml` ([cli-gate.md](cli-gate.md)). **Built (SDK-13):** rule tables (`rows`, beta),
`clearance kinds fmt` and `clearance kinds explain --table` (beta), mapping presets and `clearance gate init`
(experimental) ([Rule tables](#rule-tables-sdk-13)), and conformance per kind (SDK-4, beta: [the test kit](gate-sdk.md)).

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
| `items[]` | One per thing the change touches: `type` (as the kind's `itemTypes` name it), `id` (unique per type), `op` (`create`, `update`, `delete`, `replace`, nothing else), `fields` (JSON pointers of what an update changes: names, never values), `attrs` (only what the kind declares for the type), `hash` (the item's content hash, when there is one), `valueDigests` (SDK-11, experimental: JSON pointer to the sha256 of the canonical after-value of each field the kind declares in `itemTypes[].values`, `"present"` for a sensitive one; a readback compares the target with them, [cli-gate.md](cli-gate.md#readback-and-drift-sdk-11-experimental)). |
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
   empty one hash the same. `valueDigests` is a seventh member only when it is non-empty, so an item without one hashes
   as it always did (vector "one item with value digests (SDK-11)").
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

Four files in `schemas/vectors/` are the golden vectors every SDK and gate, in any language, must reproduce byte for
byte:

| File | What a case holds |
|---|---|
| `canon-v1.json` | canonical JSON and its sha256, for an input given as JSON text (number literals are part of a case) |
| `merkle-v1.json` | for `merkle/1`: the item digests, `M`, `F`, the root and every item's inclusion proof |
| `tree-v1.json` (beta) | for `tree/1`: an artifact (base64 of a YAML stream of objects) and its root |
| `plan-v1.json` (beta) | for `plan/1`: an artifact (base64 of a saved plan file's bytes) and its root |

No value in a `tree/1` artifact reads differently under YAML 1.1 and 1.2. The `tree/1` vectors do not cover a float with
no fraction (`1.0`), an integer above 2^53, an empty stream, or the same object twice in one stream.

`internal/describe` checks the first two in Go, and `clients/python/tests/test_vectors.py` checks them again in Python
from the standard library alone, written from this page. `internal/gate/render` checks the other two, and the
conformance suite runs them through a gate ([provider protocol](provider-protocol/conformance.md#gate-sdk-4)). A vector is
added, never changed: a changed value breaks every SDK.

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
  `defaultTier` of at least 2, so an unexpected type is never cleared by policy. `values` (SDK-11, experimental) lists
  the fields whose after-values matter, `[{"pointer": "/checksum"}, {"pointer": "/password", "sensitive": true}]`: an
  item may carry `valueDigests` for those pointers only, a sensitive one as `"present"` and never a digest (a digest
  of a low-entropy secret can be brute-forced), anything else `DG-UNBOUND`.
- **Items not in the kind are refused.** An item whose type the kind does not list, whose op is not one of the four
  (or not one its type allows), or whose attrs the schema does not declare, is refused `DG-UNBOUND`
  (`Compiled.Bind`). It is never given `defaultTier`, so a mapping bug cannot under-tier a change.
- **`subjectSchema`** is the JSON Schema of `subject.facts`, an object schema that refuses undeclared facts. A schema
  may not reference anything outside itself.
- **`defaultTier`** is the tier of a known item no item rule fires on: 1, 2 or 3, never 0.
- **`itemRules`**: CEL over `item` and `change`. An item's tier is the highest tier of the rules that fire on it, or
  `defaultTier` when none does. `types` limits a rule to some item types. `class` names operational classes from
  I-1's versioned list (checked at load). It is optional. A change is recorded with the classes its fired rules name.
  When it has items and no fired rule names a class, or no rule fires, it is recorded as `availability`, the mapping's
  fallback, as a Kubernetes kind the mapping does not name is. It is `none` only when it has no items and no fired
  rule names a class.
- **`rows`** (beta): the rule table, rules written as rows instead of CEL ([Rule tables](#rule-tables-sdk-13)). Each row
  compiles to the item rule or change rule it is, so rows and CEL rules run in one evaluator.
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
  then it has no rules. `manifest-tree` says so. `terraform-plan` no longer does: since SDK-6 its tier table is its
  rules and fixtures ([The terraform-plan subject](gate/subjects.md#the-terraform-plan-subject-g-tf-1)).

`kinds.Parse` checks names, the root function, the types and globs, the schemas (they compile), tiers, the shape of
every rule, and rule names unique across the kind. It also compiles every rule's CEL with the library below and checks
each `class` against the operational classes in `internal/opclass/opclass.json` (`availability`, `privilege`,
`data-integrity`, `security-boundary`, `credential-exposure`, `model-change`; `none` is a result, not a class a rule
names). A kind whose CEL does not compile, is not a boolean, or names another class is refused `DG-KIND`, naming the kind
and the rule. A kind from a third party loads from a signed pack ([Kind packs](#kind-packs-sdk-2-beta)).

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
  the fixtures. A rule with no `class` is a warning, not a failure. Exit 0 only when every pack passes, 1 when one
  fails, 2 on a usage error.
- `clearance gate test --kind <pack.json> --input <description.json>` binds a description to a pack and prints each
  item's tier and the rules that fired, with no core. For `manifest-tree`, whose tiers are the core's Go code, it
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
  answers `501 not-in-this-mode`. It explains one description over 64 KiB at a time. Another one waits for it, and is a `503`
  with `Retry-After` after 5 seconds.

**Two routes called explain.** `POST /v1/clearance-policy/explain` explains a change's tier: a change description in,
the tier and the rules that set it out. `GET /v1/policy/explain` is the agent policy's dry run: it says what the policy
would decide for an agent's tool call. They share a name and nothing else.

### Rule tables (SDK-13) {#rule-tables-sdk-13}

**Beta:** `rows`, `clearance kinds fmt` and `clearance kinds explain --table`. **Experimental:** the mapping presets
and `clearance gate init`.

A kind's `rows` are its rules as a table a reviewer can read. A row names its conditions under `when`, all of which
must hold, and gives either a `tier` or a `raise` with an optional `floor`:

```json
"rows": [
  {"name": "db:drop",     "when": {"type": ["table"], "op": ["delete"]}, "tier": 3, "class": ["data-integrity"]},
  {"name": "db:tag-only", "when": {"op": ["update"], "fieldsUnder": ["/tags", "/comment"]}, "tier": 1},
  {"name": "db:targeted", "when": {"fact": {"targeted": true}}, "raise": 1, "floor": 2}
]
```

| `when` | Holds when |
|---|---|
| `type` | the item's type matches one of the fnmatch globs |
| `op` | the item's op is one of these |
| `fieldsUnder` | the item names at least one changed field, and every one is at or under one of these JSON pointers (an update naming no fields does not match). This is the meaning for a row that lowers a tier (Terraform's tag-only). It differs from `clearance.yaml` `tiers.N.items` `fields`, which raises and matches when *any* field is under: a `fieldsUnder` row above `defaultTier` misses an item that also changes another field, and `kinds lint` warns about one |
| `attr` | each named attr of the item equals the value (a string, a boolean or an integer); an attr the item leaves out does not match |
| `fact` | each named fact of the description equals the value; a fact the description leaves out does not match |

- **A row with `tier` is an item rule.** It tiers every item it matches, exactly as an `itemRules` entry does: an
  item's tier is the highest of the rules that fire on it, or `defaultTier`.
- **A row with `raise` is a change rule.** It lifts the change when its facts match and, if it names any item
  condition, when at least one item matches them. `raise` and `floor` work as in `changeRules`.
- **One evaluator.** `kinds.Parse` compiles each row to the CEL an author would write (`fieldsUnder` becomes
  `has(item.fields) && size(item.fields) > 0 && allUnder(item.fields, [...])`; a fact becomes
  `has(change.subject.facts) && "k" in change.subject.facts && change.subject.facts["k"] == v`), then checks it as any
  rule: names unique across rows and rules, classes from `opclass.json`, the CEL compiles. A kind may have rows and
  CEL rules side by side. A `builtin` kind (`manifest-tree`) has no rows, as it has no rules.
- **`clearance kinds fmt <pack.json>`** prints the pack with every rule that can be a row written as one. A rule
  becomes a row only when the row compiles to the rule's own CEL (compared as parsed CEL), so `fmt` never changes
  what a kind decides; any other rule stays CEL.
- **`clearance kinds explain <pack.json> --table`** prints the kind's rules as a Markdown table of item type, op,
  tier and why, a rule that is not a row with its CEL, then the default tier and the core's tier 1 for a change with no
  items. `clearance kinds explain terraform-plan --table` prints the Terraform baseline as rows
  (`gate.TerraformRows`, from the `GatePolicy`'s `TFTier3Types`, `TFTagFields` and `TFTier2Types`). The rows
  are the table as a reviewer reads it; a plan is tiered by the embedded kind's CEL rules (SDK-6), which also read the
  fact `protected`. A property test (`TestTheTerraformRowsAreTheCELAndTheGo`) checks that the rows, the same table
  written in CEL, the embedded kind and the Go table it replaced give the same tiers on every fixture.

**Mapping presets** (`internal/kinds/presets`, experimental) read the common shapes of a tool's dry-run output into
items, so a gate config's `map:` is usually one line:

| Preset | Output shape | Item |
|---|---|---|
| `operations` | a list of objects naming a type, an id and an action (`{"kind": "Deployment", "name": "web", "change": "MODIFIED"}`) | `type` and `id` are the named members joined with `/`; the op is the action (`added`, `modified`, `removed`, `destroy` and the like); a `no-op` or `unchanged` element is not an item. With `op`, every element has that op, and `where` keeps only the elements whose member has a value (a migration whose `state` is `Pending`; a string, a number or a boolean); an element without that member is an error |
| `diff` | a list of objects naming a type, an id and a `before` and an `after` | the op is `create` with no before, `delete` with no after, else `update` with `fields` the JSON pointers at which the two differ; two equal sides are not an item |

No value leaves a preset (`diff` and `where` compare values here): only the type, the id, the op and the changed pointers reach the item. An action
it does not know, or an element without its type or id, is an error, never a guess. A `where` value that no element has leaves no items, and a change with no items is tier 1,
which clears by policy: check its spelling (`pending` is not `Pending`), which the preset cannot do for you.

**`clearance gate init --tool <name> --sample <file>...`** (experimental) reads samples of a tool's output (JSON, or a
YAML stream for a `.yaml` file), proposes where the items are and the preset that reads them, and writes three things,
never replacing a file:

- `gate.yaml`, the gate config as the CLI gate loads it ([cli-gate.md](cli-gate.md), `clearance.gate/v1`):
  `provider`, `kind`, `target`, and `describe` with `input` (the first sample, so `clearance gate hold --dry-run` runs
  on it as written; replace it with the tool's dry-run `command`), `format`, `items` and `map` as a one-line preset.
- `pack.json`, a kind `com.example.<tool>` listing every item type seen, each with a starter row at tier 2 and
  `defaultTier` 2, never lower.
- `fixtures/<sample>.json`, one change description per sample, also the pack's fixture test: the description
  `gate hold --dry-run` gives.

The pack and the fixtures pass `clearance kinds lint` and `clearance gate test`, and the config passes
`clearance gate hold --dry-run`, as written. Set the tiers, then sign the pack.

```
clearance gate init --tool flyway --sample flyway-info.json --out gates/db
clearance kinds lint gates/db/pack.json
clearance gate test --kind gates/db/pack.json --input gates/db/fixtures/flyway-info.json
```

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
by the kind and its version 1, so a record names it implicitly. A record of a built-in kind carries `kind`
with an empty `pack_version` and `pack_digest`; a pack kind's carries its version and the pack's digest.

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

## Kind packs (SDK-2, beta) {#kind-packs-sdk-2-beta}

A third party adds a subject kind as a **kind pack**: one `clearance.kind/v1` document, or a JSON array of up to 100
of them, signed with Sigstore. The core loads only packs a listed signer signed. A pack never carries code: its kinds
are schemas and CEL, checked by `kinds.Parse` exactly as above.

### Signing a pack

The format is [ADR 0012](adr/0012-kind-packs-are-signed-in-toto-statements.md). The pack's Sigstore bundle sits
beside it, at `<pack>.sigstore.json`. The bundle is a DSSE envelope over an in-toto Statement v1 with these parts:
- the predicate type `https://clearancehq.dev/kind-pack/v1`;
- **exactly one subject**, whose `sha256` is the digest of the pack file's bytes in lowercase hex;
- a predicate that is a JSON object (`{}` is enough).

The core verifies it with the same code as `clearance attest verify`. It accepts a signature by a listed public key,
or a Fulcio certificate whose identity and issuer exactly match a listed keyless signer, with its Rekor entry, under
the configured trusted root. No public Sigstore root is built in, so a keyless signer needs
`CLEARANCE_KIND_TRUSTED_ROOT`.

With stock cosign (CI checks these commands against the release `tools/install-cosign.sh` pins) and a key pair from
`cosign generate-key-pair`:

```sh
digest=$(sha256sum pack.json | cut -d' ' -f1)
printf '{"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "pack.json", "digest": {"sha256": "%s"}}], "predicateType": "https://clearancehq.dev/kind-pack/v1", "predicate": {}}' "$digest" > statement.json
cosign attest-blob --key cosign.key --statement statement.json --bundle pack.json.sigstore.json \
  --use-signing-config=false --tlog-upload=false --yes
```

List the signer as `{"publicKeyFile": "cosign.pub"}`. Pass `--statement` rather than `--predicate`/`--type`:
cosign then writes a Statement v0.1, which the core refuses.

### Configuration

| Variable | Chart value | Meaning |
|---|---|---|
| `CLEARANCE_KIND_PACKS` | `gate.kindPacks` | Comma-separated entries: a pack file path, or `source:<name>`, a source of `CLEARANCE_BUNDLE_SOURCES` (the bundle at the same location with `.sigstore.json` appended). Unset: only the built-in kinds. |
| `CLEARANCE_KIND_SIGNERS` | `gate.kindSigners` | A JSON list of `{"publicKeyFile": "<PEM>"}` or `{"identity": "...", "issuer": "..."}`, matched exactly (no patterns). Required with `CLEARANCE_KIND_PACKS`. |
| `CLEARANCE_KIND_TRUSTED_ROOT` | `gate.kindTrustedRoot` | A Sigstore `trusted-root.json`; required with a keyless signer. |

**The start fails** on a pack file that has no bundle beside it, a pack no listed signer signed, one that claims a
reserved name (a built-in kind's, or any under `dev.clearancehq.` or `dev.clearance.`), two kinds with the same name,
or a kind `kinds.Parse` refuses. A `source:` entry follows the policy bundle rule: a source that does not answer
within `CLEARANCE_BUNDLE_SOURCE_WAIT` leaves its kinds unloaded (a change of one is refused `DG-UNBOUND`, never
cleared), and the core keeps fetching it. A missing bundle at a source (it answers the pack but not the
`.sigstore.json` beside it, a 404 included) counts as a source that does not answer: the core starts without that
pack's kinds and retries, rather than failing the start, because the fetcher is the one policy bundles use and treats
every failed fetch alike. Either way nothing of that kind is cleared. After the start the core re-reads every entry each minute. A pack that verifies and
parses replaces its last good copy. A pack that does not, or a set whose names would collide, is logged and the last
good set stays in force. **A rollback is refused:** a validly signed pack that holds a lower `version` of a kind than
the one in force is logged and not taken. The same version under another digest is a re-release and is taken. A
restart loads whatever the entries hold, so a pack you replace with an older one takes effect only at the next start.

### Registering a change of a pack kind

`POST /v1/clearances` takes `description`, a change description (`schemas/change-description.schema.json`) of a
loaded kind, in place of `subject`, `treeDigest`, `definition` and `objects`. `app`, `env`, `cluster` (`target.scope`),
`repo`, `head`, `base` and `pr` may be left out and are taken from the description; when sent they must agree with it.
A description of a built-in kind is refused: those still register in the request they always used. The core checks the
root (`DG-DESCRIPTION`), binds every item (`DG-UNBOUND`), runs the kind's `consistency` rules (`DG-CONSISTENCY`), all
before anything is written, then tiers it in this order:

1. **Item rules**: each item's tier is the highest of the rules that fire on it, else `defaultTier` (reason
   `default-tier`). A rule that errors at run time sets its item to tier 3.
2. The **maximum** over the items.
3. **Change rules**: `tier` sets a minimum; a rule that errors sets the change to tier 3. The reason names the rule
   and says it could not be evaluated, with the error.
4. **`raise` and `floor`** from the change rules that fired.
5. **`clearance.yaml` overrides** (`tiers.2.items`, `tiers.3.items`): each only raises.
6. **The core invariants**, as for every change: an unknown proposer, an agent's change at least tier 1, a tier-1
   change needs its checks and provenance, and a change with no items and nothing that tiers it is tier 1 (`no-items`).

The decision's reasons list every rule that fired, and the change keeps `firing`: each rule with its tier and its
operational classes. Those classes are the record's `operational_class`, or `availability` when the change has
items and no fired rule names one. The token's `subjects.kind` is the kind's name, `tree_root` its root and `target.cluster` the scope.

**A gate pins its kind and its cluster.** The root covers the items and the facts, but not the kind's name. So a
submitter could register the same items under another loaded kind with looser rules. The gate that applies the
change must check that the token names the kind it applies and the scope it applies to: `token.Expect` `Kind` and
`Cluster`, which the Go gate SDK's `VerifyToken` sets from its description.

A verifier running in `app-<app>-cicd` registers described changes for its own app only (`DG-VERIFIER-APP`), as it
does manifest trees. A change registered again is re-tiered under the pack in force at that moment, and its `kind`,
`firing` and `description` are this evaluation's. `POST /v1/clearance-policy/explain` answers for a loaded kind the same way.

### Item overrides in clearance.yaml

```yaml
tiers:
  3:
    items:
      - kind: com.example.db-migration   # optional: every kind when left out
        type: table                      # a glob over the item type
        fields: ["/columns"]             # optional: JSON pointers; an item changing one, or a field under one
```

An entry that matches an item of a pack kind raises the change to at least that tier (reason
`clearance.yaml:items:tiers.3`). It cannot lower anything, and it does not apply to the built-in kinds (their
overrides are still `kinds`, `paths` and `fields`).

### Protection

`CLEARANCE_PROTECTED_ENVIRONMENTS` entries may name a kind: `<kind glob>:<cluster glob>/<env glob>`. An entry with no
kind covers every kind, so an existing list means what it did. The kind is the text before the first `:` that is
outside a bracket expression, so `[!x:]*/prod` is still an entry with no kind. For a pack kind, `target.scope` is the cluster position
and `target.environment` the env position; an empty scope matches only a `*` cluster glob.

### The record

Every `deploy.*` record about a change carries `kind` (verified, evidence revision 10): `{name, pack_version, pack_digest}`,
the last two empty for a built-in kind. For a pack kind `pack_version` is the kind's `version` and `pack_digest` the
`sha256:` of the pack file. The subject's `kind` is the kind's name. An agent definition's release carries no `kind`.

### `clearance gate test` with a pack

`clearance kinds lint <pack>` and `clearance gate test --kind <pack> --input <description>` take a multi-kind pack;
`gate test` prints the pack's digest and picks the kind the description names. Neither checks a signature: they test
a pack before it is signed.
