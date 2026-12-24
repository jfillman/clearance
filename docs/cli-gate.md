---
summary: "The generic CLI gate (beta): clearance gate hold, release, report and run put any CLI apply behind Clearance with a gate.yaml and a kind pack."
brief: >-
  Four subcommands of the clearance binary put a change of any kind behind the deployment gate, configured by a
  gate.yaml (clearance.gate/v1): hold runs a dry run (or reads its output), maps it to a change description in CEL,
  binds files and the redacted output, registers the change and waits; release describes and binds again and exits
  0 only when the change is cleared, its root is the cleared one and its token verifies; report posts the apply's
  outcome with the applied digest; run does all three around the apply command. The kind's rules come only from a
  signed pack the admin loads. Two examples, Flyway and Helm without Argo CD, each ship a pack and pass the
  provider conformance suite's deployment assertions. Commands and schema are beta, the action experimental.
audience: [author]
depth: 3
component: gate
ids: [SDK-8, SDK-11]
---

# The generic CLI gate (`clearance gate`, SDK-8)

Status: **Built, Beta** (the commands, their flags and exit codes, and `clearance.gate/v1`); the `gate` action is
**Experimental** ([consumers.md](consumers.md#stability)). Tested against `clearance core --memory` with both
examples' packs loaded, and both examples pass the provider conformance suite's deployment assertions
([below](#conformance)). **Unverified** on a real workflow: no real Flyway or Helm apply has been cleared and matched
through it yet.

The [Terraform gate](terraform-gate.md) is one gate written for one tool. The CLI gate is the same three steps for any
tool that has a dry run and an apply: a database migration, a Helm release without Argo CD, a CLI that changes an
account. What the change *is* comes from a `gate.yaml`; what it is *worth* (its tier) comes from a kind pack the
Clearance admin loads ([change-description.md](change-description.md#kind-packs-sdk-2-beta)). The commands are built on the
Go gate SDK ([gate-sdk.md](gate-sdk.md)): registration, the wait, token verification and the outbox are the SDK's.

```
flyway info -outputType=json      # the dry run (gate.yaml's describe.command runs it)
clearance gate hold    --config gate.yaml                  # describe, bind, register, wait
clearance gate release --config gate.yaml --clearance ch-…  # describe and bind again: refuse unless it is the cleared change
flyway migrate                    # the apply
clearance gate report  --config gate.yaml --clearance ch-… --exit-code $?
# or all of it in one step:
clearance gate run --config gate.yaml -- flyway migrate
```

## Guardrails

- **The gate never brings its own rules.** `gate.yaml` names a kind; the kind's rules are in a pack that only the
  admin's configuration loads (`CLEARANCE_KIND_PACKS`, signed, refinement 12). A change of a kind the core has not
  loaded is refused (`DG-UNBOUND`).
- **Values never leave the runner.** Only what `describe.map` and `describe.facts` produce is sent. The dry run's
  output is hashed only after `redact`, and the apply's log is read on the runner by `report.applied`, never sent.
- **Bound, then re-bound.** The change binds to its items, its facts and the digests of the files and output
  `bind` names. `release` describes and binds again and refuses (exit 1) on any difference: a bound file edited
  after the hold is never applied.
- **Fail closed.** While Clearance is unreachable the CLI gate holds every tier: it lands nothing it could not have
  cleared. A timeout is never a decision.
- **No apply of its own.** `hold`, `release` and `report` never run the apply. `run` runs exactly the command after
  `--`, and only after `release` passed.

## The commands

| Command | Does | Exit |
| --- | --- | --- |
| `clearance gate hold --config gate.yaml` | Run the describe step, build the description (items, facts, the `bind` fact, its `merkle/1` root), register it and wait while it holds; verify a cleared change's token. Prints `<id> <state> tier <n>` first, then `root <root>` when cleared. Keeps the description in `--dir`/changes | 0 cleared, 3 holding (`--no-wait`, or `--wait-timeout` passed), 1 refused or unreachable, 2 usage |
| `clearance gate release --config gate.yaml --clearance <id>` | Describe and bind again, read the change: refuse unless it is cleared, its root is the one described now, and its token verifies against this description | 0 released, 1 refused or unreachable, 2 usage |
| `clearance gate report --config gate.yaml --clearance <id> --exit-code <n> [--apply-log <file>]` | Re-hash the bound files and post the outcome (`deploy.outcome`, through the SDK's outbox): `applied` from `report.applied`, the applied digest (the cleared root, or the root of the files as they are now when they changed), `mode: steps` and the exit code. On a difference it also records a `digest-mismatch` exception. With `readback`, an applied change's target is then read back ([below](#readback-and-drift-sdk-11-experimental)) | 0 recorded and matched, 1 not matched, a readback exception, not recorded or unreachable, 2 usage |
| `clearance gate drift --config gate.yaml` | Experimental (SDK-11): read the target back and compare it with the last baseline in `--dir`/drift, folded with every change applied since; record what no applied change explains as one `drift` exception, then keep the readback as the new baseline. The first run only records the baseline | 0 no drift or a first baseline, 1 drift recorded or the readback could not be made, 2 usage |
| `clearance gate run --config gate.yaml -- <apply…>` | `hold`, `release`, the apply, `report` in order; the outcome records `mode: run`. A failing apply reports `applied: false` | 0 applied, 3 holding, 1 refused, failed or unreachable, 2 usage |

Every command takes:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--config` | `gate.yaml` | The configuration. Relative paths in it (the input, the bound files) and the describe command's working directory are its directory |
| `--url` | `CLEARANCE_URL` | Clearance's gateway |
| `--token-file` | (none) | A file with a bearer token Clearance accepts, re-read per request. Without it, the job's GitHub Actions OIDC token (`--audience`, default `clearance`) |
| `--dir` | `$RUNNER_TEMP/clearance-gate`, else `.clearance-gate` | The gate's directory: the SDK's outbox (`outbox/`) and the descriptions this job held (`changes/<id>.json`, read by `release` and `report`). Run every step of a change in one job, or carry the directory between jobs |
| `--scope`, `--env`, `--app` | the configuration's `target` | Override the target, such as one `gate.yaml` for several environments |
| `--repo`, `--head`, `--pr`, `--base` | `GITHUB_REPOSITORY`, the event's PR head or `GITHUB_SHA`, the event's PR | The change's source |
| `--proposer`, `--proposer-kind` | `user:$GITHUB_ACTOR`, `person` | Who proposed the change ([gate.md](gate.md)) |
| `--check name=value` | (none) | The verifier's check results (`ci=pass`, `provenance=not-agent`); repeatable |
| `--timeout` | `5m` | How long `release` and `report` keep trying an unreachable Clearance before exit 1 |

`hold` also takes `--no-wait`, `--wait-timeout` and `--dry-run` (print the description and stop: nothing is sent).
`run` takes `--wait-timeout`.

**Tokens.** When the core signs clearance tokens (`CLEARANCE_SIGNING_KEY_FILE`), `hold` and `release` verify the
change's token with the SDK against the core's keys and the description (kind, root, commit, target, nonce, expiry). A
core with no signing key issues none: the gate then holds to the change's state and root as the core answered them,
as the Terraform gate does, and says so on stderr.

## `gate.yaml`: `clearance.gate/v1`

The schema is [`schemas/gate.schema.json`](https://github.com/jfillman/clearance/blob/main/schemas/gate.schema.json);
the gate decodes it strictly (an unknown member is refused) and compiles every CEL expression at load.

```yaml
apiVersion: clearance.gate/v1
provider: flyway-ci                    # the registered provider (CLEARANCE_PROVIDERS) the gate reports as
kind: {name: com.example.flyway-migration, version: 1}
target: {scope: db-main, environment: prod, app: billing}
describe:
  command: [flyway, info, -outputType=json]   # or input: a file a previous step wrote
  format: json                                # or yaml: a stream, read as the list of its documents
  items: output.migrations.filter(m, m.state == 'Pending')
  map:                                         # CEL over entry (one element of items) and output
    type: "entry.category == 'Repeatable' ? 'repeatable' : 'versioned'"
    id: "entry.category == 'Repeatable' ? entry.description : entry.version"
    op: "entry.category == 'Repeatable' ? 'update' : 'create'"
    attrs: "{'description': entry.description}"   # optional; also fields (a list of JSON pointers) and hash
  facts: {}                                    # optional: fact name to CEL over output
redact: {keep: [/migrations]}
bind: {files: ["migrations/*.sql"], output: true}
apply: {check: rebind}
report: {applied: exitCode == 0}
applyPath: none
```

| Member | Meaning |
| --- | --- |
| `provider` | The provider name the gate registers and reports as; it is the description's `describedBy.provider`. The core must list it in `CLEARANCE_PROVIDERS` with the job's principal, and the principal must be in `CLEARANCE_VERIFIERS` |
| `kind` | The subject kind and version: a kind loaded from a signed pack. The built-in kinds have their own gates |
| `target` | `scope` (the cluster, account or database), `environment`, `app`. After the flags, all three must be set |
| `describe.command` / `describe.input` | Exactly one: a program and its arguments, run with no shell (it must exit 0; its standard output is the output), or a file. A dry run, never the apply |
| `describe.items`, `describe.map` | CEL with the kind library (`glob`, `diffPointers`, `allUnder`, `sha256`, `redact`; [change-description.md](change-description.md)): `items` is the list of entries over `output`; `map` gives each entry's `type`, `id`, `op` and optionally `fields`, `attrs`, `hash`, `values` (SDK-11: JSON pointer to after-value of the fields the pack declares in `itemTypes[].values`; hashed on the runner into `valueDigests`, `null` an absent field; map a sensitive field to `'present'`, never to its value) and `before` (the same for the values before the change, read only with `readback.inventory: dryRun`) |
| `describe.facts` | Fact name to CEL over `output`, as the kind's `subjectSchema` declares them. `bind` is the gate's own |
| `redact.keep` | JSON pointers of the output to keep before it is hashed for `bind.output`; every other scalar becomes `"(redacted)"` (the kind library's `redact`). Default: nothing kept, so only the output's shape is bound. It does not filter `describe.map` or `describe.facts`: what they select is sent |
| `bind.files` | Globs (`**` allowed) under the configuration's directory; each must match a file. Their sha256s, by path, are hashed into `facts.bind.files` |
| `bind.output` | Also bind the redacted output: `facts.bind.output` |
| `apply.check` | `rebind`, the only value: what `release` does |
| `report.applied` | CEL over `exitCode` (int) and `log` (the apply's output, `--apply-log` or what `run` captured): whether the apply ran to completion. Default `exitCode == 0` |
| `sensitive` | Experimental (SDK-11): pointers of secret fields; the gate refuses any value but `'present'` for them ([below](#readback-and-drift-sdk-11-experimental)) |
| `applyPath` | How applies are forced through this gate (`github-environment`, `role-trust`, `admission`, `none`; D-8). Accepted and printed; recording and checking it is SDK-10 |
| `readback` | Experimental (SDK-11, [below](#readback-and-drift-sdk-11-experimental)): `command` or `input`, `format`, `items` (CEL over `output`: the target's current items) and `map` (`type`, `id`, `values`, as `describe.map`), and `inventory`: `hold` (default: hold runs the readback before registering; it covers the whole target) or `dryRun` (`describe.map.before`; only the described items are compared) |

**The `bind` fact.** A pack used with the CLI gate declares the fact the gate writes, so the core binds the change to
it (an undeclared fact is refused `DG-UNBOUND`). Both examples' packs carry:

```json
"subjectSchema": {"type": "object", "additionalProperties": false, "required": ["bind"], "properties": {
  "bind": {"type": "object", "additionalProperties": false, "required": ["files"], "properties": {
    "files": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
    "output": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}}}}
```

`facts.bind.files` is the sha256 of the canonical JSON of `{path: sha256 of the file}`; `facts.bind.output` is the
sha256 of the canonical JSON of the redacted output.

**Test a configuration before it is signed.** `clearance gate hold --dry-run` prints the description;
`clearance gate test --kind pack.json --input <that description>` tiers it locally with the pack's rules, and
`clearance kinds lint pack.json` runs the pack's own fixture tests.

## Examples

Both are under [`examples/gates/`](https://github.com/jfillman/clearance/tree/main/examples/gates); each has a
`gate.yaml`, a pack named under `com.example.` (D-9: copy it and rename it under your own reverse-DNS name, then sign
it), a sample dry-run output and a workflow.

| Example | Items | Tiers (its pack) | Bound |
| --- | --- | --- | --- |
| `flyway` | each pending migration of `flyway info -outputType=json` | versioned 2 (availability); a description naming a drop, truncate or delete 3 (data-integrity); repeatable 1 | `migrations/*.sql` and the redacted output (the connection URL is redacted) |
| `helm` | each object `helm template` renders (Helm without Argo CD; the apply is `helm upgrade --install`) | workloads 2; Secrets, RBAC and NetworkPolicies 3; ConfigMaps and Services 1; a kind not listed is refused | `chart/**` and `values-prod.yaml` (the rendered output carries Secret data, so it is not bound) |

## In GitHub Actions

The action is `<owner>/clearance/gate@<ref>` (`gate/action.yml`, experimental), pinned by commit SHA like the
Terraform action; it builds `clearance` from its own checkout.

```yaml
permissions: {id-token: write, contents: read}
steps:
  - uses: actions/checkout@<sha> # v7
  - id: hold
    uses: <owner>/clearance/gate@<sha> # vX.Y.Z
    with: {step: hold, url: "${{ vars.CLEARANCE_URL }}", config: db/gate.yaml, args: --check ci=pass}
  - uses: <owner>/clearance/gate@<sha> # vX.Y.Z
    with: {step: release, url: "${{ vars.CLEARANCE_URL }}", config: db/gate.yaml, clearance: "${{ steps.hold.outputs.clearance }}"}
  - id: apply
    run: flyway migrate
    working-directory: db
  - if: always() && steps.hold.outputs.clearance != ''
    uses: <owner>/clearance/gate@<sha> # vX.Y.Z
    with:
      step: report
      url: ${{ vars.CLEARANCE_URL }}
      config: db/gate.yaml
      clearance: ${{ steps.hold.outputs.clearance }}
      exit-code: ${{ steps.apply.outcome == 'success' && '0' || '1' }}
```

Or one step: `with: {step: run, config: db/gate.yaml, apply: flyway migrate}`. The steps of one change run in one
job: `release` and `report` read the description `hold` kept in `--dir`. Keep the outbox (`--dir`/outbox) with a cache
when a report may have to wait for Clearance: a report not sent yet waits only there.

## Conformance

Until `clearance conformance --role gate` exists (SDK-4), both examples run the deployment role's ten assertions
through the real `hold`, `release` and `report` (`TestGateExamplesConformance`, flow `described`,
[provider-protocol.md](provider-protocol.md#flows-a-deployment-provider-can-declare)): a change the pack tiers 2 is held
until a person clears it and applied once with the cleared root; one it tiers 1 is cleared by policy; a denied or
expired one is never applied; the evidence chain verifies. The CI job `gate-action` lints the action, lints both
packs and dry-runs the hold of both examples (a real `helm template`, a stand-in `flyway info`).

## Readback and drift (SDK-11, experimental)

Status: **Built, Experimental.** Tested against `clearance core --memory` with the Flyway example
(`TestGateFlywayReadback`, `TestGateFlywayDrift`: a migration applied by hand is `untraced-apply`, a declared field
with another value is `digest-mismatch`, a change applied in between is folded, drift is recorded once).
**Unverified** against a real database.

A gate is cleared on what the dry run said. Readback checks what the apply did:

```yaml
describe:
  map:
    values: "{'/type': entry.type, '/filepath': has(entry.filepath) ? entry.filepath : null}"
readback:
  command: [flyway, info, -outputType=json, -locations=filesystem:migrations]
  items: output.migrations.filter(m, m.state == 'Success')
  map:
    type: "entry.category == 'Repeatable' ? 'repeatable' : 'versioned'"
    id: "entry.category == 'Repeatable' ? entry.description : entry.version"
    values: "{'/type': entry.type, '/filepath': has(entry.filepath) ? entry.filepath : null}"
  inventory: hold
```

- **Value digests.** The pack declares, per item type, the fields whose after-values matter (`itemTypes[].values`,
  [change-description.md](change-description.md)). `describe.map.values` gives them; the gate records the sha256 of
  each canonical value in the item's `valueDigests`, which the `merkle/1` root (so the token) binds. A field the pack
  marks sensitive is compared by presence only: map it to `'present'` (`has(entry.password) ? dyn('present') : null`)
  **and** list its pointer in the configuration's `sensitive` (for example `sensitive: [/password]`). For a listed
  pointer, one under it or one that contains it, the gate refuses anything but `'present'` or `null` before anything
  is sent or kept. The gate does not read the pack, so a sensitive field left off the list rests on the pack's mapping
  and the core's refusal.
  The core is the second check: it refuses a digest for a sensitive field and an undeclared pointer (`DG-UNBOUND`).
- **Values never leave the runner.** A readback's values are hashed on the runner at once; only digests are compared,
  kept (`--dir`/changes/`<id>`.inventory.json, `--dir`/drift) or sent.
- **Inventory.** With `inventory: hold`, `hold` reads the target back before it registers the change; that time starts
  the window of changes the readback folds. With `dryRun`, `describe.map.before` gives the described items' current
  values, and an item outside them is not compared.
- **Expected state.** `report` (after an applied outcome) reads the target back and asks the core for every change of
  the kind recorded applied on the same scope and environment since the inventory
  (`GET /v1/clearances?applied=true`, [binary-api.md](core/binary-api.md)), then folds them over the inventory in chain
  order (the outcome records' order), at item and field level:
  - presence follows the last applied op: `create`, `update` and `replace` present, `delete` absent;
  - a `create` or `replace` sets the item's fields to the ones it declares, and only those are compared: a field the
    target fills itself on create (a default, a generated id) is not value-checked unless the change declares it;
  - an `update` moves only the fields it declares, so every other field keeps what it had (this change's
    expectation, else the inventory);
  - a change cleared but not applied, or failed, is not folded (the core does not list it). This change's own
    outcome, if it still waits in the outbox, is folded last.
- **Results.** A difference in an expectation this change set (its own items) is a `digest-mismatch` exception naming
  the change, which moves it to `exception`; a difference no cleared change explains (an expectation the inventory
  set, or an item nothing accounts for) is an `untraced-apply` exception with `actor: "unknown"` (a readback cannot
  see who wrote). A difference in what another folded change set is left to that change's own readback, so one
  difference is never filed twice. Both name each item as `addresses` (`type/id`, and `type/id#<pointer>` for a
  field) and carry `expected` and `observed` as digests of each side, never a value. `report` then exits 1.
- **Fail closed.** A readback that cannot run, a chain out of order, an op not one of the four, or a core answer that
  is not complete (`complete: false`) exits 1 without comparing against a partial expectation.
- **Who may read.** The core answers the applied-changes read only for a principal its provider's `protection` entries
  name for the scope (`"<principal glob>=<scope>"`, as `GET /v1/protection` reads), or an admin. The read is tied to
  that protection grant: there is no separate provider field for it, so a principal that may report a scope's
  protection may read what was applied on it, and no other may.
- **Drift.** `clearance gate drift --config gate.yaml`, on a schedule, with `--dir` kept between runs (a cache): the
  first run records a baseline; each later run folds the changes applied since the baseline over it and records what
  none explains as one `drift` exception, then keeps the readback as the new baseline, so the same difference is
  never counted twice. The baseline is local while this is experimental; no chain record holds it.
- **Not built.** The evidence packet does not show applied values yet: it does not say which fields were value-checked,
  presence-only or not checked.

## What is not built

- `clearance conformance --role gate` and conformance levels (SDK-4).
- Recording and checking `applyPath` (SDK-10); the packet's value-checked lines (SDK-11,
  [above](#readback-and-drift-sdk-11-experimental)).
- Allow-and-record during an outage: the CLI gate holds every tier.
- An owner flag: the core finds the app's owner group as it does for any change.
