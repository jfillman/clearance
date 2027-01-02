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

# The generic CLI gate (`clearance gate`) {#the-generic-cli-gate-clearance-gate-sdk-8}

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
| `clearance gate release --config gate.yaml --clearance <id>` | Describe and bind again, read the change: refuse unless it is cleared, its root is the one described now, and its token verifies against this description. The app, environment, cluster and repository are compared too, with or without a token | 0 released, 1 refused or unreachable, 2 usage |
| `clearance gate report --config gate.yaml --clearance <id> --exit-code <n> [--apply-log <file>]` | Re-hash the bound files and post the outcome (`deploy.outcome`, through the SDK's outbox): `applied` from `report.applied`, the applied digest (the cleared root, or the root of the files as they are now when they changed), `mode: steps` and the exit code. On a difference it also records a `digest-mismatch` exception. With `readback`, an applied change's target is then read back ([below](#readback-and-drift-sdk-11-experimental)) | 0 recorded and matched, 1 not matched, a readback exception, not recorded or unreachable, 2 usage |
| `clearance gate drift --config gate.yaml` | Experimental: read the target back and compare it with the last baseline in `--dir`/drift, folded with every change applied since; record the differences as one `drift` exception, then keep the readback as the new baseline. The first run only records the baseline | 0 no drift or a first baseline, 1 drift recorded or the readback could not be made, 2 usage, or a baseline of another kind or target |
| `clearance gate run --config gate.yaml -- <apply…>` | `hold`, `release`, the apply, `report` in order; the outcome records `mode: run`. A failing apply reports `applied: false` | 0 applied, 3 holding, 1 refused, failed or unreachable, 2 usage |

Every command takes these, except where the row names the commands:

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
| `--trusted-key-file`, `--trusted-key-thumbprint`, `--require-token` | `CLEARANCE_TRUSTED_KEY_FILE`, `CLEARANCE_TRUSTED_KEY_THUMBPRINTS`, `CLEARANCE_REQUIRE_TOKEN` | `hold`, `release` and `run`, not `report`: pin the core's token key and require a verified token ([Tokens](#tokens)) |
| `--timeout` | `5m` | How long `release` and `report` keep trying an unreachable Clearance before exit 1 |

`hold` also takes `--no-wait`, `--wait-timeout` and `--dry-run` (print the description and stop: nothing is sent).
`run` takes `--wait-timeout`.

### Tokens

When the core signs clearance tokens (`CLEARANCE_SIGNING_KEY_FILE`), `hold` and `release` verify the change's token
with the SDK against the description (kind, root, commit, target, repository, nonce, expiry) and a key. For a
`manifest-tree` with no pull request number, neither from `--pr` nor from the event, the commit is not compared
([gate-sdk.md](gate-sdk.md#tokens-and-the-grant-feed)). Which key is up to you:

- **By default, the keys the same core serves.** A substituted core could serve its own, so the gate prints one line on
  stderr saying the token is not pinned or required. `hold --no-wait` does not check the token by default; `release`
  does.
- **Pinned** (`--trusted-key-file`, `--trusted-key-thumbprint`): only a key you hold counts. A token from any other key
  is refused (exit 1), even when the core serves that key, and so is a change without a token: a pin implies
  `--require-token`. `--require-token=false` beside a pin has no effect, and the command says so.
- **Required** (`--require-token` alone): a change without a token is refused (exit 1). A token is checked against the
  core's own keys.

A core with no signing key issues no token, and a clearance ends: a change has no live token 7 days (the default) after it
was cleared, a Terraform plan 24 hours after. Holding the same commit again still answers `cleared` and brings no token back.
Push a new commit and have it cleared. For a Terraform plan make a new plan and register it: the same plan file under a new
commit is the same change. The new plan is judged afresh, so people who cleared the old one clear it again. When a token is
required and there is none, the refusal says which of the two it is, if the core's `/readyz` tells.
With neither option the gate then holds to the change's state and root (and, on `release`, its target) as the core
answered them, and says so on stderr. Use a pin. With either option, `hold --no-wait` checks a cleared change's token
too, and `run` never starts the apply when the check refuses. These commands land nothing without the core's answer,
with or without a pin. An SDK gate with a pin, or with `Config.RequireToken`, holds every tier while the core is
unreachable, unless it already holds a valid signed token for that exact change; with neither it follows the outage
policy. What each option adds, how to get the pin and how to rotate it: [What a gate trusts](gate/trust-model.md).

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
| `describe.items`, `describe.map` | CEL with the kind library (`glob`, `diffPointers`, `allUnder`, `sha256`, `redact`; [change-description.md](change-description.md)): `items` is the list of entries over `output`; `map` gives each entry's `type`, `id`, `op` and optionally `fields`, `attrs`, `hash`, `values` (JSON pointer to after-value of the fields the pack declares in `itemTypes[].values`; hashed on the runner into `valueDigests`, `null` an absent field; map a sensitive field to `'present'`, never to its value) and `before` (the same for the values before the change, read only with `readback.inventory: dryRun`). Or `map` is a mapping preset, one line such as `{preset: operations, type: [api, kind], id: [namespace, name], action: change}` (experimental, [Rule tables](change-description.md#rule-tables-sdk-13)): the items carry names only, never values (`diff` compares the two sides here, and the item gets the changed pointers), and an action it does not know is refused |
| `describe.facts` | Fact name to CEL over `output`, as the kind's `subjectSchema` declares them. `bind` is the gate's own |
| `redact.keep` | JSON pointers of the output to keep before it is hashed for `bind.output`; every other scalar becomes `"(redacted)"` (the kind library's `redact`). Default: nothing kept, so only the output's shape is bound. It does not filter `describe.map` or `describe.facts`: what they select is sent |
| `bind.files` | Globs (`**` allowed) under the configuration's directory; each must match a file. Their sha256s, by path, are hashed into `facts.bind.files` |
| `bind.output` | Also bind the redacted output: `facts.bind.output` |
| `apply.check` | `rebind`, the only value: what `release` does |
| `report.applied` | CEL over `exitCode` (int) and `log` (the apply's output, `--apply-log` or what `run` captured): whether the apply ran to completion. Default `exitCode == 0` |
| `sensitive` | Experimental: pointers of secret fields; the gate refuses any value but `'present'` for them ([below](#readback-and-drift-sdk-11-experimental)) |
| `applyPath` | What forces every apply through this gate (`github-environment`, `role-trust`, `admission`, `none`; D-8; experimental). The hold sends it and the core records what it found; see [The apply path](#the-apply-path) |
| `readback` | Experimental ([below](#readback-and-drift-sdk-11-experimental)): `command` or `input`, `format`, `items` (CEL over `output`: the target's current items) and `map` (`type`, `id`, `values`, as `describe.map`), and `inventory`: `hold` (default: hold runs the readback before registering; it covers the whole target) or `dryRun` (`describe.map.before`; only the described items are compared) |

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

## The apply path

*Experimental, off by default.* A gate is only as strong as whatever forces applies through it: a job that
can apply without running the gate makes the hold advice. `applyPath:` declares what does:

| Value | What forces applies through the gate |
| --- | --- |
| `github-environment` | The gate's job runs in a GitHub environment that has Clearance's deployment protection rule (the GitHub App, [provenance-app.md](provenance-app.md)), so the job cannot start until Clearance answers |
| `role-trust` | The apply needs a cloud role whose trust lets only that environment's workflows assume it |
| `admission` | The target's own admission control refuses an apply Clearance did not clear |
| `none` | Nothing the gate names |

**What the core records.** `clearance gate hold` sends the value as the registration's `applyPath`. Before it writes
anything, the core checks what it can from what it established itself, never the gate's word about itself, and
records the result as `apply_path` `{declared, status, environment, detail}` on every record of the change (evidence
revision 16, [evidence.md](evidence/fields-by-revision.md#the-apply-path-of-a-change-revision-16-sdk-10-experimental)). The hold prints it.
**For now the recorded status is never `verified`:** a path the core saw hold is recorded `claimed` (its `detail`
says the core saw the rule), and the field is claimed in the record. A later version records `verified`.

| Declared | The core's check | Status |
| --- | --- | --- |
| `github-environment` | The caller's verified GitHub Actions token names an `environment`, and through the core's GitHub App that environment in the token's repository has an enabled deployment protection rule of this App | `claimed` (recorded so for now even when the core saw the rule). `failed` when GitHub answers without the rule (or with it disabled), or the job ran outside any environment. `claimed` when the core cannot look (no GitHub App, a caller that is not a workflow token, GitHub unreachable, or no answer to all its reads within 5 seconds) |
| `role-trust` | None: the registration names no role | `claimed`. `clearance doctor gate` checks it |
| `admission` | None | `claimed` |
| `none` | — | `none` ("no apply path" in the packet) |

**Requiring it: not available yet.** `CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH` on the core is reserved for the targets that must show a `verified` apply path at tier 2 and above.
The core records no apply path as `verified` yet, so a listed target would refuse every such change. The core therefore
does not start with a value, and says why. The chart has no setting for it. Leave it unset.

**Checking it before you rely on it.** `clearance doctor gate --config gate.yaml` checks the declared path from the
operator's side and prints `verified`, `claimed` or `failed` per item (exit 1 when one failed):

```
clearance doctor gate --config db/gate.yaml --repo example-org/db --environment prod \
  [--role arn:aws:iam::<account>:role/db-apply] [--read-role arn:aws:iam::<account>:role/clearance-read]
```

- The environment's protection rule, through the GitHub App (`CLEARANCE_GITHUB_APP_ID` and
  `CLEARANCE_GITHUB_APP_KEY_FILE`, as the core has them; the webhook secret is not needed). Without them: `claimed`.
- For `role-trust`, the apply role's trust policy through `iam:GetRole`, with the AWS credential chain or through
  `--read-role`, a read-only role it assumes. Every `Allow` statement that lets GitHub's OIDC provider
  (`token.actions.githubusercontent.com`) assume the role must pin `token.actions.githubusercontent.com:sub` to
  `repo:<repo>:environment:<environment>` and nothing else. A wildcard, a branch or another environment fails, and so
  does a statement with no `sub` condition. The comparison is case-sensitive, as IAM's is, so give `--repo` in GitHub's
  own spelling. A wildcard action counts as every action it matches, and a statement that lets a wildcard principal
  (or a `NotPrincipal`) assume the role fails, whatever its conditions: an organisation condition still lets every
  identity of the organisation take the role without the environment. A statement that lets another named principal
  assume the role (an account, a role, another provider) makes the result `claimed`, and the detail names each one: it
  can apply without the gate, and is often a break-glass role. `verified` means that nobody but that environment can
  assume the role.
- `admission` is `claimed`; `none` prints "no apply path".

The packet prints each change's apply path as its records carry it (`claimed` or `failed` today), or "no apply path".
`clearance doctor gate` may print `verified` for what it checked itself; that is the doctor's own reading, not what the
core records.

## Examples

Both are under [`examples/gates/`](https://github.com/jfillman/clearance/tree/main/examples/gates); each has a
`gate.yaml`, a pack named under `com.example.` (copy it and rename it under your own reverse-DNS name, then sign
it), a sample dry-run output and a workflow.

| Example | Items | Tiers (its pack) | Bound |
| --- | --- | --- | --- |
| `flyway` | each pending migration of `flyway info -outputType=json` | versioned 2 (availability); a description naming a drop, truncate or delete 3 (data-integrity); repeatable 1 | `migrations/*.sql` and the redacted output (the connection URL is redacted) |
| `helm` | each object `helm template` renders (Helm without Argo CD; the apply is `helm upgrade --install`) | workloads 2; Secrets, RBAC and NetworkPolicies 3; ConfigMaps and Services 1; a kind not listed is refused | `chart/**` and `values-prod.yaml` (the rendered output carries Secret data, so it is not bound) |

A third, [`db-migration`](https://github.com/jfillman/clearance/tree/main/examples/gates/db-migration), is the reference gate
for PostgreSQL migrations: a Flyway gate on this CLI gate and the same gate in Go on the SDK, one pack, tiers by
what the SQL does (a dropped column or table, rewritten data, a role or grant, or a statement it does not recognise: tier
3; an index: tier 2; a short list of harmless statements: tier 1), and a CI job that runs both against real Flyway and PostgreSQL on kind.

## In GitHub Actions

The action is `<owner>/clearance/gate@<ref>` (`gate/action.yml`, experimental), pinned by commit SHA like the
Terraform action; it builds `clearance` from its own checkout.

```yaml
permissions: {id-token: write, contents: read}
steps:
  - uses: actions/checkout@<sha> # v7
  - id: hold
    uses: <owner>/clearance/gate@<sha> # vX.Y.Z
    with: {step: hold, url: "${{ vars.CLEARANCE_URL }}", config: db/gate.yaml, args: --check ci=pass, trusted-key-file: db/core-key.pem, require-token: "true"}
  - uses: <owner>/clearance/gate@<sha> # vX.Y.Z
    with: {step: release, url: "${{ vars.CLEARANCE_URL }}", config: db/gate.yaml, clearance: "${{ steps.hold.outputs.clearance }}", trusted-key-file: db/core-key.pem, require-token: "true"}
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

`trusted-key-file` (or `trusted-key-thumbprint`) and `require-token` apply to `hold`, `release` and `run`; `report`
ignores them. An input left empty passes no flag, so a job's `CLEARANCE_TRUSTED_KEY_FILE` still applies.

Or one step: `with: {step: run, config: db/gate.yaml, apply: flyway migrate}`. The steps of one change run in one
job: `release` and `report` read the description `hold` kept in `--dir`. Keep the outbox (`--dir`/outbox) with a cache
when a report may have to wait for Clearance: a report not sent yet waits only there.

## Conformance

Both examples reach L1 of the conformance suite's gate role for their pack kinds (beta), through the real
`hold`, `release` and `report` (`TestGateExamplesConformance`, flow `described`,
[provider-protocol.md](provider-protocol/conformance.md#gate-sdk-4)): a change the pack tiers 2 is held until a person clears it
and applied once with the cleared root; one it tiers 1 is cleared by policy; a denied, expired, superseded or replayed
change, one whose bound files changed after the hold and one whose wait ended with no decision are never applied;
bound files changed under the apply are reported as a `digest-mismatch`; the value seeded into the bound file never
reaches Clearance; the pack's fixture tests pass; the evidence chain verifies. They pass L2's assertions too (the CLI
gate holds every tier while Clearance is unreachable), though the test asks for L1. The CI job `gate-action` lints the action, lints both
packs and dry-runs the hold of both examples (a real `helm template`, a stand-in `flyway info`).

To run the suite on your own gate from a shell, give `clearance conformance` your signed pack. It reads the core's
variables ([configuration](core/configuration.md)). Your gate also serves the suite's test-only control interface
([provider-protocol.md](provider-protocol/conformance.md#gate-sdk-4)) from an adapter you write; here it listens on port 9090.
The example gates' adapters are in the repository's tests, not in the `clearance` binary.

This signs a copy of the Flyway example's pack with a throwaway key (stock cosign,
[signing a pack](change-description.md#kind-packs-sdk-2-beta)). Run it from a checkout of the repository. Never list
a throwaway key on a real core.

```sh
mkdir kind-test
cp examples/gates/flyway/pack.json kind-test/
cd kind-test
COSIGN_PASSWORD= cosign generate-key-pair
digest=$(sha256sum pack.json | cut -d' ' -f1)
printf '{"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "pack.json", "digest": {"sha256": "%s"}}], "predicateType": "https://clearancehq.dev/kind-pack/v1", "predicate": {}}' "$digest" > statement.json
COSIGN_PASSWORD= cosign attest-blob --key cosign.key --statement statement.json --bundle pack.json.sigstore.json \
  --use-signing-config=false --tlog-upload=false --yes
CLEARANCE_KIND_PACKS=pack.json CLEARANCE_KIND_SIGNERS='[{"publicKeyFile": "cosign.pub"}]' \
  clearance conformance --provider http://127.0.0.1:9090 --role gate --kind com.example.flyway-migration \
  --report conformance.json
```

## Readback and drift (experimental) {#readback-and-drift-sdk-11-experimental}

Status: **Built, Experimental.** Tested against `clearance core --memory` with the Flyway example
(`gate_drift_test.go`, `TestGateFlywayReadback`, `TestGateFlywayDrift`: a migration applied by hand is `untraced-apply`, a declared field
with another value is `digest-mismatch`, a change applied in between is folded, drift is recorded once;
`TestGateFlywayDriftAfterACleanReadback`, `TestGateFlywayDriftDuringAnApply`).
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
  is sent or kept. The gate does not read the pack, so it cannot warn you about a sensitive field left off the list:
  the digest of its value is then kept under `--dir`. List every secret field.
  The core is the second check: it refuses a digest for a sensitive field and an undeclared pointer (`DG-UNBOUND`).
  A field that is not sensitive and whose real value is the string `present` is refused the same way.
- **Values never leave the runner.** A readback's values are hashed on the runner at once. The digests are compared there
  and kept there (`--dir`/changes/`<id>`.inventory.json, `--dir`/drift). Protect that directory: a digest of a short
  secret can be guessed.
- **Which digests are sent.** An exception carries a digest only for a field that a cleared change declares with one, among
  the changes this readback folds. Any other field is still compared by its digest, and a changed value is still
  reported, with its address. The exception then says `its value differs`, or that the field appeared or is gone. Nothing in it
  is made from the value or its digest, and the same holds for the files in `--dir`/outbox.
- **Inventory.** With `inventory: hold`, `hold` reads the target back before it registers the change. With `dryRun`,
  `describe.map.before` gives the described items' current values, and an item outside them is not compared.
- **What the files are of.** The inventory and the baseline name their `kind`, `scope` and `environment`. The names stay in
  the files and are not sent. A run for something else compares nothing:
  - `drift` ends with exit 2 and names both. It does not read the target and writes nothing. Keep one `--dir` for each target and gate
    configuration: two configurations with the same kind and target are not told apart. For a new name of a target, run
    `drift` once more under the old name, then start with a new `--dir`.
  - `report` runs after the apply, so it records the outcome first. The readback then fails with the reason
    `inventory-missing`, and `report` exits 1. This happens when the kind in `gate.yaml` changed after `hold`.
  - A file without the names is from an older gate and is used as it is. The next `drift` run that keeps a baseline adds them.
- **Order by record, not by clock.** Before it reads the target, the gate asks the core which changes are applied and keeps
  the highest record number (`seq`) and the latest time among them with the inventory or the baseline, as `appliedSeq` and
  `appliedAt`. Both come from the core. A later readback folds the changes with a higher number or a later time. So it still
  works after the core is restored from a backup, which gives out lower numbers again, and after the core's clock is set back.
  A readback that starts from a file of an older gate goes by the runner's clock.
- **What can still go wrong.** In two cases a cleared change can be left out. It is then reported as `drift` or
  `untraced-apply`, or an edit that puts it back to the old value is missed:
  - The core is restored from a backup, and its clock was ahead before the restore. New changes are left out until the
    latest time in the baseline has passed.
  - When the core records the change, its clock is more than 10 minutes behind the runner's time at the inventory or the
    baseline, and also earlier than `appliedAt`, if there is one. The runner's clock was ahead, or the core's was set back.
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
  see who wrote). A difference in what another folded change set is not filed here: that change's own readback
  reports it, and one made after that readback is the next drift run's. Both name each item as `addresses` (`type/id`, and `type/id#<pointer>` for a
  field) and say in `detail` what was expected and what was found, never a value. A `digest-mismatch` also carries
  `expected` and `observed`, a digest of each side. `report` then exits 1.
- **Fail closed.** A readback that cannot run, a chain out of order, an op not one of the four, or a core answer that
  is not complete (`complete: false`) exits 1 without comparing against a partial expectation.
- **Who may read.** The core answers the applied-changes read only for a principal its provider's `protection` entries
  name for the scope (`"<principal glob>=<scope>"`, as `GET /v1/protection` reads), or an admin. The read is tied to
  that protection grant: there is no separate provider field for it, so a principal that may report a scope's
  protection may read what was applied on it, and no other may. `hold` and the first `drift` run need the same right as
  `report`. Without it `hold` warns and goes on, and `report` exits 1 after the apply. `drift` exits 1, compares nothing and
  writes no baseline. When `hold` could not read the list and `report` can, `report` goes by the runner's clock.
- **Drift.** `clearance gate drift --config gate.yaml`, on a schedule, with `--dir` kept between runs (a cache): the
  first run records a baseline; each later run folds the changes applied since the baseline over it and records every
  difference as one `drift` exception, then keeps the readback as the new baseline. The detail names the applied change that set an expectation, if one did: this is how a change made
  by hand after that change's clean readback is found. A difference that change's readback already filed as
  `digest-mismatch` can appear once more as `drift`. The baseline is local while this is experimental; no chain record
  holds it.
- **An apply during a drift run.** `drift` lists the applied changes before and after it reads the target. What a change
  recorded in between sets is left to the next run, if the target shows the value from before the change or the one it sets.
  Any other value is reported at once, because the apply may already have overwritten it. An item that is gone is left to
  the next run only if the change has the op `replace`, which may delete it and create it again.
- **An apply that is not reported yet.** When something differs, `drift` waits 30 seconds, lists the applied changes again and
  then decides. The wait needs 40 seconds of `--timeout` (default 5 minutes). Without that room, or when the core does not
  answer after the wait, `drift` says so and reports what it found. An outcome that comes later than the wait still gives
  one `drift` that is none: look for a change applied at that time before you act on one.
- **The same drift twice.** A run that cannot record its drift keeps the old baseline, so the next run reports the difference
  again. A value reported during an apply is reported again if it is still there in the next run. For a field without a digest the two exceptions read the same, also when the value changed again in between. A
  field you add to `sensitive` is reported once as drift by the next run, because the baseline still holds its digest.
- **The record.** After each readback that was due, clean or not, and after its exceptions, the gate records what it compared as `deploy.readback`
  ([evidence.md](evidence/fields-by-revision.md#the-readback-of-a-change-revision-17-sdk-24-experimental)): the items, the fields and whether each
  matched, or the reason the readback failed. It holds no value, digest or error text. A value a later change set is not listed.
  The list is cut at 2,000 entries or 200 KiB, differences first. The [evidence packet](packet.md#what-the-readback-checked)
  prints a line for each value.
- **A refused record is a warning.** `report` and `run` name the cause and keep the readback's exit code. A core from before
  this record refuses it with 400, and so does a provider entry whose `kinds` does not list it (403); the packet then says the
  values were not checked. Upgrade the core before the gates, and before you add `deploy.readback` to `kinds`: an older core
  does not start with a kind it does not know.

## What is not built

- The core's own check of `role-trust` and `admission` (both recorded as claimed).
- Allow-and-record during an outage: the CLI gate holds every tier.
- An owner flag: the core finds the app's owner group as it does for any change.
