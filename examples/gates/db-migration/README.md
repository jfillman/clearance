# Database migrations on PostgreSQL: the reference gate

A Flyway migration is held to the tier of what its SQL does, and a person clears it before Flyway runs. The gate is
written twice, to show where a team graduates:

| | Where | Built on | Use it when |
| --- | --- | --- | --- |
| **The CLI gate** | [`gate.yaml`](gate.yaml) and `db-migration-scan` | `clearance gate hold`, `release`, `report` or `run` ([docs/cli-gate.md](../../../docs/cli-gate.md)) | a configuration file says everything the gate does |
| **The Go gate** | [`dbgate/`](dbgate) and [`cmd/db-migration-gate`](cmd/db-migration-gate) | `sdk/gate` ([docs/gate-sdk.md](../../../docs/gate-sdk.md)) | the gate needs code of its own |

Both describe the same change (one item per statement of every pending migration, bound to the migration files), so
for the same migrations they give the same root, and both are tiered by one signed pack, `com.example.db-migration`.

## The tiers

[`pack.json`](pack.json) is the pack; the rules are CEL over the items, and the tier of a change is the highest of
its items:

| A migration that... | Tier | Who clears it | Rule |
| --- | --- | --- | --- |
| drops a table, schema or column, or changes a column's type | 3 | the owner and one person from outside the owner group | `db:data-loss` |
| updates, deletes or truncates rows, or runs a `DO` block (code the gate cannot read) | 3 | two people | `db:data-rewrite` |
| creates, alters or drops a role, grants or revokes a privilege | 3 | two people | `db:privilege` |
| creates, alters or drops an index | 2 | one owner | `db:index` |
| anything else: a table, a column added, a view, inserted rows | 1 | cleared by policy | (the default tier) |

`db-migration-scan` is the one place SQL is read ([`scan/`](scan)). It is deliberately small: it cuts the SQL into
statements (ignoring comments and quoted text) and names each one's kind. A statement it does not recognise is "anything
else", which is tier 1: **tighten it for the SQL your team writes** before you rely on it. Only each statement's kind
leaves the runner (`table`, `drop-column`, the migration's version): never the SQL, never the connection Flyway prints.

`pack.json` is generated, because its fixture tests carry computed roots: edit the rules or the cases in
[`mkpack/main.go`](mkpack/main.go) and run `go run ./examples/gates/db-migration/mkpack > examples/gates/db-migration/pack.json`
(a test fails when the two differ). `clearance kinds lint pack.json` runs its 13 fixture tests.

## Try it without a database

`flyway-info.sample.json` is what `flyway info -outputType=json` prints with `V2` (an index) and `V3` (a dropped column)
pending.

```sh
mkdir -p /tmp/dbm
go build -o /tmp/dbm/db-migration-scan ./examples/gates/db-migration/cmd/db-migration-scan
cd examples/gates/db-migration
PATH=/tmp/dbm:$PATH db-migration-scan -info flyway-info.sample.json   # the statements, as the gate sees them
# the whole description, as the CLI gate builds it (a stand-in `flyway` on the PATH prints the sample):
printf '#!/bin/sh\ncat flyway-info.sample.json\n' > /tmp/dbm/flyway && chmod +x /tmp/dbm/flyway
PATH=/tmp/dbm:$PATH clearance gate hold --config gate.yaml --dry-run --repo example/app --head $(git rev-parse HEAD) > description.json
clearance gate test --kind pack.json --input description.json      # tier 3: db:data-loss, with no core
```

## Run it

The scenarios of the CI job are a test, [`e2e_test.go`](e2e_test.go): `DBMIG_E2E=1 go test ./examples/gates/db-migration/`
builds the binaries, signs the pack with a throwaway key of its own, starts `clearance core --memory`, and puts both
gates through the scenarios with a script standing in for Flyway and PostgreSQL. CI
([`.github/workflows/db-migration-gate.yaml`](../../../.github/workflows/db-migration-gate.yaml)) runs the same
scenarios with real Flyway on a PostgreSQL in a kind cluster, with the pack signed by `cosign` in the job:

1. a migration that creates tables is tier 1 and clears by policy;
2. an index migration is tier 2 and clears for one owner;
3. a migration that drops a column is tier 3: it holds, one person (even asking twice) is not enough, a second from
   outside the owner group clears it, and only then does Flyway run;
4. a migration file edited after the hold is refused before Flyway runs, and the tables it would have dropped are
   still there;
5. the two gates give the same root for the same migrations;
6. an evidence packet made from the core's chain verifies offline (`clearance verify`).

## In your own pipeline

1. Copy this directory. Rename the kind (`com.example.db-migration`, in `pack.json`, `mkpack/main.go`, `gate.yaml` and
   `dbgate`) under your own reverse-DNS name, regenerate the pack, and sign it
   ([docs/change-description.md](../../../docs/change-description.md#signing-a-pack)). Give it to your Clearance admin
   (`CLEARANCE_KIND_PACKS`, `CLEARANCE_KIND_SIGNERS`): a gate never brings its own rules, and a change of a kind the core
   has not loaded is refused.
2. Register the gate as a provider (`CLEARANCE_PROVIDERS`: `db-migration-ci`, or `db-migration-go`, with the job's
   principal) and list the principal in `CLEARANCE_VERIFIERS`. The app needs an owner group in the directory
   ([docs/directory.md](../../../docs/directory.md)), and tier 3 an outside group (`CLEARANCE_GATE_OUTSIDE_GROUPS`).
3. The CLI gate: put `db-migration-scan` and Flyway on the job's PATH and use [`workflow.yml`](workflow.yml). The Go gate:
   run `db-migration-gate` in its place (`-dry-run` prints what it would register).

Flyway is expected to print `flyway info -outputType=json` as JSON with `state` and `filepath` for each migration (10.x
does). The Go gate holds every tier while Clearance cannot be reached (`dbgate.Outage`), where the SDK's baseline
would let a tier 0 or 1 change land and record it afterwards, and it refuses to apply without a verified clearance
token. `applyPath: none` in `gate.yaml` says nothing forces a migration through the gate yet: SDK-10 records and checks
that.

This is an example, not a released artifact: nothing here is built into the `clearance` binary.
