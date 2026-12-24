# Database migrations on PostgreSQL: the reference gate

A Flyway migration is held to the tier of what its SQL does, and a person clears it before Flyway runs. The gate is
written twice, to show where a team graduates:

| | Where | Built on | Use it when |
| --- | --- | --- | --- |
| **The CLI gate** | [`gate.yaml`](gate.yaml) and `db-migration-scan` | `clearance gate hold`, `release`, `report` or `run` ([docs/cli-gate.md](../../../docs/cli-gate.md)) | a configuration file says everything the gate does |
| **The Go gate** | [`internal/dbgate/`](internal/dbgate) and [`cmd/db-migration-gate`](cmd/db-migration-gate) | `sdk/gate` ([docs/gate-sdk.md](../../../docs/gate-sdk.md)) | the gate needs code of its own |

Both describe the same change (one item per statement of every pending migration, bound to the migration files), so
for the same migrations they give the same root, and both are tiered by one signed pack, `com.example.db-migration`.

## The tiers

[`pack.json`](pack.json) is the pack; the rules are CEL over the items, and the tier of a change is the highest of
its items. **It fails toward the higher tier**: tier 1 is only for statements the gate recognises as harmless, and a
statement it does not recognise is tier 3.

| A migration that... | Tier | Who clears it | Rule |
| --- | --- | --- | --- |
| drops a table, schema or column, changes a column's type, or rewrites a table (`SET LOGGED` or `UNLOGGED`, `VACUUM FULL`, `CLUSTER`, a column added with a default that is not a constant) | 3 | the owner and one person from outside the owner group | `db:data-loss` |
| updates, deletes or truncates rows, or runs a `DO` block | 3 | two people | `db:data-rewrite` |
| creates, alters or drops a role, grants or revokes, changes an owner, or disables row security | 3 | two people | `db:privilege` |
| holds a statement not on the harmless list below, or one the gate cannot read | 3 | two people | `db:unrecognised` |
| creates, alters or drops an index (not with `CASCADE`) | 2 | one owner | `db:index` |
| holds only statements on the harmless list | 1 | cleared by policy | (the default tier) |

The harmless list, each only in the plain form ([`internal/scan/classify.go`](internal/scan/classify.go)):

- `CREATE TABLE name (...)`, not `AS` a query and not `PARTITION OF`;
- `ALTER TABLE ... ADD COLUMN` of a built-in type, with at most `NULL`, `NOT NULL` and a constant `DEFAULT`;
- `CREATE VIEW` (not `OR REPLACE`), `CREATE SEQUENCE`, `CREATE SCHEMA`, `COMMENT ON`;
- `INSERT INTO ... VALUES` of constants (no query, function call, `ON CONFLICT` or `RETURNING`).

A statement is also held at tier 3 where another splitter could cut it differently from PostgreSQL: a nested comment
holding `;`, an `E'...'` or dollar-quoted string holding `;`, or a plain string with a backslash before a quote (which a
server with `standard_conforming_strings` off reads as an escape).

`db-migration-scan` is the one place SQL is read ([`internal/scan/`](internal/scan)). It reads each statement's text, not the database: a
trigger or a column default already there runs on an insert the list calls harmless. Only each statement's kind leaves
the runner (`table`, `drop-column`, the migration's version): never the SQL, never the connection Flyway prints.

## What Flyway may run

Flyway can run SQL that is in no migration, so the gate refuses what it does not tier:

- the migrations directory holds `V<version>__<name>.sql` and `R__<name>.sql` files and nothing else: no callbacks
  (`afterMigrate.sql`), subdirectories, links, script configuration, undo, baseline or non-SQL migrations;
- no file holds `${` (a placeholder, filled with SQL the gate has not read);
- the only `FLYWAY_*` variables are `FLYWAY_URL`, `FLYWAY_USER`, `FLYWAY_PASSWORD` and `FLYWAY_CONNECT_RETRIES` (so no
  `initSql`, locations or callbacks), and `JAVA_ARGS`, `CLASSPATH`, `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS` and
  `_JAVA_OPTIONS` are not set. In the home directory (`$HOME` and the
  account's, which Java uses) and in the installation's `conf/` there is no `flyway.toml` or `flyway.user.toml`, and a
  `flyway.conf` may hold only blank lines and `#` comments (Flyway 8 and 9, which this gate does not support, ship one
  that sets `flyway.locations` and is refused). The `flyway` command is the installation's own launcher or a link to it,
  with `lib/flyway` beside it: a wrapper script elsewhere hides which `conf/` Flyway reads, and is refused. Flyway runs in an empty directory with `-skipDefaultCallbacks=true -placeholderReplacement=false`;
- Flyway is given a copy of the checked files as its only location. The CLI gate makes it in `checked/`
  (the gate's own directory: it is replaced each time, so keep nothing there, and ignore it in git), binds it, and
  applies it with `db-migration-scan -apply`; running `flyway migrate` yourself goes around the gate.

The gate trusts the runner. Whoever can change the job's environment, the Flyway installation (its `jars/`, `drivers/`
and `lib/` too) or the gate's own files can go around it; protect those as you protect the job's database credentials.

`pack.json` is generated, because its fixture tests carry computed roots: edit the rules or the cases in
[`mkpack/main.go`](mkpack/main.go) and run `go run ./examples/gates/db-migration/mkpack > examples/gates/db-migration/pack.json`
(a test fails when the two differ). `clearance kinds lint pack.json` runs its fixture tests.

## Try it without a database

`flyway-info.sample.json` is what `flyway info -outputType=json` prints with `V2` (an index) and `V3` (a dropped column)
pending.

```sh
mkdir -p /tmp/dbm
go build -o /tmp/dbm/db-migration-scan ./examples/gates/db-migration/cmd/db-migration-scan
cd examples/gates/db-migration
PATH=/tmp/dbm:$PATH db-migration-scan -info flyway-info.sample.json   # the statements, as the gate sees them
# the whole description, as the CLI gate builds it (a stand-in `flyway` on the PATH prints the sample):
mkdir -p /tmp/dbm/lib/flyway      # the gate expects an installation around the launcher
printf '#!/bin/sh\ncat "%s"\n' "$PWD/flyway-info.sample.json" > /tmp/dbm/flyway && chmod +x /tmp/dbm/flyway
PATH=/tmp/dbm:$PATH clearance gate hold --config gate.yaml --dry-run --repo example/app --head $(git rev-parse HEAD) > description.json
clearance gate test --kind pack.json --input description.json      # tier 3: db:data-loss, with no core
```

## Run it

The scenarios of the CI job are a test, [`e2e_test.go`](e2e_test.go): `DBMIG_E2E=1 go test ./examples/gates/db-migration/...`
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
   `internal/dbgate`) under your own reverse-DNS name, regenerate the pack, and sign it
   ([docs/change-description.md](../../../docs/change-description.md#signing-a-pack)). Give it to your Clearance admin
   (`CLEARANCE_KIND_PACKS`, `CLEARANCE_KIND_SIGNERS`): a gate never brings its own rules, and a change of a kind the core
   has not loaded is refused.
2. Register the gate as a provider (`CLEARANCE_PROVIDERS`: `db-migration-ci`, or `db-migration-go`, with the job's
   principal) and list the principal in `CLEARANCE_VERIFIERS`. The app needs an owner group in the directory
   ([docs/directory.md](../../../docs/directory.md)), and tier 3 an outside group (`CLEARANCE_GATE_OUTSIDE_GROUPS`).
3. The CLI gate: put `db-migration-scan` and Flyway on the job's PATH and use [`workflow.yml`](workflow.yml) (its apply is
   `db-migration-scan -apply`). The Go gate:
   run `db-migration-gate` in its place (`-dry-run` prints what it would register).

Supported: Flyway 10.x, tested in CI with 10.20.1. Flyway is expected to print `flyway info -outputType=json` as JSON
with `state` and `filepath` for each migration. The Go gate holds every tier while Clearance cannot be reached (`dbgate.Outage`), where the SDK's baseline
would let a tier 0 or 1 change land and record it afterwards, and it refuses to apply without a verified clearance
token; `-wait` bounds the wait only, never a migration that has started. `applyPath: none` in `gate.yaml` says nothing forces a migration through the gate yet: SDK-10 records and checks
that.

This is an example, not a released artifact: nothing here is built into the `clearance` binary.
