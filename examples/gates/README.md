# Example gates for the CLI gate

Each directory is a complete gate for `clearance gate` ([docs/cli-gate.md](../../docs/cli-gate.md)): a `gate.yaml`
(`clearance.gate/v1`), a kind pack (`pack.json`, named under `com.example.`), a sample of the dry run's output, and a
workflow. The packs are examples: copy one, rename its kind under your own reverse-DNS name, sign it, and give it to
your Clearance admin to load (`CLEARANCE_KIND_PACKS`, `CLEARANCE_KIND_SIGNERS`). A gate never brings its own rules.

| Example | The change | The apply |
| --- | --- | --- |
| [flyway](flyway) | the pending migrations `flyway info -outputType=json` lists | `flyway migrate` |
| [helm](helm) | the objects `helm template` renders (no Argo CD) | `helm upgrade --install` |
| [db-migration](db-migration) | each statement of the pending Flyway migrations, tiered by what the SQL does (a dropped column or an unrecognised statement is tier 3, an index tier 2); also written in Go on `sdk/gate` | `db-migration-scan -apply` (`flyway migrate` on the checked copy) |

`flyway` and `helm` pass the provider conformance suite's deployment assertions (`TestGateExamplesConformance` in `cmd/clearance`).

`db-migration` is the reference gate (SDK-5): the same gate on the CLI gate and in Go, and a CI job that runs both against
real Flyway and PostgreSQL on kind (`.github/workflows/db-migration-gate.yaml`). See its [README](db-migration/README.md).
