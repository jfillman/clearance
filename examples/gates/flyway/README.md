# Flyway behind the CLI gate

`gate.yaml` describes each pending migration of `flyway info -outputType=json` as an item of
`com.example.flyway-migration` (`pack.json`): a versioned migration is tier 2, one whose description names a drop,
truncate or delete tier 3, a repeatable migration tier 1. The migrations (`migrations/*.sql`) and the redacted
`flyway info` output are bound, so a migration edited after the hold is refused at release. The connection details
Flyway prints are redacted before the output is hashed, and only each migration's version, category and description
leave the runner.

Try it without a database: `flyway-info.sample.json` is what `flyway info` prints for the two migrations here.

```
clearance kinds lint pack.json
clearance gate hold --dry-run --repo example/app --head $(git rev-parse HEAD)   # needs flyway on the PATH
```

`workflow.yml` is the GitHub Actions job. See [docs/cli-gate.md](../../../docs/cli-gate.md).
