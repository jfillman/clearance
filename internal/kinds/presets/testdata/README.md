# Samples for `clearance gate init` and the mapping presets

Made-up outputs in the shape two common tools print, used by the presets' tests and by `gate init`'s (SDK-13):

- `flyway-info.json`: the shape of `flyway info -outputType=json`, one applied and two pending migrations.
- `helm-diff.json`: the shape of a Helm diff plugin's JSON output, a list of objects with `api`, `kind`, `namespace`,
  `name` and `change`.

They hold no real names or values.
