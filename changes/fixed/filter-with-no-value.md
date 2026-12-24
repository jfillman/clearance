- The person commands refuse a filter that is given with no value, such as `--app "$APP"` when `APP` is not set: exit 2,
  before any call. It was left out of the query and matched everything, for `exceptions resolve --all-matching` too. This
  is for `changes list`, `exceptions list`, `exceptions resolve`, `evidence`, `coverage`, `watch` and `breakglass list`
  ([docs/cli.md](docs/cli.md)). A script that passes an empty filter to mean "everything" must leave it out
  ([docs/upgrade.md](docs/upgrade.md)).
- A mirrored stream's `principals` and `readers` globs may be 256 characters long, as the schema says. The core counted
  bytes.
- The clearance chart quotes the name in `core.correlation.hmacKey.existingSecret`, so a name that YAML reads as another
  type, such as `null`, works.
- `POST /v1/records` answers an identifier too long for an index with a `400`, not a `503`, also when the database's messages
  are not in English.
