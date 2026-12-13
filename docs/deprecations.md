# Deprecations

Clearance removes a flag, route, parameter, field or setting only after it has been deprecated in public.

## Policy

- An item is removed only after at least 90 days and at least two minor releases since the release that deprecated it,
  whichever is longer.
- The release that deprecates an item adds a `Deprecated` entry to [`CHANGELOG.md`](https://github.com/jfillman/clearance/blob/main/CHANGELOG.md)
  (a file under `changes/deprecated/` in the pull request) naming the item, its replacement and the earliest removal date.
- A deprecated item keeps working until it is removed. Using one logs one warning per process that names the replacement
  and the removal date, and adds one to the counter `clearance_deprecated_use_total{item="<id>"}`.
- A deprecated HTTP route or parameter answers with the `Deprecation` header ([RFC 9745](https://www.rfc-editor.org/rfc/rfc9745)),
  the `Sunset` header ([RFC 8594](https://www.rfc-editor.org/rfc/rfc8594)) and a `Link` header with `rel="deprecation"`
  that points to this page.
- A deprecated command-line flag prints a warning to stderr, once per invocation.

## Deprecated items

Every item has an id of the form `D-<short-name>`. A test holds this table and the registry in `internal/deprecation` to the same ids.

| Id | Deprecated | Replacement | Deprecated in | Earliest removal |
| --- | --- | --- | --- | --- |
