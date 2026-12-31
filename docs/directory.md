---
summary: "How the gate learns each person's groups and each app's owner, from a Backstage catalog or one YAML file; with neither, nobody can clear."
brief: >-
  The gate decides who may clear a tier 2 or tier 3 change from three lookups: a person's groups, an app's owner
  group and the apps a person owns. The group directory serves them in one of two kinds: backstage, reading a
  Backstage catalog, or file, one YAML file with the clearance.directory/v1 schema for an install with no
  Backstage. With neither, nobody is in any group and no one can clear a tier 2 or 3 change. The approver rules
  are the same either way: the owner or outside group, never the proposer or a source author, never twice. The
  page covers settings, the file, changes as evidence, where an owner comes from, an app with no owner, and
  doctor checks.
audience: [operate, author]
depth: 3
component: gate
ids: [OS-13]
---

# The group directory file

Status: Built. Run on a test cluster (OpenShift Local, 2026-12-23): a member of the owner group in the file cleared a tier 2 change.

The file schema (`clearance.directory/v1`), the settings (`CLEARANCE_DIRECTORY_*`) and the chart values (`directory.*`) are public
contract.

The gate decides who may clear a tier 2 or tier 3 change from three lookups: a person's groups, an app's owner group, and the
apps a person owns. The group directory serves them. It is one of two kinds: `backstage`, a Backstage catalog, or `file`, one
YAML file for an install with no Backstage. With neither, nobody is in any group and no person can clear a tier-2 or tier-3
change; the core and the api log this at start.
The gate's approver rules are the same either way: the owner (or outside) group, never the proposer or a source author, never
twice.

## Kinds and settings

| Setting | Chart value | Meaning |
|---|---|---|
| `CLEARANCE_DIRECTORY_KIND` | `directory.kind` | `backstage`, `file`, or empty: the kind is taken from the settings that are set (none: no directory). A kind whose settings are missing, or the settings of both kinds, refuses to start (and to render). |
| `CLEARANCE_DIRECTORY_URL` | `directory.backstage.url` | The `backstage` kind: the catalog's base URL (http or https, no credentials, query or fragment). A person's groups are their User entity's `memberOf` relations; an app's owner is its Component's `spec.owner`. |
| `CLEARANCE_DIRECTORY_TOKEN_FILE` | `directory.backstage.tokenFile` | The bearer token sent to the catalog, re-read on every call and never logged. Default `/var/run/clearance/backstage-token`: the chart projects a service-account token there. With the chart value set, the chart projects none and you mount the file (`core.extraVolumes`, `api.extraVolumes`). |
| `CLEARANCE_DIRECTORY_TOKEN_AUDIENCE` | `directory.backstage.tokenAudience` | The audience of the projected token (chart default `backstage`). The core and the api log it at start; they do not check it. |
| `CLEARANCE_DIRECTORY_FILE` | `directory.groups`, `directory.apps`, `directory.existingConfigMap` | The `file` kind: the file below. |
| `CLEARANCE_DIRECTORY_POLL_SECONDS` | `directory.pollSeconds` | How often the file is re-read (default 10, up to 3600). |

`directory.backstage.tokenExpirationSeconds` (default 3600) is the projected token's life. The old chart value `backstage.tokenExpirationSeconds` still works as a deprecated alias (`D-backstage-values`); the new value wins when both are set.

### Deprecated names

The names the `backstage` kind had before still work, as aliases, until their removal ([deprecations.md](deprecations.md)). The
new name wins when both are set. With only the old names set, the core, the api and the chart's render are as before, apart from
the deprecation notices.

| Deprecated | Use instead | Id |
|---|---|---|
| `BACKSTAGE_URL` | `CLEARANCE_DIRECTORY_URL` | `D-backstage-env` |
| `BACKSTAGE_TOKEN_FILE` | `CLEARANCE_DIRECTORY_TOKEN_FILE` | `D-backstage-env` |
| chart `backstage.url` | `directory.backstage.url` | `D-backstage-values` |
| chart `backstage.tokenAudience` | `directory.backstage.tokenAudience` | `D-backstage-values` |
| chart `backstage.tokenExpirationSeconds` | `directory.backstage.tokenExpirationSeconds` | `D-backstage-values` |

A process that reads `BACKSTAGE_URL` or `BACKSTAGE_TOKEN_FILE` logs one warning at start naming the replacement and the removal
date, and counts the use in `clearance_deprecated_use_total{item="D-backstage-env"}`. A render on `backstage.url` carries a
`# DEPRECATED (D-backstage-values)` comment in the core's and the api's env, and the install notes say so. With only the old
values the chart still renders `BACKSTAGE_URL` and `BACKSTAGE_TOKEN_FILE`; with the new ones it renders the `CLEARANCE_DIRECTORY_*`
names.

## The file

```yaml
apiVersion: clearance.directory/v1
groups:
  team-web:
    members: [user:alice, user:bob]
  team-data:
    members: [user:carol]
apps:
  web:
    owner: team-web
  pipeline:
    owner: team-data
```

- `groups` maps a group name to its `members`. A member is `user:<login>`, the form the core puts in approvals (compared without
  regard to case). A service identity, bot or agent is not a member.
- `apps` maps an app to its `owner`, a group defined above.
- Names are lowercase letters, digits, `.`, `_` and `-`.
- A group is reported as `group:default/<name>`, the form the Backstage directory reports, so a record names the same group
  whichever directory is in use.

Parsing is strict. These are errors, each named in the message: an unknown field, a member not in the form `user:<login>`, a member
listed twice, an app owned by a group that is not defined, an app with no owner, a repeated key, an anchor or alias, a second
document, and a file over 1 MiB.

## File settings

The core and the API both read `CLEARANCE_DIRECTORY_FILE`. The core refuses to start when it and a catalog URL
(`CLEARANCE_DIRECTORY_URL` or `BACKSTAGE_URL`) are both set, or when the file is invalid.

Chart values: `directory.groups` and `directory.apps` are rendered into a ConfigMap and mounted at `/etc/clearance/directory`; or
`directory.existingConfigMap` mounts a ConfigMap you manage (for example from GitOps) that holds the file as `directory.yaml`.
`directory.pollSeconds` sets the interval (empty is the default; a number must be over 0). Setting `groups`, `apps` or `existingConfigMap` with `directory.backstage.url` or `backstage.url` is a render error; `pollSeconds` alone is not.

## Changes are evidence

The core re-reads the file with no restart. A valid new file is recorded as one `directory.load` record (target `directory:file`,
`args_sha256` and the result carrying the file's sha256), so the chain shows which directory was in force when a change was cleared.
The core records the file it starts with too, so a restart adds one record. An invalid new file is refused: the last good file stays
in force, the refusal is logged, no record is written, and `GET /readyz` carries it:

```json
"directory": {"source": "file", "hash": "<sha256 in force>", "error": "directory file: ..."}
```

`/readyz` stays 200: the core is one replica and also serves records. Watch the `directory.error` field.

## Where a change's owner comes from, and how it changes

Clearance stores no owner for an app. The owner group is set on each change when it is registered (`Service.Register`, `internal/gate/service.go`). It is the first of these that answers:

1. The `owner` field of the change request ([`schemas/change-request.schema.json`](https://github.com/jfillman/clearance/blob/main/schemas/change-request.schema.json)).
2. The directory's owner for the app: the Backstage Component's `spec.owner`, or the `apps:` map of the directory file.
3. The owner fallback (`CLEARANCE_GATE_OWNER_FALLBACK`).
4. The policy's first outside group. The owner clear of a tier 3 change then comes from that group too, and its outside clear from any outside group. With one outside group, both people come from it, so set a fallback that is another group.

What happens when the same change is registered again (same repository, pull request and head):

- A change that is still holding takes the new owner (`TestReRegisteringAHoldingChangeTakesTheNewOwner`, `internal/gate/gate_test.go`).
- A decided change (cleared, denied, an exception) keeps its owner and its decision. A different owner is ignored and no error is raised. A new proposer or source name in the registration is still added to the change's people and recorded as `deploy.people`.
- A new head on the pull request is a new change. It gets the owner current at that time. The exception is a saved Terraform plan: its change is keyed by repository, workspace and plan digest, not by head, so a new head that registers an already-decided plan returns the existing change with its old owner.

No API route, CLI command or admin tool changes an owner. To change who owns an app, change the owner in the directory (the Backstage catalog, or the `apps:` map of the file). The file is re-read every 10 seconds by default (`CLEARANCE_DIRECTORY_POLL_SECONDS`), and a Backstage owner lookup is cached for 300 seconds, so an owner update can take that long to show. Each valid file load is recorded as `directory.load` (see [Changes are evidence](#changes-are-evidence)). Then re-register the holding change, or push a new head. A decided change keeps its owner, and its evidence records are never rewritten.

## An app with no owner

When none of the four answers (no `owner` in the request, no owner for the app in the directory, no fallback and no
outside group), the change is still registered, with an empty owner group. A tier 0 change needs no person and clears as
usual. The core logs a warning naming the app, and the change summary on every `deploy.*` record and stream event
carries `ownerMissing: true`, so the UI, Slack and the CLI can show it.

A change that needs an owner clear cannot get one: every clear is refused `DG-NO-OWNER` (403), "app <app> has no owner
group, so no one can give its owner clear". To fix it:

1. Set the app's owner in the directory (the Backstage Component's `spec.owner`, or the `apps:` map of the file), or set
   `CLEARANCE_GATE_OWNER_FALLBACK`.
2. Register the change again (re-run the check that registers it, or push a new head). A holding change takes the new
   owner (see above), and a person from that group can clear it.

`clearance doctor directory --apps <app>` warns about an app the file does not list before a change for it is held.

## Doctor

```
clearance doctor directory --file directory.yaml --apps web,pipeline
```

It names the file in use and its hash, exits 1 if the file is invalid, and warns on: an app whose owner group has no members (a
change nobody can clear), an app named in `--apps` that the file does not list (no owner), a group that owns no app,
and a member who has an email address and no login, itself or by an approver alias (`CLEARANCE_APPROVER_ALIASES`, read from
the environment): a change proposed under that person's login could be cleared by them ([people.md](gate/people.md)). A support bundle has the number of such members, not their names. The general
`clearance doctor` (N-3) is not built; this is its directory check.

## Not in this

A directory that reads groups from people's ID tokens (an OIDC groups claim) is later work.
