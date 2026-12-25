---
summary: "Reference for the person CLI, clearance or clr: sign in, read, clear and deny, plus operator commands for upgrade, chain, restore and support."
brief: >-
  The person commands in the one clearance binary call the read API with your own ID token, so the API sees you,
  never a delegate, and shows what a portal's Clearance pages would. Writes (clear, deny, resolve, break-glass)
  go to the core with the same token. The page covers installing the command and its clr alias, configuration, signing in, the
  command list, and the exit codes. It also documents operator commands: upgrade check, chain verify and chain
  clear-suspect, restore verify and support-bundle (both beta), and trust-root build. It ends with examples, the
  writes in detail, and the server side of the API.
audience: [operate]
depth: 3
component: api-cli-web
---

# The person CLI (`clearance`, alias `clr`)

Using Clearance without a portal: sign in, read, and write. It is the existing `clearance` binary
([core.md](core.md)); the person commands call [clearance-api](clearance-api.md) with **your own ID token**, so the api
sees `user:<you>` (never a delegate) and shows you exactly what a portal's Clearance pages show you. The
[writes](#writes) (clear, deny, resolve, break-glass) go to the core with the same token.

## Install it

With Go 1.26 or newer, at the release your core runs:

```
go install github.com/{{ clearance_repo }}/cmd/clearance@{{ clearance_tag }}
```

It goes to `$(go env GOBIN)` if that is set, otherwise to `$(go env GOPATH)/bin`. That folder must be on your `PATH`. The release ships no CLI archive yet.

## `clr`

`clr` is the same binary under another name, as a symlink; messages then say `clr`:

```
ln -s "$(command -v clearance)" ~/bin/clr
```

Nothing dispatches on the name beyond that, so a copy or a hard link works too.

## Configuration

Precedence: flags, then environment, then a small config file.

| Setting | Flag | Environment | Config file key |
|---|---|---|---|
| clearance-api URL | `--api` | `CLEARANCE_API_URL` | `api_url` |
| core URL (the write phase) | `--url` | `CLEARANCE_URL` | `url` |
| people IdP issuer | | `CLEARANCE_OIDC_ISSUER` | `oidc_issuer` |
| IdP public client id | | `CLEARANCE_OIDC_CLIENT_ID` | `oidc_client_id` |
| scopes (default `openid profile email`) | | `CLEARANCE_OIDC_SCOPES` | `oidc_scopes` |

The file is `$XDG_CONFIG_HOME/clearance/config.yaml`, else `~/.config/clearance/config.yaml`, and holds URLs and the
issuer only:

```yaml
api_url: https://clearance-api.example.com
oidc_issuer: https://dex.example.com/dex
oidc_client_id: clearance
```

Any other key (a `token`, a `client_secret`) is refused, so a secret pasted there fails loudly instead of being kept.
URLs are `https`; plain `http` is accepted for `localhost` only, because a token must not cross a network in the clear.
Redirects are never followed.

## Signing in

`clearance login` runs the OIDC **device-code** flow against the people IdP (a Dex instance, say; any IdP with
discovery and the device flow in production). Nothing listens on your machine, so it works over SSH.

```
$ clearance login
To sign in, open  https://dex.example.com/dex/device
and enter the code  ABCD-EFGH
Waiting for you to approve...
signed in as user:erin; the token is kept in the OS keychain and used until 2026-11-13T13:00:00Z (at most 1 hour)
```

The client is **public**: the CLI has no client secret and sends none.

### Where the token lives and how it is used

- Only the **ID token** is kept, in the **OS keychain** (macOS Keychain, Windows Credential Manager, the Secret Service
  on Linux; service `clearance-cli`). The access token and any refresh token the IdP returns are dropped unread;
  the people IdP issues no refresh token.
- **Never a file.** On a machine with no keychain `login` fails and says so; use `--token-stdin`.
- **At most an hour.** A token stops being used at its `exp`, or an hour after it was issued or saved, whichever is
  first; an expired one is deleted from the keychain and the command says `run clearance login`.
- `--token-stdin` reads one token from stdin and keeps it in memory for that invocation only (automation, or a machine
  with no keychain). `CLEARANCE_TOKEN` does the same from the environment; it warns on a terminal because it can end up
  in a process listing or shell history. Neither touches the keychain.
- The CLI never prints or logs a token or an `Authorization` header. It does not verify the token's signature (the IdP
  gave it to it over TLS, and clearance-api verifies it on every call); it reads `exp` and `iat` to enforce the hour.
- `clearance logout` removes the keychain entry. The IdP has no revocation here, so the token stays valid at the api
  until its `exp`; it is just no longer held.
- On macOS the keychain library runs `/usr/bin/security -i` and writes the save command to its standard input, so
  the token is in a pipe and in no process's argument list (not visible to `ps`; checked by polling `ps` through
  repeated saves). Reads use `security find-generic-password -w`, which prints to a pipe. Phase 1 documented the
  token as briefly on the command line; that was wrong for this library version (go-keyring v0.2.8) and is corrected
  here. No cgo binding is used or needed: the release is a static `CGO_ENABLED=0` binary on distroless and a cgo
  Keychain library would break it. One limit: a macOS entry holds about 4 KiB, so an ID token over roughly 2.5 KB
  (many group claims) cannot be saved and `login` says so; use `--token-stdin` then.

### The IdP side (Dex)

With Dex, the IdP needs the `urn:ietf:params:oauth:grant-type:device_code` grant enabled, a public static client
`clearance` (`public: true`, `redirectURIs: ["/dex/device/callback"]`), and 1 hour ID tokens with no refresh grant. Point
the CLI at it: `CLEARANCE_OIDC_ISSUER=https://dex.example.com/dex`, `CLEARANCE_OIDC_CLIENT_ID=clearance`. The ID token's audience
is the client id, which is what clearance-api's OIDC settings accept. For another IdP: enable the device authorization
grant for a public client, allow the `openid` scope, and issue ID tokens of an hour or less. The CLI trusts your system's
CA store for the IdP and the api; a private CA must be in it.

## Commands

Every command takes `--api`, `-o table|json|jsonl|yaml` and `--token-stdin`. Output defaults to a table on a terminal
and JSON otherwise. JSON is the api's answer verbatim; `jsonl` is one line per item of a list. Flags and positional
arguments may be mixed (`changes show c-1 -o json`).

| Command | What it reads |
|---|---|
| `login`, `logout`, `whoami` | sign-in (above); `whoami` is `GET /v1/whoami` |
| `inbox` | the holding changes you may clear now: `GET /v1/clearances?awaiting=me` |
| `changes list [--app --env --state --tier --since --limit --all]` | `GET /v1/clearances` |
| `changes show <id>` | one change: why this tier, what it needs and the approvals so far, what it binds to, the outcome, the attestation summary |
| `changes history <id>` | the change's `deploy.*` records in chain order: `GET /v1/clearances/{id}/records` |
| `attest get <id>` | the attestation's summary (digest, backend, Rekor index, record seqs) |
| `attest download <id> -o <file>` | the Sigstore bundle as the api serves it (`-o -` for stdout; `--force` overwrites). Here `-o` is the file |
| `attest verify <id>` | the api verifies the stored bundle (`GET /v1/clearances/{id}/attestation/verify`, with the trust **the api** holds) |
| `attest verify <id> --trust-root ... --identity ... --issuer ...` (or `--key ...`) | downloads the bundle and verifies it **here, offline**, with the same code as `attest verify --file` and **your** trust inputs; nothing the api says is trusted |
| `exceptions list [--scope --kind --tool --app --since --until]` | `GET /v1/exceptions`; `--scope` matches an exception's app, target, cluster or environment here, after the read |
| `coverage [scope] [--from --to]` | `GET /v1/coverage` |
| `evidence [--trace --business --tool --app --coverage --since --until --principal --agent --limit --all]` | `GET /v1/evidence` |
| `watch [--types --app --change --tool --count --after]` | `GET /v1/stream` (server-sent events) |

A filter with no value, such as `--app "$APP"` when `APP` is not set, is refused (exit 2): it would match everything.

`--since` takes an RFC 3339 time, a date, or a span back from now (`30m`, `24h`, `7d`). `--limit` is 1 to 200 per page;
`--all` follows the cursor (at most 2000 items).

`attest verify <id>` is this command; `attest verify --file <bundle> ...` (no change id) is the original offline file
verifier, unchanged. `--change <id>` is accepted in place of the leading id.

`watch` reconnects with `Last-Event-ID` when the server ends the stream (it does every 10 minutes) or the connection
drops, drops events it already showed, and stops (exit 4) when the token runs out; `--after <seq>` resumes from a seq you
noted. Events print as lines (`-o table`), or as the event's JSON per line.

`changes history` and `attest verify` (server-side) need a clearance-api with the change-history and attestation reads;
against one without them the command says so (exit 6) instead of failing obscurely. `inbox` and `whoami` need the api
release that carries `awaiting=me` and `/v1/whoami`.

## `clearance upgrade check`

What upgrading to a release changes and what must go first (N-6d):

```
clearance upgrade check --to {{ clearance_tag }} --url https://clearance.example.com --token-file /path/to/token \
  --provider argocd-agent=0.58.0 --provider observe-k8s=0.58.0
```

It reads the running core's `GET /v1/version` (or `--current-file` with a saved answer), the target release's
`compat.json` and notes (release assets; `--compat` and `--notes` take a file or an https URL instead), and prints what the
schema does, whether the release is **no-rollback**, which providers the target core would refuse (they go first), and the
release-note lines about migrations and upgrade steps. Exit 1 when something blocks (a target older than the running core or
the data, a core older than the schema's `min_core`), or when the core or one of those files cannot be read. Exit 2 is a usage error. It does not run `clearance doctor`, which does not exist yet (N-3);
it says so. See [Upgrading](upgrade.md).

## `clearance chain verify`

Verifies the evidence chain from genesis and prints the record count and the head hash. It only reads. It is not one of
the person commands above: it needs no sign-in and takes no `--api`, `-o` or `--token-stdin`; it reads a JSONL dump or a
database directly.

```
clearance chain verify (--file <jsonl> | --dsn <dsn>) [--anchor <count>:<head>]
clearance chain verify --stream <id> [--dsn <dsn>]
```

| Flag | Default | Meaning |
|---|---|---|
| `--file <path>` | none | A JSONL dump, one record per line (for example `psql "$CLEARANCE_DSN" -Atc "select record::text from clearance_evidence order by seq"`). `-` reads stdin. Blank lines are skipped; a line must be shorter than 16 MiB (a line of exactly 16 MiB fails with `token too long`). |
| `--dsn <dsn>` | `$CLEARANCE_DSN` when `--file` is not given | A Postgres DSN, opened read-only. |
| `--anchor <count>:<head>` | none | A checkpoint kept elsewhere: `<count>` is a number of records (0 or more) and `<head>` is the 64-hex head hash (upper or lower case; anything else is a usage error). The chain must still hold it, which catches truncation and a rewrite before that point. |
| `--stream <id>` | none | Verifies a mirrored stream (see [Sync](sync.md)) read from the database named by `--dsn`, instead of the core's own chain. It takes only `--stream` and `--dsn`; the other flags are refused. |

Give exactly one of `--file` and `--dsn` (or set `CLEARANCE_DSN`); both, neither or a stray argument print the usage and
exit 2.

**Environment.** `CLEARANCE_DSN` (the `--dsn` default). With a database, `CLEARANCE_DB_AUTH` and its settings
(`CLEARANCE_DB_IAM_PROVIDER`, `CLEARANCE_DB_IAM_REGION`, `CLEARANCE_DB_SSL_ROOT_CERT_FILE`) apply as they do for the
core, so an `iam` database is reached with the command's own ambient credentials and no password
([The core](core.md)).

**Output.** On success, `ok <count> head <hash>` on stdout. A bad record, including a line that is not a JSON object, prints `bad seq <n>: <reason>` on stdout (not stderr), with exit 1. With
`--anchor`, a chain that does not hold the checkpoint prints the reason followed by `(ok <count> head <hash>)`. Other
errors (a file or database that cannot be read) go to stderr as `chain verify: ...`. With `--stream`, a
chain that fails prints `bad: <problem>` lines, and success prints `ok <count> head <hash>` (plus `(from anchor <n>)` when
the stream starts at an anchor), so a copy and its source compare as one string only when the stream starts at genesis. For an anchored stream, compare the count and the head.

| Exit | Meaning |
|---|---|
| 0 | the chain verifies (and holds the `--anchor`, when given) |
| 1 | a bad record, an anchor the chain does not hold, or an error reading the input or the database |
| 2 | usage error: bad flags, both or neither of `--file` and `--dsn`, or an `--anchor` that is not `<count>:<head>` with a non-negative count and a head of 64 hex characters |

`--stream` uses the same codes, and exit 1 also covers a stream that is not registered in that database. The
[`clearance verify --stream`](sync.md) command is the fuller check of a mirrored stream and has its own exit 2.

## `clearance packet`

Makes an evidence packet from the chain, or with `--stream <id>` from a mirrored stream on a database
(`clearance packet (--dsn <dsn> [--stream <id>] | --file <jsonl>) --out <dir>`). The flags, the files and the notice
about streams that are not included are on [the evidence packet](packet.md). Exit 0: written; 1: no packet was written
(a chain or stream that does not verify, an unknown, anchored or diverged stream, or a read or write failure); 2: usage
error, including `--stream` with `--file`.

[`clearance verify`](verify.md) of a `--stream` packet exits 2, not 0, when a carried record comes after the sender's
last checkpoint.

## `clearance chain clear-suspect`

Clears the chain-suspect markers after an investigation. When the core finds a bad record it records a marker and stays
in the chain-suspect state; a restart does not clear it. This command is how an operator clears it, with a reason that
is kept ([The store](core/store.md#the-store-internalstore)).

```
clearance chain clear-suspect --dsn <dsn> --reason "<text>" [--by <name>]
```

| Flag | Default | Meaning |
|---|---|---|
| `--dsn <dsn>` | `$CLEARANCE_DSN` | A Postgres DSN of the core's database. Required, by flag or environment. |
| `--reason <text>` | none | Why the finding is cleared: what was investigated and what was done. **Required**; blank text is refused. At most 512 bytes of UTF-8 text; tab and newline are allowed, but any other C0 control character (such as ESC or NUL), DEL (U+007F), invalid UTF-8 and the character U+FFFD itself are refused. Other Unicode, including C1 controls such as U+0085, is accepted. |
| `--by <name>` | the OS user running the command | Who clears it: 1 to 128 bytes of UTF-8 text on one line: no tab or newline, no other C0 control character or DEL, no invalid UTF-8 and no U+FFFD; C1 controls are accepted. |

**Environment.** `CLEARANCE_DSN` (the `--dsn` default) and the `CLEARANCE_DB_AUTH` settings, as for `chain verify`.
The OS user comes from the account running the command, or `$USER` when that cannot be read.

It sets the clear on every marker not yet cleared, in one transaction, and prints one line per marker
(`cleared marker <id>: seq <n> found <time>: <reason>`), then `cleared <n> marker(s) by <name> at <time>; restart the
core: ...`. With no uncleared marker it prints `no chain-suspect marker to clear` and exits 0. It does not need the core
stopped: a running core keeps its state until it restarts, and that start records each clear in the chain. The start also verifies the chain, but only from the newest trusted
checkpoint (from genesis when there is none), so a bad record before that checkpoint is not read again at the start and
the clear can be recorded without rereading it; the background verifier then re-verifies the whole chain from genesis
once the core serves ([The core](core.md)), and a restart is not a full recheck. A clear is recorded only if the audit append succeeds: on a failure the core logs the error and carries on,
leaving the clear unrecorded. Check the core log after the restart. A restart retries a pending clear only when no
marker is uncleared: if a background verification has recorded a new marker meanwhile, the core starts in chain-suspect
and skips the retry, so investigate and clear that marker, then restart. The chain alerts are described in [Consumers](consumers.md).

| Exit | Meaning |
|---|---|
| 0 | the markers were cleared, or there were none |
| 1 | an error: the database settings, the connection or the update |
| 2 | usage error: no `--dsn` and no `$CLEARANCE_DSN`, a stray argument, no `--reason`, or a `--reason` or `--by` the store refuses (a `--reason` over 512 bytes or with a C0 control character other than tab and newline, DEL, invalid UTF-8 or U+FFFD, or a `--by` that is whitespace only, over 128 bytes, on more than one line, or with a C0 control character, DEL, invalid UTF-8 or U+FFFD; an empty `--by` means the OS user, so it is refused only if that name is) |

## `clearance restore verify` (beta)

**Beta**: the flags and the output may change in a minor release. Checks a restored database before a core starts on it
([Backup and restore](backup.md)). Like `chain verify` it needs no sign-in and reads the database directly.

```
clearance restore verify --dsn <dsn> (--witness-policy <file> | --no-witness)
                         [--checkpoint <file> [--log-keys <file>]] [--timeout <duration>]
```

| Flag | Default | Meaning |
|---|---|---|
| `--dsn <dsn>` | `$CLEARANCE_DSN` | A Postgres DSN of the restored database. The checks read through a read-only pool; a finding is written to the database as a chain-suspect marker. |
| `--witness-policy <file>` | `$CLEARANCE_LEDGER_WITNESS_POLICY_FILE` | The ledger's witness policy (the chart's `ledger.witnessPolicy`). **Every** witness it names is asked, whatever the quorum. |
| `--no-witness` | off | The deployment never ran the ledger: check the chain only. Refused when the database holds a witnessed checkpoint. Excludes `--witness-policy`. |
| `--checkpoint <file>`, `--log-keys <file>` | none | [A newer checkpoint](core/binary-api.md#check-a-restore-against-a-newer-checkpoint), and the log's vkeys. |
| `--timeout <duration>` | `20s` | How long one witness may take to answer. |

**Environment.** `CLEARANCE_DSN`, `CLEARANCE_LEDGER_WITNESS_POLICY_FILE` and the `CLEARANCE_DB_AUTH` settings, as for
`chain verify`.

What it checks, in order:

1. The chain verifies from genesis (as `chain verify --dsn`): `chain: ok <count> head <hash>`.
2. The last witnessed checkpoint the database holds (`clearance_ledger_checkpoints`): its note agrees with its row, the
   chain holds at least that many records, and the chain's first records hash to that checkpoint's root.
3. Every witness of the policy is sent that checkpoint at its own size (the tlog-witness `add-checkpoint` request with
   `old <size>`). A witness that still holds exactly that checkpoint answers with a fresh cosignature, which must verify
   over that checkpoint's text under the key the policy names. A 409 with the witness's size says it holds more records
   (**ahead**) or fewer (**behind**); the 409 `clearance-witness` gives for a different tree of that size is a **fork**.
   Every `witness` line of the policy is asked, including one the quorum does not reach. The request never moves a
   witness forward: a witness accepts it only at the size it already holds, and then records nothing.
4. So the next record continues from the head every witness cosigned. A chain that does not is a **finding**: records
   a witness cosigned that the restored chain lacks, a fork, or a chain that does not match its own witnessed
   checkpoint. A finding is written as a chain-suspect marker (`finding recorded as chain-suspect marker <id>: seq
   <n>: <reason>`), so a core started on the database is in chain-suspect until `chain clear-suspect`; a second run
   adds none. A core with the ledger on asks its witnesses
   at every start, so clearing the marker without the missing records brings a new one ([what to do
   then](backup.md#when-the-records-are-gone-for-good)). A core that opens its log does not start while
   the volume or the database's own checkpoint holds more records than the chain (`ErrChainBehind`) ([Restoring](backup.md#restoring)).

It fails closed. A witness that cannot be reached, refuses, answers with a cosignature that does not verify, is behind the
database, or is ahead of the database's checkpoint but within the chain (the root it signed at that size cannot be checked
without the log's checkpoint of that size), fails the check without a marker: nothing about the chain was found, and
nothing was confirmed either. So does any other answer, a plain 409 or a 422 included: another witness implementation may
answer a different tree of that size that way, but so may a proxy, so it is inconclusive and never a fork. A database with no witnessed checkpoint fails unless `--no-witness` is given. An uncleared marker
already in the database is reported as a `note:` line; markers that cannot be read fail the check.

A run that reaches a verdict ends with `PASS: ...` or `FAIL: ...`. A policy file or a database that cannot be read prints
`restore verify: ...` on stderr and exits 1 with no verdict line. A finding whose marker cannot be written prints
`finding (NOT recorded: <error>): ...` and fails: that finding is not durable, so do not start a core on the database.

| Exit | Meaning |
|---|---|
| 0 | the chain verifies and every witness holds the database's checkpoint (or, with `--no-witness`, the chain verifies and the database holds no witnessed checkpoint) |
| 1 | a finding (recorded, or not recorded when the marker write failed), a check that could not be confirmed, a bad record, markers that cannot be read, or an error reading the policy or the database (no verdict line then) |
| 2 | `REFUSED: ...` (the checkpoint file), or a usage error: no `--dsn` and no `$CLEARANCE_DSN`, neither or both of `--witness-policy` and `--no-witness`, a stray argument, or a `--timeout` that is not positive |

## `clearance kinds lint` and `clearance gate test` (beta)

**Beta**: both run on files, offline, with no core and no sign-in. See [the change description](change-description.md#explain-lint-and-test-beta).

```
clearance kinds lint <pack.json>...
clearance gate test --kind <pack.json> --input <description.json>
```

`kinds lint` checks each pack against `schemas/kind.schema.json`, compiles the CEL of every rule with the kind library,
checks each rule's `class` against the operational classes, and runs the pack's fixture tests. A rule that
names no `class` gets a warning, which does not change the exit code: a change on which no fired rule names a class is
recorded as `availability`. It prints one block per
pack and exits 0 only when every pack passes (1 when one fails, 2 on a usage error). `gate test` binds the description
to the pack and prints each item's tier and the rules that fired (exit 1 when the description is refused). For
`manifest-tree` it prints the bound items only: those tiers are the core's code, and
`POST /v1/clearance-policy/explain` gives them.

## `clearance kinds fmt`, `clearance kinds explain --table` (beta) and `clearance gate init` (experimental)

Offline, on files, with no core. See [Rule tables](change-description.md#rule-tables-sdk-13).

```
clearance kinds fmt <pack.json>
clearance kinds explain <pack.json | terraform-plan> --table
clearance gate init --tool <name> --sample <file> [--sample <file>...] [--name <kind>] [--out <dir>]
                    [--provider <name>] [--scope <scope>] [--environment <env>] [--app <app>]
```

`kinds fmt` prints the pack (one kind as an object, several as a list) with every rule that a row compiles to written
as that row; other rules stay CEL. `kinds explain --table` prints each kind's rules as a Markdown table of item type,
op, tier and why; `terraform-plan` prints the Terraform baseline as rows, and `manifest-tree`, whose tiers are the
core's Go, has no table (exit 1). `gate init` writes `gate.yaml`, `pack.json` and `fixtures/<sample>.json` in `--out`
(default `.`), refusing to replace a file (exit 1). The kind is `--name`, default `com.example.<tool>`; every item
type starts at tier 2. `--provider` (default `<tool>-ci`), `--scope`, `--environment` and `--app` fill `gate.yaml`'s
`provider` and `target`. All three exit 2 on a usage error and 1 when a file cannot be read or does not load.

## `clearance support-bundle` (beta)

**Beta**: what the archive holds may change in a minor release. Writes one `tar.gz` for a support case. Nothing is sent
anywhere.

```
clearance support-bundle [--out <file>|-] [--logs <file>|-] [--log-lines <n>]
```

| Flag | Default | Meaning |
|---|---|---|
| `--out <file>` | `clearance-support-<UTC time>.tar.gz` | The archive, written mode 0600. An existing file is never replaced. `-` writes to stdout. |
| `--logs <file>` | none | A log to take the recent error and warning lines from (`kubectl logs` output, JSON or text). `-` reads stdin. |
| `--log-lines <n>` | `200` | How many of the most recent error and warning lines to keep, 1 to 10000. |

The archive holds one directory with:

- `version.txt`: the binary's version, Go version, platform, VCS revision and module versions;
- `settings.txt`: the **names** of the settings in the environment (`CLEARANCE_*`, `PG*`, `AWS_*`, `BACKSTAGE_*`,
  `OBSERVE_*`, `KUBERNETES_SERVICE_*`, `GOMEMLIMIT`, `GOMAXPROCS`), each as `set (value withheld)` or `empty`. **Every
  value is withheld**, not only the ones whose name looks secret;
- `doctor.txt`: the doctor checks this release has (`doctor directory`; the general `clearance doctor` is not built yet);
- `errors.log`: the last `--log-lines` lines at error or warning level. A line with an explicit level (slog's JSON
  `"level"` or text `level=`) is judged by that level only; a line without one is kept when it names `ERROR`, `WARN`,
  `WARNING` or `FATAL` in capitals, starts as a klog error or warning (`E1219 ...`, `W1219 ...`) or holds `panic:`. Only the
  first 16 KiB of a longer line is kept;
- `README.txt`.

Every file but `settings.txt` is scrubbed, **best-effort**, before it is written. First the shapes a credential takes
whatever its value: a PEM block, a URL's password, the whole value of an `Authorization`, `Proxy-Authorization`, `Cookie`
or `Set-Cookie` header (Basic, Bearer, Token or a cookie list), a bearer token, bare token shapes (GitHub `ghp_`, `gho_`,
`ghu_`, `ghs_`, `ghr_` and `github_pat_`, GitLab `glpat-`, Slack `xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`, AWS access key ids
`AKIA`/`ASIA`, JWTs `eyJ...eyJ...`), and the quoted (whole, escapes and spaces included) or unquoted value of a
credential-like key (password, secret, token, api key, private key, credentials, authorization). Then every setting's
value, and the contents of the file each `*FILE` setting names (whole and line by line, files up to 1 MiB that the
command can read), as written and as JSON and Go quoting escape them, longest first, are replaced with `<redacted>`. A
value of four characters or more is replaced wherever it occurs, except a boolean, number or duration under eight
characters. Such a value, or one under four characters, is replaced only as a whole token, and only when its setting's
name says it is a credential (`PASS`, `SECRET`, `TOKEN`, `KEY`, `DSN`, `CRED`, `AUTH`, `PRIVATE`, `SESSION`, `COOKIE`)
or it came from a file. Any other short value is not searched for in free text, because it would blank out ordinary words
and numbers. It is still never written as a setting. A file the command cannot read (permissions, over 1 MiB) is not
scrubbed for: a written archive does not prove its contents are absent, so read the archive before you send it. Run it
where the core runs, with the core's log piped in, so the core's own values are the ones scrubbed
([The support bundle](backup.md#the-support-bundle)).

| Exit | Meaning |
|---|---|
| 0 | the archive was written |
| 1 | the log could not be read, or the archive could not be written (including an existing `--out` file) |
| 2 | usage error: a stray argument or a `--log-lines` outside 1 to 10000 |

## `clearance trust-root build`

Builds a Sigstore TrustedRoot JSON document from public Fulcio chains and Rekor public keys, each with its validity
window. `attest verify --trust-root`, cosign and your pipeline's verify steps read it. Everything in the input is public
material; nothing is read from the environment and nothing is sent anywhere. The same inputs give the same bytes
([Trusted root](core/tokens.md#trusted-root-c-2a)).

```
clearance trust-root build --fulcio <chain.pem>[,uri=..][,start=..][,end=..]... \
  --rekor <key.pem>[,url=..][,start=..][,end=..]... [--fulcio-uri <url>] [--rekor-url <url>] [--out <file>]
```

| Flag | Default | Meaning |
|---|---|---|
| `--fulcio <pem>[,uri=<url>][,start=<RFC3339>][,end=<RFC3339>]` | none | A Fulcio chain: the PEM holds the intermediate(s) then the root, or the root alone. Repeatable; at least one is required. |
| `--rekor <pem>[,url=<url>][,start=<RFC3339>][,end=<RFC3339>]` | none | A Rekor public key. Repeatable; at least one is required. |
| `--fulcio-uri <url>` | empty | The Fulcio URL for every `--fulcio` with no `uri=`. |
| `--rekor-url <url>` | empty | The Rekor URL for every `--rekor` with no `url=`. |
| `--out <file>` | `-` | Where to write the JSON; `-` is stdout. A file is written with `os.WriteFile` mode 0644, which applies only when the file is created and is subject to the umask; an existing file keeps its mode. The command then prints `trust-root build: wrote <file> (<n> Fulcio chain(s), <m> Rekor key(s))` on stderr. |

`start` and `end` are RFC 3339 times; an omitted `start` defaults to the root certificate's NotBefore for a Fulcio chain and to the Unix epoch for a Rekor key, and an omitted `end` leaves the window open at the end. An `end` before the start (given or default) is refused, except that a zero time (`0001-01-01T00:00:00Z`) is treated as not given, so a Rekor `end=0001-01-01T00:00:00Z` is accepted and emitted with no end. An option other than the ones
listed, or one without a value, is refused. The command checks each chain (one chain, ending self-signed) before it
writes.

| Exit | Meaning |
|---|---|
| 0 | the document was written |
| 1 | an input could not be read or was refused (a bad option or time, a PEM that is not a valid chain or key), or the output could not be written (the file, or stdout with `--out -`); the message is on stderr as `trust-root build: ...`. A write to a pipe whose reader has closed ends the process with SIGPIPE instead (Go's behaviour for a broken pipe on stdout), so no exit code of 1 is returned there |
| 2 | usage error: bad flags, a stray argument, or no `--fulcio` or no `--rekor` |

## `clearance register` (CI step)

Registers a deployment with the [deployment gate](gate.md) from a CI job and prints one line, `<id> <state> tier <n>`
(plus `cleared_by` when policy or a person cleared it). It sends once and does not wait. It needs `--app`, `--env`,
`--cluster` and `--after` (a directory of the rendered manifests at this commit); `--before` is the same at the commit
before. `--url` (or `CLEARANCE_URL`) is the core's address, and the token is the CI job's OIDC token for `--audience`
(default `clearance`), `CLEARANCE_ID_TOKEN` in GitLab CI, or `--token-file`. `--dry-run` prints the request body and
stops. `--proposer`, the author, is by default `user:$GITHUB_ACTOR`, or `user:$GITLAB_USER_LOGIN` in GitLab, and `unknown` without either:
[it must match their sign-in name](install/settings.md#names-that-match). Its exit codes are its own, and are not the table below ([the gate flow](gate.md) shows all three gate commands):

| Code | Meaning |
|---|---|
| 0 | the change is cleared (and with `--dry-run`, the body was printed) |
| 1 | denied, or refused by the core (a 4xx or 5xx, with its rule), or Clearance could not be reached |
| 2 | bad input: a missing or malformed flag, an `--after` with no manifests, no `--url` or `CLEARANCE_URL`, no token |
| 3 | holding for people: the line `holding for people: <n> from <group>` follows the state line |

The `register` GitHub Action treats 3 as a pass, because the deployment protection rule keeps the deploy job waiting
until people clear the change ([source: `cmd/clearance/register.go`](https://github.com/jfillman/clearance/blob/main/cmd/clearance/register.go)).

## `clearance gate hold`, `release`, `report` and `run` (CI steps, beta)

The generic CLI gate ([cli-gate.md](cli-gate.md)): a `gate.yaml` (`clearance.gate/v1`) describes a change of a kind
loaded from a signed pack from a dry run's output, and the four commands hold it, prove it is the cleared change
before the apply, report the apply's outcome, or do all three around the apply (`run -- <apply...>`). Their exit
codes are the Terraform gate's, not the table below: 0 cleared (or released, recorded), 3 holding, 1 refused, failed
or unreachable, 2 usage.

```
clearance gate hold    --config gate.yaml [--no-wait] [--wait-timeout d] [--dry-run]
clearance gate release --config gate.yaml --clearance <id>
clearance gate report  --config gate.yaml --clearance <id> --exit-code <n> [--apply-log <file>]
clearance gate run     --config gate.yaml [--wait-timeout d] -- <apply...>
clearance gate drift   --config gate.yaml          # experimental (SDK-11): readback against the last baseline
```

`hold`, `release` and `run` also take `--trusted-key-file`, `--trusted-key-thumbprint` and `--require-token`,
which a pin implies ([What a gate trusts](gate/trust-model.md)).

`clearance doctor gate --config gate.yaml [--repo owner/name] [--environment E] [--role ARN] [--read-role ARN]`
(experimental) checks the apply path the gate declares from the operator's side and prints `verified`, `claimed` or
`failed` per item: the GitHub environment's protection rule through the GitHub App (`CLEARANCE_GITHUB_APP_ID` and
`CLEARANCE_GITHUB_APP_KEY_FILE`), and for `role-trust` the apply role's trust policy through `iam:GetRole`. It exits 0
when no item failed, 1 when one did or the file is invalid, and 2 for usage
([cli-gate.md](cli-gate.md#the-apply-path)). Its `verified` is the doctor's own reading; the core records apply paths
as `claimed` for now.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | ok |
| 1 | failed: a refused request (400), a verification that did not verify, an unexpected error |
| 2 | usage error |
| 4 | not signed in, token expired or refused (401): `run clearance login`; or the sign-in is too old for the action (`DG-AUTH-NOT-FRESH`): sign in again |
| 5 | forbidden (403) |
| 6 | not found (404, or an api without that route) |
| 7 | clearance-api (or the core, for a write) unreachable, rate limited, or 5xx |

**`coverage`** is for scripts and on-call, and uses its own codes for the statement: **0** covered (every feed
healthy), **2** degraded, **3** blind (or no scope has any coverage at all), **8** the statement could not be read (the api
busy, down or unreachable, or an older api without the route): 8 says nothing about coverage, so automation should retry or
page on it, not treat it as blind. A busy api (503 or 429) is retried first, using its `Retry-After` (at most 4 tries, each
wait capped at 5 s, under 20 s in all). With no scope it takes the worst of all scopes. A sign-in or permission failure is
still 4 or 5. (Before this change an unreadable statement also exited 3.) `clean` (nothing seen
uncleared) is shown but does not change the code: coverage is about whether Clearance could see.

## Examples

```
$ clearance inbox
ID      APP       ENV   TIER  STATE    PROPOSER    UPDATED              NEEDS
c-7f3a  gate-api  prod  3     holding  user:alice  2026-11-12 10:00:00  owner 0/1, outside 0/1

$ clearance coverage aws-prod; echo $?
aws-prod: degraded
...
2

$ clearance changes show c-7f3a        # why this tier, approvals, binds-to, outcome, attestation
$ clearance attest verify c-7f3a --trust-root trusted-root.json --identity core@example --issuer https://oidc.example
$ clearance watch --app gate-api -o jsonl | jq -c .
```

## Writes

`changes clear`, `changes deny`, `exceptions resolve` and `breakglass` send to the **core** (`--url`, `CLEARANCE_URL`,
`url` in the config file) with your own ID token and `X-Clearance-Via: cli`, which the core records as the claimed
`surface` of the evidence record ([evidence.md](evidence.md#the-surface-of-a-persons-write-revision-7-g4)). The core
decides everything (who may clear, the tier, admins, how fresh your sign-in must be); the CLI shows, asks, and sends
**once**: a write is never retried. Clear and deny also read the change from clearance-api to show it, so they need both
URLs.

| Command | What it does |
|---|---|
| `changes clear <id> [--reason R] [--yes]` | `POST /v1/clearances/{id}/clear`: your approval, in the role you qualify for. `--reason` is a note recorded with it |
| `changes deny <id> --reason R [--yes]` | `POST /v1/clearances/{id}/deny`; the reason is required and recorded |
| `exceptions resolve <seq>... --as STATE [--cause C] [--note N]` | one seq: `POST /v1/observations/{seq}/resolution` |
| `exceptions resolve --from-file F --as ...` | the seqs in a file: one per line, a JSON array, or `exceptions list -o jsonl` output; `-` is stdin |
| `exceptions resolve --all-matching [--scope --kind --tool --app --since --until] --as ...` | every exception the exceptions-list filters match (resolvable kinds; at most 2000) |
| `packet publish <dir>` | `POST /v1/packets` (admin): publish a `clearance packet` directory ([assurance.md](assurance.md)) |
| `packet deliver <pk-id> --recipient R --for 168h` | `POST /v1/packets/{id}/deliveries` (admin): prints the recipient's credential once |
| `packet revoke <pk-id> <dl-id> --reason R [--yes]` | `POST /v1/packets/{id}/deliveries/{delivery}/revoke` (admin): the credential is refused from now on, for good; prints the revoked state, when and why ([assurance.md](assurance.md#revocation)) |
| `packet revoke-key <recipient> <kid> --reason R [--as-of T [--backdate]] [--yes]` | `POST /v1/assurance/recipients/{recipient}/keys/{kid}/revoke` (admin): a receipt signed with the key is refused at submit; `verify` fails one the core recorded at or after `--as-of`. An `--as-of` more than 24 hours back needs `--backdate` and a confirmation that says how many recorded receipts it would fail |
| `keys revoke <kid> --reason R [--yes]` | `POST /v1/keys/{kid}/revoke` (admin): revoke a retired token signing key; `GET /v1/keys` and the statement keys stop listing it, and the statements it signed that stood are printed (revoke and reissue each) |
| `keys rotate --ledger [--emergency --reason R] [--yes]` | `POST /v1/ledger/keys/rotate` (admin): the ledger arm of the one key-rotation command; the core mints the next log key, publishes it with its `not_before` ahead by the rotation lead, and switches then with no restart. `--emergency` starts it now (a reason is required). `--ledger` is required until the token and attestation arms land ([core.md](core/ledger-keys.md#rotating-the-log-key)) |
| `receipt pull`, `receipt sign`, `receipt submit` | the recipient's side, no account: read a packet under a credential, sign a receipt with your own key, send it |
| `receipt sample --packet pk-.. --seed S [--n --stratify] --out F` | the recipient's side: `GET /v1/packets/{id}/sample`, a sample of the packet's cleared changes with an inclusion proof per record ([sampling.md](sampling.md)); check it with `clearance verify --sample F --packet <dir> --sample-record R` |
| `verify --statement F --statement-keys K --statement-issuer I --log-keys L --witness-policy W --independent-witness N --packet DIR --status S` | check a [verification statement](statement.md) offline: the seven checks, exit 0 only when every one ran and passed (a revoked or superseded statement exits 1; a missing input is NOT CHECKED, exit 2) |
| `breakglass open --cluster C --env E [--app A] --ttl 30m --reason R` | `POST /v1/breakglass` (admin) |
| `breakglass close <id> [--yes]`, `breakglass list` | close a window early; the windows open now (admin) |

`STATE` is `still-live`, `reverted` (needs `--cause`: `agent-caused`, `policy-triggered`, `human-initiated`,
`automated-remediation`, `requirement-changed`, `external-dependency`, `unattributed`), `ratified` or
`declared-break-glass`. More than one seq goes through the bulk endpoint in calls of at most 200 (each call is one
transaction with its own batch id; the first failed call stops the run and the CLI says how many were already
recorded). The core skips what is not resolvable and says why.

**Before a write** the CLI prints what it will act on (to stderr, so `-o json` stays clean): for clear and deny the
change as `changes show` prints it (tier and why, what it needs, the approvals so far, what it binds to), for resolve
the count, state, cause, note and seqs. Then it asks `[y/N]`. Rules:

- `--yes` skips the question (scripts). With no terminal and no `--yes` the command refuses (exit 2).
- A **tier 3** clear never goes without a terminal: `--yes` is not honored there, and neither is `--token-stdin` (it
  takes stdin). A script cannot clear a tier 3 change.
- **Break-glass open is always interactive**: no `--yes`; it shows the scope, ttl and the reason it will record, and you
  type the `cluster/env` back.
- `exceptions resolve --plan` prints the exact requests it would send (`-o json` for a document) and sends nothing; it
  needs no core URL.
- A change that is not holding is refused before anything is sent.

**A stale sign-in.** A deployment can require a recent sign-in for tier 2 and tier 3 clears and for break-glass
([core.md](core/tokens.md#fresh-sign-in-and-the-surface-g3-g4)). The core answers `401` `DG-AUTH-NOT-FRESH`; the CLI exits 4
with `sign in again (clearance login): your sign-in is 22m0s old; this action needs one at most 15m0s old`. The CLI
holds the token for up to an hour, so run `clearance login` and repeat the command.

```
$ clearance changes clear c-7f3a --reason "diff reviewed, replicas only"
change       c-7f3a
...
Clear c-7f3a (gate-api / prod, tier 2) as yourself?
Your note: diff reviewed, replicas only [y/N] y
approved c-7f3a: the change is cleared, owner 1/1 (record 4821)

$ clearance changes deny c-7f3a --reason "wrong tree; rebase and push again" --yes
$ clearance exceptions list --kind drift --scope prod-cluster -o jsonl > drift.jsonl
$ clearance exceptions resolve --from-file drift.jsonl --as ratified --note "reviewed 2026-11-13" --plan
$ clearance exceptions resolve --all-matching --kind drift --scope prod-cluster --as reverted --cause human-initiated --yes
$ clearance breakglass open --cluster prod-cluster --env prod --ttl 30m --reason "prod is down, INC-123"
```

## The server side (clearance-api)

Two reads were added for the CLI ([clearance-api.md](clearance-api.md#reads-for-the-person-cli)): `GET /v1/whoami` and
`awaiting=me` on `GET /v1/clearances`.
