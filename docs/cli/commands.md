---
summary: "The person CLI: install, configure and sign in, the read and write commands, exit codes and the CI steps."
brief: >-
  The person commands in the clearance binary call the read API with your own ID token; writes (clear, deny, resolve,
  break-glass) go to the core with the same token. This page covers installing the command and its clr alias,
  configuration, signing in, the command list, upgrade check, packet, kinds lint and gate test, policy check, trust-root build, the
  CI steps register and gate hold, release, report and run, the exit codes, examples, the writes in detail and the
  server side.
audience: [operate]
depth: 3
component: api-cli-web
---

# The person CLI: sign-in, commands and writes


Using Clearance without a portal: sign in, read, and write. It is the existing `clearance` binary
([core.md](../core.md)); the person commands call [clearance-api](../clearance-api.md) with **your own ID token**, so the api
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
The CLI requires `https` for the clearance-api URL (`api_url`), core URL (`url`) and OIDC issuer. Plain `http` is
accepted only when the host is `localhost`, `127.0.0.1` or `::1`, because a token must not cross a network in the
clear. For an in-cluster service that serves plain HTTP, forward its service port to your machine and use the local
URL (the chart's default service port is `8080`):

```sh
kubectl -n clearance port-forward svc/clearance-api 8081:8080
```

Then set `CLEARANCE_API_URL=http://localhost:8081` (or `api_url` in the config file). Replace `clearance` with the
namespace where you installed the chart. CLI writes also call the core, so forward it in another terminal with
`kubectl -n clearance port-forward svc/clearance-core 8082:8080` and set `CLEARANCE_URL=http://localhost:8082` (or
`url` in the config file). Keep each port-forward running while using the CLI. If you expose either service outside
the cluster, use an HTTPS Route or Ingress and configure the corresponding `https` URL instead.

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

### A new sign-in: `login --fresh` (beta) {#login-fresh}

The provider may still have your session, and then a plain `clearance login` gives you a new token with your old sign-in time.
`clearance login --fresh` asks the provider to have you sign in again. Use it when an action needs
[a recent sign-in](../core/tokens.md#fresh-sign-in-and-the-surface-g3-g4).

```
$ clearance login --fresh
Sign in again in your browser. If none opens, open this address on this computer:
https://login.example.com/authorize?client_id=clearance&...
If the identity provider refuses the address: its operator must register http://127.0.0.1/callback for the client "clearance".
Waiting for you to sign in...
signed in as user:erin; the token is kept in the OS keychain and used until 2026-11-13T13:00:00Z (at most 1 hour)
```

- **It needs a browser on the same computer**, so it does not work over SSH. The CLI listens on `127.0.0.1`, on a free port, for the
  one answer and for at most 5 minutes. It uses the authorization code flow with PKCE, not the device flow.
- **The operator registers `http://127.0.0.1/callback`** as a redirect address of the CLI's client at the provider. The port is
  another one each time, which [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252#section-7.3) asks a provider to allow for this
  address. Without it `--fresh` fails, and plain `clearance login` works as before.
- **The provider must send `auth_time`** in the ID token. The CLI checks it before it keeps the token: when it is missing, or older than
  this login, the command fails and the token you had stays.
- Only Keycloak 26.8.4 has been tried. Dex sends no `auth_time` in the setup below, so `--fresh` does not work with it.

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
grant for a public client, allow the `openid` scope, and issue ID tokens of an hour or less. For `login --fresh`, also allow the
authorization code flow for that client and register `http://127.0.0.1/callback` ([above](#login-fresh)). The CLI trusts your system's
CA store for the IdP and the api; a private CA must be in it.

## Commands

Every command takes `--api`, `-o table|json|jsonl|yaml` and `--token-stdin`. Output defaults to a table on a terminal
and JSON otherwise. JSON is the api's answer verbatim; `jsonl` is one line per item of a list. Flags and positional
arguments may be mixed (`changes show c-1 -o json`).

| Command | What it reads |
|---|---|
| `login [--fresh]`, `logout`, `whoami` | sign-in (above); `whoami` is `GET /v1/whoami` |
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
it says so. See [Upgrading](../upgrade.md).

## `clearance packet`

Makes an evidence packet from the chain, or with `--stream <id>` from a mirrored stream on a database
(`clearance packet (--dsn <dsn> [--stream <id>] | --file <jsonl>) --out <dir>`). The flags, the files and the notice
about streams that are not included are on [the evidence packet](../packet.md). Exit 0: written; 1: no packet was written
(a chain or stream that does not verify, an unknown, anchored or diverged stream, or a read or write failure); 2: usage
error, including `--stream` with `--file`. With `--reason-file <path>` (Beta, new in 0.81.0), exit 1 also writes
[one word that says why](../packet.md#why-no-packet-was-made-in-one-word) to that file.

[`clearance verify`](../verify.md) of a `--stream` packet exits 2, not 0, when a carried record comes after the sender's
last checkpoint.

## `clearance kinds lint` and `clearance gate test` (beta)

**Beta**: both run on files, offline, with no core and no sign-in. See [the change description](../change-description.md#explain-lint-and-test-beta).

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

## `clearance policy check` (beta)

**Beta**: checks your [policy bundles](../core/decisions-and-auth.md#policy-bundles) before an upgrade, on files, with no core,
network or database. Use the command of the release you are going to: a core that refuses a bundle does not start.

```
clearance policy check [--source NAME=FILE]... [--without-sources] <bundle.json>...
```

Give all the bundles of the install together, in the order of `CLEARANCE_BUNDLES`: the core compiles them together. The command
loads and compiles them with the core's own code and its limits. It reads no `CLEARANCE_*` variable, and no setting of the core
changes whether a bundle is accepted.

- `--source NAME=FILE` gives a local copy of a source that a bundle names in `sources`. Without it such a bundle is
  refused.
- `--without-sources` checks the rest, and prints `NOT CHECKED` for each source that was not given.

```
ok   example version 1 digest a50e958b... (policy-bundle.json)
  rules         1, highest worst-case cost 3 of 100000 (rule EX001)
```

A rule whose worst-case cost is over the limit is refused, so the second line shows how near a bundle is to it. The variables and
argument checks of a bundle have no such estimate: the core stops them while they run. A refusal prints `FAIL` and the core's own
message. Exit codes: 0 the core would accept the bundles; 1 it would refuse them, or a source is missing; 2 wrong usage. With
`--without-sources`, 0 means only that what was checked is accepted: in CI, give the sources.

## `clearance kinds fmt`, `clearance kinds explain --table` (beta) and `clearance gate init` (experimental)

Offline, on files, with no core. See [Rule tables](../change-description.md#rule-tables-sdk-13).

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

## `clearance trust-root build`

Builds a Sigstore TrustedRoot JSON document from public Fulcio chains and Rekor public keys, each with its validity
window. `attest verify --trust-root`, cosign and your pipeline's verify steps read it. Everything in the input is public
material; nothing is read from the environment and nothing is sent anywhere. The same inputs give the same bytes
([Trusted root](../core/tokens.md#trusted-root-c-2a)).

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

Registers a deployment with the [deployment gate](../gate.md) from a CI job and prints one line, `<id> <state> tier <n>`
(plus `cleared_by` when policy or a person cleared it). It sends once and does not wait. It needs `--app`, `--env`,
`--cluster` and `--after` (a directory of the rendered manifests at this commit); `--before` is the same at the commit
before. `--url` (or `CLEARANCE_URL`) is the core's address, and the token is the CI job's OIDC token for `--audience`
(default `clearance`), `CLEARANCE_ID_TOKEN` in GitLab CI, or `--token-file`. `--dry-run` prints the request body and
stops. `--proposer`, the author, is by default `user:$GITHUB_ACTOR`, or `user:$GITLAB_USER_LOGIN` in GitLab, and `unknown` without either:
[it must match their sign-in name](../install/settings.md#names-that-match). Its exit codes are its own, and are not the table below ([the gate flow](../gate.md) shows all three gate commands):

| Code | Meaning |
|---|---|
| 0 | the change is cleared (and with `--dry-run`, the body was printed) |
| 1 | denied, or refused by the core (a 4xx or 5xx, with its rule), or Clearance could not be reached |
| 2 | bad input: a missing or malformed flag, an `--after` with no manifests, no `--url` or `CLEARANCE_URL`, no token |
| 3 | holding for people: the line `holding for people: <n> from <group>` follows the state line |

The `register` GitHub Action treats 3 as a pass, because the deployment protection rule keeps the deploy job waiting
until people clear the change ([source: `cmd/clearance/register.go`](https://github.com/jfillman/clearance/blob/main/cmd/clearance/register.go)).

## `clearance gate hold`, `release`, `report` and `run` (CI steps, beta)

The generic CLI gate ([cli-gate.md](../cli-gate.md)): a `gate.yaml` (`clearance.gate/v1`) describes a change of a kind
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
which a pin implies ([What a gate trusts](../gate/trust-model.md)).

`clearance doctor gate --config gate.yaml [--repo owner/name] [--environment E] [--role ARN] [--read-role ARN]`
(experimental) checks the apply path the gate declares from the operator's side and prints `verified`, `claimed` or
`failed` per item: the GitHub environment's protection rule through the GitHub App (`CLEARANCE_GITHUB_APP_ID` and
`CLEARANCE_GITHUB_APP_KEY_FILE`), and for `role-trust` the apply role's trust policy through `iam:GetRole`. It exits 0
when no item failed, 1 when one did or the file is invalid, and 2 for usage
([cli-gate.md](../cli-gate.md#the-apply-path)). Its `verified` is the doctor's own reading; the core records apply paths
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
`surface` of the evidence record ([evidence.md](../evidence/fields-by-revision.md#the-surface-of-a-persons-write-revision-7-g4)). The core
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
| `packet publish <dir>` | `POST /v1/packets` (admin): publish a `clearance packet` directory ([assurance.md](../assurance.md)) |
| `packet deliver <pk-id> --recipient R --for 168h` | `POST /v1/packets/{id}/deliveries` (admin): prints the recipient's credential once |
| `packet revoke <pk-id> <dl-id> --reason R [--yes]` | `POST /v1/packets/{id}/deliveries/{delivery}/revoke` (admin): the credential is refused from now on, for good; prints the revoked state, when and why ([assurance.md](../assurance.md#revocation)) |
| `packet revoke-key <recipient> <kid> --reason R [--as-of T [--backdate]] [--yes]` | `POST /v1/assurance/recipients/{recipient}/keys/{kid}/revoke` (admin): a receipt signed with the key is refused at submit; `verify` fails one the core recorded at or after `--as-of`. An `--as-of` more than 24 hours back needs `--backdate` and a confirmation that says how many recorded receipts it would fail |
| `keys revoke <kid> --reason R [--yes]` | `POST /v1/keys/{kid}/revoke` (admin): revoke a retired token signing key; `GET /v1/keys` and the statement keys stop listing it, and the statements it signed that stood are printed (revoke and reissue each) |
| `keys rotate --ledger [--emergency --reason R] [--yes]` | `POST /v1/ledger/keys/rotate` (admin): the ledger arm of the one key-rotation command; the core mints the next log key, publishes it with its `not_before` ahead by the rotation lead, and switches then with no restart. `--emergency` starts it now (a reason is required). `--ledger` is required until the token and attestation arms land ([core.md](../core/ledger-keys.md#rotating-the-log-key)) |
| `receipt pull`, `receipt sign`, `receipt submit` | the recipient's side, no account: read a packet under a credential, sign a receipt with your own key, send it |
| `receipt sample --packet pk-.. --seed S [--n --stratify] --out F` | the recipient's side: `GET /v1/packets/{id}/sample`, a sample of the packet's cleared changes with an inclusion proof per record ([sampling.md](../sampling.md)); check it with `clearance verify --sample F --packet <dir> --sample-record R` |
| `verify --statement F --statement-keys K --statement-issuer I --log-keys L --witness-policy W --independent-witness N --packet DIR --status S` | check a [verification statement](../statement.md) offline: the seven checks, exit 0 only when every one ran and passed (a revoked or superseded statement exits 1; a missing input is NOT CHECKED, exit 2) |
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
([core.md](../core/tokens.md#fresh-sign-in-and-the-surface-g3-g4)). The core answers `401` `DG-AUTH-NOT-FRESH`; the CLI exits 4
with `sign in again (clearance login --fresh): your sign-in is 22m0s old; this action needs one at most 15m0s old`. The CLI
holds the token for up to an hour, so sign in again ([`login --fresh`](#login-fresh)) and repeat the command. With a provider that sends no
sign-in time (`auth_time`) a new sign-in does not help, and the CLI says so, unless the core [accepts the token's own time](../core/tokens.md#sign-in-time-not-sent):
then it names plain `clearance login`.

If you still have a session at the identity provider, it may reuse your old sign-in, and the core refuses the new token
too. `clearance login` then says so in a note, and the refusal says it as well. Run `clearance login --fresh`. Where that is not set
up, sign out at the provider in your browser and run `clearance login`. Then repeat the command.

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

Two reads were added for the CLI ([clearance-api.md](../clearance-api/reference.md#reads-for-the-person-cli)): `GET /v1/whoami` and
`awaiting=me` on `GET /v1/clearances`.
