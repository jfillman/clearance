---
summary: "The operator commands chain verify, chain clear-suspect, restore verify and support-bundle."
brief: >-
  Operator commands of the clearance binary: chain verify, which checks the evidence chain; chain clear-suspect, which
  clears a chain-suspect marker after recovery; restore verify (beta), which checks a restored database; and
  support-bundle (beta), which collects versions, setting names and recent error lines into one archive.
audience: [operate]
depth: 3
component: api-cli-web
---

# The person CLI: chain checks, restore verify and the support bundle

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
| `--stream <id>` | none | Verifies a mirrored stream (see [Sync](../sync.md)) read from the database named by `--dsn`, instead of the core's own chain. It takes only `--stream` and `--dsn`; the other flags are refused. |

Give exactly one of `--file` and `--dsn` (or set `CLEARANCE_DSN`); both, neither or a stray argument print the usage and
exit 2.

**Environment.** `CLEARANCE_DSN` (the `--dsn` default). With a database, `CLEARANCE_DB_AUTH` and its settings
(`CLEARANCE_DB_IAM_PROVIDER`, `CLEARANCE_DB_IAM_REGION`, `CLEARANCE_DB_SSL_ROOT_CERT_FILE`) apply as they do for the
core, so an `iam` database is reached with the command's own ambient credentials and no password
([The core](../core.md)).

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
[`clearance verify --stream`](../sync.md) command is the fuller check of a mirrored stream and has its own exit 2.

## `clearance chain clear-suspect`

Clears the chain-suspect markers after an investigation. When the core finds a bad record it records a marker and stays
in the chain-suspect state; a restart does not clear it. This command is how an operator clears it, with a reason that
is kept ([The store](../core/store.md#the-store-internalstore)).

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
once the core serves ([The core](../core.md)), and a restart is not a full recheck. A clear is recorded only if the audit append succeeds: on a failure the core logs the error and carries on,
leaving the clear unrecorded. Check the core log after the restart. A restart retries a pending clear only when no
marker is uncleared: if a background verification has recorded a new marker meanwhile, the core starts in chain-suspect
and skips the retry, so investigate and clear that marker, then restart. The chain alerts are described in [Consumers](../consumers.md).

| Exit | Meaning |
|---|---|
| 0 | the markers were cleared, or there were none |
| 1 | an error: the database settings, the connection or the update |
| 2 | usage error: no `--dsn` and no `$CLEARANCE_DSN`, a stray argument, no `--reason`, or a `--reason` or `--by` the store refuses (a `--reason` over 512 bytes or with a C0 control character other than tab and newline, DEL, invalid UTF-8 or U+FFFD, or a `--by` that is whitespace only, over 128 bytes, on more than one line, or with a C0 control character, DEL, invalid UTF-8 or U+FFFD; an empty `--by` means the OS user, so it is refused only if that name is) |

## `clearance restore verify` (beta)

**Beta**: the flags and the output may change in a minor release. Checks a restored database before a core starts on it
([Backup and restore](../backup.md)). Like `chain verify` it needs no sign-in and reads the database directly.

```
clearance restore verify --dsn <dsn> (--witness-policy <file> | --no-witness)
                         [--checkpoint <file> [--log-keys <file>]] [--timeout <duration>]
```

| Flag | Default | Meaning |
|---|---|---|
| `--dsn <dsn>` | `$CLEARANCE_DSN` | A Postgres DSN of the restored database. The checks read through a read-only pool; a finding is written to the database as a chain-suspect marker. |
| `--witness-policy <file>` | `$CLEARANCE_LEDGER_WITNESS_POLICY_FILE` | The ledger's witness policy (the chart's `ledger.witnessPolicy`). **Every** witness it names is asked, whatever the quorum. |
| `--no-witness` | off | The deployment never ran the ledger: check the chain only. Refused when the database holds a witnessed checkpoint. Excludes `--witness-policy`. |
| `--checkpoint <file>`, `--log-keys <file>` | none | [A newer checkpoint](../core/binary-api.md#check-a-restore-against-a-newer-checkpoint), and the log's vkeys. |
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
   then](../backup.md#when-the-records-are-gone-for-good)). A core that opens its log does not start while
   the volume or the database's own checkpoint holds more records than the chain (`ErrChainBehind`) ([Restoring](../backup.md#restoring)).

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
([The support bundle](../backup.md#the-support-bundle)).

| Exit | Meaning |
|---|---|
| 0 | the archive was written |
| 1 | the log could not be read, or the archive could not be written (including an existing `--out` file) |
| 2 | usage error: a stray argument or a `--log-lines` outside 1 to 10000 |
