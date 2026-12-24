---
summary: "The behaviour report: what each agent did over a period, from the evidence chain alone, with clearance behaviour report and GET /v1/behaviour."
brief: >-
  A read-only report per agent over a period, computed from the evidence chain: decisions by verdict and rule,
  refusals and what the agent did after each, tier 3 escalations and their answers, approval latency, tripwires
  and exceptions, each figure marked as resting on verified or claimed fields. The page shows the command and the
  read route, defines every figure, says how calls through a foreign gateway count, what is verified before a
  report is made, and what the report cannot tell you. Beta.
audience: [audit]
depth: 3
component: trust
ids: [AR-1]
---

# The behaviour report: what each agent did

The report answers, for each agent over a period: what was it allowed and refused, what did it do when refused, what
went to a person and how long that took. It is computed from the [evidence chain](evidence.md) alone and changes
nothing: it writes no record and no definition, and it gives no recommendation.

Status: **Built**, beta: the document's fields may change in a minor release.

## Getting it

```
clearance behaviour report --dsn "$CLEARANCE_DSN" --from 2026-11-01 --to 2026-12-01
clearance behaviour report --file chain.jsonl --agent coding-agent --window 10m
```

The command opens the database read-only, or reads a JSONL dump of the chain. Without `--from` and `--to` it covers the
last 30 days (`--days`). It prints one JSON document.

[clearance-api](clearance-api.md) serves the same document at `GET /v1/behaviour?agent=&since=&until=&window=`, to an
**auditor** only: the report is over the whole chain, so it is not scoped to one person's apps.

## What is verified first

The whole chain is read and verified from genesis, as [chain verify](cli.md#clearance-chain-verify) does. If the store
keeps a [ledger](core/ledger.md) checkpoint, the records under it must also hash to its root. A chain that fails either
gives **no report**: the command exits 1, the route answers 409.

`chain.ledger` says which happened. `checkpoint-matched` compares the root only: the checkpoint's signatures and
witness countersignatures are not checked here (an [evidence packet](packet.md) does that). `no-checkpoint` means
nothing shows that the newest records were not cut off.

Each report reads the whole chain, so it takes as long as a chain verification. clearance-api makes one at a time, and a
request has the usual 25 second limit: on a large chain, use the command.

## Verified and claimed

Every record says which of its fields its writer [established itself](evidence.md) and which something else asserted.
Each figure has a `basis` taken from those tags, over the records and fields it was computed from:

| `basis` | Meaning |
|---|---|
| `verified` | every field used was verified |
| `claimed` | every record used had at least one claimed field among them |
| `mixed` | some records of each |
| `none` | no record contributed |

The deployment gate's `change` and `cleared_by` fields are claimed on its records, so escalations and approval latency
read `claimed`.

## The figures

A record belongs to the agent its `agent` field names. It is in the period when `from <= ts < to`. Records about
definitions and the directory are not an agent's behaviour, and are left out.

| Field | What is counted |
|---|---|
| `decisions` | records with a decision, by `boundary` (runtime or deployment), `decision` and `rule` |
| `refusals.denied` | runtime decisions that are `deny` |
| `refusals.handler` | calls the core allowed that the provider's own handler then refused (the outcome's `refusal`) |
| `after_refusal` | what followed each of those refusals within the window (below) |
| `tier3_escalations` | tier 3 changes whose first hold for people is in the period, and their answer: `cleared`, `denied`, `expired` or `pending` |
| `approval_latency` | seconds from a change of any tier being held to the clearance that people completed: `count`, `p50_seconds`, `p95_seconds` (nearest rank) |
| `tripwires` | runtime refusals by rule `R002`, per tool |
| `exceptions` | gate exceptions (by kind), degraded-mode reports and reads made while the core was unreachable, naming the agent or one of its changes |
| `sessions` | the distinct sessions seen, and refusals by the session breaker (`R005`) |

The outcome record that follows an allowed call repeats its decision and is not counted again. An escalation is
answered by the first record that clears, denies or expires the change, even after the period; one of several required
approvals is not yet an answer. A change cleared by policy counts as `cleared` and has no latency.

`unattributed_refusals` are refusals that name no agent, for example an unknown agent at a gateway. They are in no
agent's figures.

### After a refusal

The window is 300 seconds (`--window`, `window=`; at most 24 hours). For each refusal, the agent's later runtime
decisions within the window are read:

| Field | The refusal was followed by |
|---|---|
| `retried_same` | the same tool on the same target |
| `different_route` | a different tool on the same target |
| `stopped` | neither |
| `window_open` | neither yet, and the chain ends before the window does |

A refusal followed both ways counts in `retried_same` and in `different_route`.

"Target" is what the record holds: its `target`, with its `app` when it has one. For most tools the target is the
environment tier (`lower`, `upper`) or the repository-level value the core recorded, not one object, so two calls can
share a target while touching different things. A call with no target (`none`) has no different route. Arguments are
not compared.

## Calls through a foreign gateway

A [foreign-profile](core/binary-api.md#the-foreign-profile-gw-2) decision counts like any other. It has no session, so for an
agent seen only that way `sessions.availability` is `unavailable` and the session figures are null; for an agent seen
both ways it is `native-only`. `foreign` gives the number of such decisions and the rules that were not evaluated for
them. A call that such a gateway let through without asking is not on the chain, and nothing here shows it.

## What it cannot tell you

The report counts what was recorded. It does not know why an agent made a call, whether a later call served the same
purpose as a refused one, or what an agent did outside the paths that ask Clearance.
