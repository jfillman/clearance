---
summary: "The clearance token, proposer kinds, the people behind a change, tier 3 approvers as distinct people, and commits nobody vouches for."
brief: >-
  On deploy.clear the core signs a short-lived token bound to the tree root, the commit and the image digests. A
  registration names its proposer kind. A release usually bundles several source pull requests, each with an
  opener and a merger, and the gate keeps those source people on the change so that none of them can clear it.
  Rule GATE-APPROVER-001 requires approvers to be distinct people, never automation. Commits whose proposer is
  unknown are handled in two cases instead of a blanket denial.
audience: [author, operate, audit]
depth: 3
component: gate
---

# The deployment gate: the token, proposers and the people behind a change

## The clearance token (Built) {#the-clearance-token-c-1-built}

On `deploy.clear` the core signs a short-lived token bound to what was cleared: the tree root, the commit and image
digests, each object's rendered hash, the target cluster and environment, the tier, the policy and its verdict,
provenance and the task, and the approvals naming each person at their identity provider. It is a DSSE envelope
with a JWT projection, signed with the core's ECDSA P-256 key; [core.md](../core/tokens.md#the-clearance-token) has the
format, the claims, the key and the replay rules. In short:

- A token lives `CLEARANCE_TOKEN_TTL` (15 minutes) and is re-issued, with the same nonce, while its change stays
  cleared, up to the change's horizon (as long after the clear as the change could have held: 7 days). The version an
  application runs keeps its token past it.
- A new head on the same pull request revokes the older head's token (`deploy.revoke`); a token whose nonce is not
  the clearance's live one is a replay.
- The grant feed is clearance-api's `GET /v1/clearances?cluster=<c>&state=cleared`: the cluster's cleared changes
  whose token is live, each with it. The grant-sync agent now reads the **signed** feed instead,
  `GET /v1/grant-feeds/{cluster}` ([below](release-records.md#the-signed-grant-feed-c-10-built)), as a feed reader
  (`CLEARANCE_API_FEED_READERS`), verifies it whole and each token against `GET /v1/keys`, and writes the
  ClearanceGrants.
- `registerChange` takes an optional `taskId` (the run that proposed the change), kept on the change as `task_id`,
  carried in the token and on every `deploy.*` record's `task_id`.

`objects[].op` may be `unchanged` (Built): an object in the rendered tree that the diff does not touch. It is kept on the
change and in the token (`changed: false`) so a grant covers the whole tree, and it adds nothing to the tier. The CI
`clearance-gate` check lists every rendered object this way.

Not yet: admission on the grant, the CMP that registers the whole rendered tree with unchanged objects
marked, the PreSync wait
, and the Terraform plan subject (which adds `subjects.plan_digest`).

## Proposer kinds

A registration's `proposerKind` (recorded as the change's `proposer_kind`, and in the token's and the attestation's
`provenance`) says what proposed the change. Absent, null or empty is `person`; a value other than `person`,
`agent`, `system` or `unknown` is a 400.

| `proposerKind` | Who proposed it | How the classifier treats it |
| --- | --- | --- |
| `person` | a person (the PR's opener, as the verifier found it) | by the tier table |
| `agent` | an agent (the PR is an agent's) | by the tier table, and never below tier 1 (`provenance:agent`) |
| `system` | a Clearance component registering on its own, with no person or agent behind it that Clearance can name: the Argo CD plugin, which sees a pushed commit and not who pushed it | exactly as `person`: same tier, reasons and decision; only the recorded kind differs, and the provenance level is `unknown`, never `confirmed-human` |
| `unknown` | the verifier could not say | denied (`DG-PROVENANCE`) unless the reason is `unvouched-commits` ([Unvouched commits](#unvouched-commits-built)) |

`system` was added after the other three. A consumer that classifies on the kind should treat it as `person`, but not as
evidence of a human; the clients pass any kind through as a string ([consumers.md](../consumers.md#client-compatibility)).

## The people behind a change (Built)

A production release usually bundles several source pull requests, each with an opener and a merger, and is promoted by
someone. With one `proposer` field a developer could arrange for someone else, or a bot, to be the proposer and then
clear their own change. So the registration can carry the rest of the people:

```json
{"proposer": "user:dana", "proposerKind": "person",
 "source": {"authors": ["user:dev", "dependabot[bot]"], "mergers": ["user:lead"], "promoter": "user:dana"}}
```

| Field | Meaning |
| --- | --- |
| `source.authors` | the openers of the source pull requests the release bundles |
| `source.mergers` | the people who merged them |
| `source.promoter` | the person who promoted the release |

All three are optional; `source` itself is optional. Each entry is a principal in the form and pattern of `proposer`
(`^[A-Za-z0-9:/_.@\[\]-]{1,200}$`). Each list holds at most 64 entries; a duplicate (compared as below), an
oversize list, an unknown key or a malformed entry is a 400, like any other malformed field. An empty
`source` is no set.

- **Clearing.** A person who is the proposer, in `authors`, in `mergers` or the promoter cannot clear the change at any
  tier where a person clears: at tier 2 they cannot be the owner, at tier 3 they cannot be either of the two. The
  refusal is `DG-PROPOSER` (403) and says which roles excluded them ("user:dev is a source author and a source merger
  of this change and cannot clear it"). The same rule decides the Slack form, `awaiting=me` and the UI, because they
  all ask the gate's `RoleFor`. **Deny is unchanged**: anyone who may deny today still may.
- **Names are compared as the approver rules compare them**: lower case, a `user:` prefix ignored, so `User:Dev`, `dev`
  and `user:dev` are one person. The proposer check now compares the same way; before this it was an exact string
  comparison, so a proposer registered as `Dana` did not stop `user:dana`. Nothing treats a bot specially: a
  `dependabot[bot]` login is a name like any other (a `person`-kind proposer that is a bot is a separate decision).
- **The set only grows, and belongs to the tree.** The people behind a manifest tree (app, environment, cluster,
  repository and bound tree digest: the key the by-tree lookup uses, whatever the pull request or head) are a record of
  their own, `clearance_tree_people`, one row per tree, read by that key in one primary-key read. Every registration of
  the tree first adds its proposer and `source` to that record, and the change's excluded set is that record: the
  change carries a snapshot (`source`, `also_behind`) and the core reads the record again when someone clears, so a
  registration made after the change still counts. The record does not depend on any change: it outlives a change that
  expired, was denied, revoked or superseded, so the Argo CD plugin's `pr 0` registration of a tree whose pull request's
  change has long expired is still behind the same people. A re-registration (a re-run, a `/retest` by another person, a
  second registrar) may add and never removes; a shorter set, or none, has no effect, and a re-registration that sent a
  set missing names the change has is recorded (`deploy.people`, "omitted N"). A different `proposer` is added ("a
  further proposer"; the first stays displayed). **Behaviour change for deployments that send no `source`:** the proposer
  of every change on a tree is now excluded from clearing every other change on that tree (the plugin's `pr 0`
  registration, a new head of the same tree, a second pull request with the same result), not only the one they proposed.
  When a tree has exactly one proposer and no source, nothing in a record or the packet changes.
- **Bounds and refusal.** Each role of a tree's record holds at most 256 names. A registration that would pass it is
  refused whole before anything is written (`DG-SOURCE-LIMIT`, 409): no change is opened, nothing is superseded, no record
  is written. A registration is all or nothing: any error it returns rolls its transaction back (`op` otherwise commits
  what an operation wrote when it returns an error, which a clear relies on to keep an expiry found while clearing and the
  refused-clear record; Register opts out). A change with no tree key (a terraform plan, a definition release, a
  placeholder tree) keeps its own set with the same bounds.
- **A verifier is bound to its app.** A verifier whose principal matches `^(<cluster>/)?app-(.+)-cicd/<sa>$` (an
  in-cluster `<ns>/<sa>` or a foreign cluster's `<cluster>/<ns>/<sa>`, the two service-account forms `internal/authn`
  produces) registers manifest-tree changes, definition releases and described changes for `<app>` only
  (`DG-VERIFIER-APP`, 403), so the names it sends can only reach its own app's trees. A new head that it registers
  supersedes that app's changes and those that app's verifiers registered, and no others that the pull request holds. **Not narrowed:** a principal that is not named that way (the Argo CD plugin's, `infra-*`
  namespaces, a global CI account, the HCP run task), a person (`user:`), GitHub Actions workflows (`github:`; an OIDC
  workflow is bound to its repository by the `repository` claim instead), and the first registration of a
  Terraform plan (a plan belongs to its workspace, and may name any app). The binding is to the app, not to a repository:
  `app-<app>-cicd` may register its app with any repository and commit. A bound verifier registers a stored plan again only when
  the plan is for its app or a verifier bound to the same app registered it first (`DG-VERIFIER-APP`, 403, in every state of the
  change). Every service account of `app-<app>-cicd` counts, in this cluster or another. A registrar that is not narrowed is trusted with what
  it sends again for a change that it did not register first: its owner group, paths, checks and `clearance.yaml`. `CLEARANCE_VERIFIER_APP_BINDING=off` turns the whole check off.
- **Aliases.** The comparison goes through `CLEARANCE_APPROVER_ALIASES` as the tier 3 distinct-approver rule does, so a
  person with two aliased identities is excluded under both.
- **The matching rule and its limit.** The exclusion matches the clearing person (`user:<name>`, the name from
  `CLEARANCE_OIDC_USER_CLAIM`) against the names the verifier sent, by bare name (lower case, no `user:`) and through the
  aliases. It works only when the two are the same name: the source system's login (a GitHub login) equals the sign-in
  name, or an alias maps them. A sign-in whose name is an email address never matches a login
  (`user:erin@example.com` is not `erin`); with such a deployment set the user claim to a login-shaped claim, or aliases,
  or the rule excludes no one. The core says so in its log at start (how many people of the directory file have only an email
  address) and at each such clear (the change, no names), and counts it in `clearance_gate_clears_total`
  ([metrics](../core/configuration.md#metrics)); `clearance doctor directory` names the people. And the
  rule follows *trees*: the people behind a tree are behind every change for that tree. The Argo CD plugin registers the tree Argo CD syncs, which is the pull request's tree only when the merge commit
  renders to the same manifests. When it does not (another change for the app and environment merged first, or the
  registration carried a placeholder tree), a change with no people of its own (its tree's record holds nobody but its
  own proposer, or its tree is a placeholder's) is also behind **every person in the people records of the same target
  (app, environment, cluster, repository) written or grown within its hold window** (its TTL, 7 days by default),
  read at clear time with one indexed read of at most 64 records. Only records that hold an author, merger or promoter
  are read or counted (a partial index on them; proposer-only records, which exclude nobody who could clear, never
  fill it), and the rule applies whenever the tree's own record holds no author, merger or promoter, however many
  proposers it has. Past 64 such records in the window the clear is refused (`DG-PEOPLE-WINDOW`) and the message names
  break-glass; a registrar that can name people for the app (below) can cause that for that app's target, one record per
  distinct tree or placeholder head, until they age out of the window. The window is a conservative stand-in, not an identity: outside it, or for another
  target, nothing is excluded. A placeholder tree has a people record of its own per head, so a change that registered with a placeholder tree
  stays under that rule until it is registered again with a rendered tree, which it then takes
  ([placeholders](subjects.md#the-manifest-tree-digest-built)).
- **Earlier approvals are re-checked.** At the moment a clear is decided, every approval counted must be from a person the
  people record, as it stands then, does not exclude. An approval from a person a later registration added (an author,
  say) is set aside: it stays in the change's history (`set_aside` says why), is not counted, is not in the token or the
  clear record, and its seat is open again; a `deploy.people` record says why. Changes already cleared stay cleared: the
  check runs while a change holds.
- **Who can bar a person.** A registrar can name any valid principal as an author, merger or promoter, and so bar that
  person from clearing that deploy and set their approval aside. Which registrars: a bound `app-<app>-cicd` principal,
  for its own app only; the Argo CD plugin principal and `infra-*` principals, for any app; an OIDC workflow, for its
  repository. It is permanent for that tree (no admin removal).
- **What sends the set.** A verifier that sends only `proposer` gets the proposer of every change on a tree and the
  window above, not the authors and mergers. `source.authors`, `source.mergers` and `source.promoter` take effect only
  when the verifier resolves them from the source host (the pull request openers and merge actors) and sends them.
- **Rollback and small teams.** The people record is permanent per tree: there is no admin removal, and only that exact
  tree is affected. After a rollback to an older tree whose change has expired, everyone who ever proposed, authored,
  merged or promoted that tree is excluded; while the old tree's cleared change is still live nobody needs to clear
  anything. A small team (a single owner who proposed the tree, or whose whole owner group is behind it) can end with
  nobody eligible: break-glass, which is not source-aware and lasts at most 4 hours, is the path, and a person outside
  the set (the outside group, or a second owner) clears everything else. A single owner cannot clear the plugin's change
  for a tree they proposed; they have the outside group clear it where one exists, or break-glass.
- **Break-glass is not source-aware.** An excluded admin can still open break-glass; that is recorded as break-glass
  (`breakglass.open`), not as a clear. Unchanged by this rule.
- **Who may supply it.** Only a verifier, because only a verifier may register a change (`CLEARANCE_VERIFIERS`): a
  person at the CLI or in the UI cannot register, so cannot name `source` for their own benefit. The set can only
  narrow who may clear; a verifier that leaves it out gets today's behaviour, so the verifier is trusted to send what
  it resolved from authenticated facts (for example the source host's pull request openers and merge actors, not commit text).
- **Stored, returned, recorded.** The tree's people are in `clearance_tree_people` (a small table created with
  `CREATE TABLE IF NOT EXISTS`, a primary-key index only, nothing added to the evidence table). The change's snapshot is
  in its record, so it is returned as `source` (plus `also_behind`, the people added later) on every read
  (`GET /v1/clearances`, `/{id}`, both APIs; absent when none) and the Go and Python clients model it. Slack (which counts only approvals that count, and says when one was set aside) and
  `awaiting=me` read the snapshot, so they can lag a registration made since; the core decides on the clear. A change
  that has a set (or more than one proposer on its tree) carries it in its records: the `change` object of
  `deploy.request`, `deploy.clear`, `deploy.people` has `people: {digest, count, excluded}` (the sorted names by role,
  listed when there are at most 64, else the digest and count only), so an auditor with only the packet sees who was
  excluded and which version of the set a clear was checked against (`deploy.clear`'s `change.people.digest`). **Packets
  carry the set in the request and clear records but not the refusals or the notes.** A refused clear is a
  `deploy.refuse` record (it carries the change's agent, so the packet's AI identities skip it and `deploy.people`) (decision `deny`, rule `DG-PROPOSER`, the person and the role that excluded them); at most 32
  `deploy.people` and, on a separate budget, 32 `deploy.refuse` records per change. The packet reads `deploy.request`,
  `deploy.clear` and `deploy.deny` for a change's state and ignores the two new tools. clearance-ui's flight log shows an
  unknown `deploy.*` record by its tool name and `result`, and the change history by tool name with no label until a UI
  change adds `deploy.refuse` and `deploy.people` to its tool table (fields: `decision`, `rule`, `result`,
  `change.people`). **It is not in the clearance token**: a consumer of the token verifies *what* was cleared and *who
  cleared it* (`approvals`, `provenance.proposer`), and up to 1,024 more names would grow a credential every Argo CD
  agent and admission policy carries, for no decision they make.

### Own change check

Each approval says whether the rule above could compare the approver's name with the names behind the change:
`own_change_check`, on the approval in the API and in the records that list the approvals: `deploy.clear`, and on a cleared
change the GitHub App's `deploy.request` and `deploy.answer`.

| Value | Meaning |
|---|---|
| `compared` | Every person behind the change has a name of a form the approver has too, and none is the approver's |
| `not-comparable` | One has only a login where the approver has an email address, or the reverse, and no approver alias joins them |
| `no-person` | No person's name is behind the change: only a bot or the Argo CD plugin |

- **`compared` does not say that two people were involved.** Two logins of one person compare as two names.
- It is taken when the person approves. It is taken again, for each approval that still counts, at the next approval of the
  same change and when policy clears the change, so a `deploy.clear` record is about the people and the aliases of its own
  time, for every approval it lists. When policy clears, only the people of the change itself are compared, without those
  from other recent changes of the same target.
- A registration that leaves the change holding does not change it. When one adds an author after an approval, the API shows
  the older value until the change is approved again or cleared; after that it stays. A record already written never changes.
- An approval that was set aside keeps its last value. An approval recorded before v0.79.0 has none, and gets none.
- It decides nothing, and it is not in the clearance token.

## Tier 3 approvers are people (Built) {#tier-3-approvers-are-people-c-14-built}

**Rule `GATE-APPROVER-001`: the approvers of a change are distinct people, never automation.** The clear route
(`POST /v1/clearances/{id}/clear`) enforces it, on top of `DG-PROPOSER` (no self-clearance), `DG-TWICE`, `DG-FILLED` and
the outside-team rule, which are unchanged:

| Id | Status | Meaning |
| --- | --- | --- |
| `DG-APPROVER-AUTOMATION` | 403 | The approver is not a person: the principal is a service account (TokenReview or another cluster's), a GitHub Actions identity or any non-person principal; or the person's name, subject or issuer matches an automation pattern (a bot account such as `cicd-pac[bot]`, the agents' GitHub App, an ID-JAG agent identity such as `agent:triage`, a service-account subject, an agent-identity issuer) |
| `DG-APPROVER-SAME` | 409 | The approval resolves to the same subject as one already on the change: the same IdP subject under another name, the same IdP session (`sid`), or two names the deployment lists as one person |

How the check reads an approval:

- **Signed in directly**: the principal's name, the token's `sub` and its `iss` are tested. The issuer is tested only
  here: a Kubernetes or GitHub Actions issuer, or an ID-JAG issuer, never signs a person.
- **Through a delegate** (a portal clears as `prod/my-portal/portal` naming `user:dana`, recorded as
  `iss: delegate:<delegate>`, `sub: user:dana`, `via: <delegate>`): the person named is the approver and is
  tested. The delegate is a service identity by design and is **not** refused; a delegate naming `user:cicd-pac[bot]`
  or an agent identity is.
- **Distinct**: an approval's keys are its person, its subject, its subject at its issuer (direct sign-ins only), its
  session and the alias group any of them belongs to. Two approvals that share a key are one approver.

The patterns are configuration, product-neutral by default, with platform names in the deployment's vocabulary
(`internal/vocab`, [core.md](../core/configuration.md#configuration)): `CLEARANCE_AUTOMATION_SUBJECTS` (default `*[bot]`, `*-bot`,
`bot-*`, `bot:*`, `app/*`, `agent:*`, `agent-*`, `*-agent`, `system:*`, `serviceaccount:*`, `service-account:*`, `svc-*`,
`spiffe://*`, `*.iam.gserviceaccount.com`), `CLEARANCE_AUTOMATION_ISSUERS` (default `*kubernetes*`, `*.svc`, `*.svc.*`,
`*token.actions.githubusercontent.com*`, `*id-jag*`, `*idjag*`) and `CLEARANCE_APPROVER_ALIASES` (`a=b=c;d=e`, each
group one person; default none). `*` is the only wildcard, matching is case-insensitive, and `none` empties a pattern
list. A deployment whose bots or agents are named otherwise adds its names there.

An approval that passed the check records `kind: person` with its `sub` and `iss`, in the change, in the token's
`approvals` and in the `deploy.clear` record. The attestation predicate's approval items carry `kind` too (absent on
approvals recorded before approvers were checked, which prove nothing about it). `token.ApproversStatement` turns verified approvals into
the line a packet or verification statement prints, "approvers: distinct subjects, none automation", and prints
nothing for a change with any approval lacking `kind: person`.

Limits, stated: an alias is only known if the deployment lists it, since the gate has no directory of a person's
other names; the patterns catch naming shapes, not an automation that signs in under a plain person-looking name at a
plain issuer (the allowlist at sign-in and the delegate list are the controls there); a break-glass window is not an
approval and is unchanged.

## Unvouched commits (Built)

**What you get.** A change whose proposer is unknown used to be denied whatever the reason (`DG-PROVENANCE`). Two cases
hid under that one rule, and they are now told apart by the verifier:

| `provenanceReason` (with `proposerKind: unknown`) | The case | Decision |
| --- | --- | --- |
| `unvouched-commits` | every pull request the change carries is accounted for (a person's, a confirmed agent's, or AI-co-authored work outside Clearance), but it **also carries commits no merged pull request contains**: a direct push to the released branch, a merge made outside a PR | **held at tier 3**: one person from the app's owner group and one from an outside group |
| `unrecorded-agent` | something looks like an agent's work and Clearance has no record of an agent opening it: agent impersonation, a forged or modified agent PR (AI001 to AI004) | **denied** (`DG-PROVENANCE`), as before |
| absent, `null` or `""` | the verifier does not say | **denied** (`DG-PROVENANCE`), as before: fail closed |

**Guardrails, up front.**

- **Two distinct people, neither behind the change.** The hold is an ordinary tier-3 hold: one approver from the owner
  group, one from an outside group (`CLEARANCE_GATE_OUTSIDE_GROUPS`), never the proposer, a source PR's author or merger,
  or the promoter (`DG-PROPOSER`), never one person in both seats (`DG-TWICE`; a person in both groups fills one),
  never two names, subjects or sessions of one person (`DG-APPROVER-SAME`), never automation
  (`DG-APPROVER-AUTOMATION`). The requirement is at least 1 and 1 whatever the approver table says; a repo's
  `clearance.yaml` may raise it (`approvers.3`), never lower it. With no outside group configured the hold cannot
  clear and expires.
- **Tier 3, always.** The tier is the maximum of the change's own tier and 3, so a one-line image bump with unvouched
  commits waits for two people like a Secret. Tier 3 is the only tier with an outside reviewer, and code that reached the
  released branch without a pull request has had no review at all; an owner-only tier 2 would let the owner group,
  which may include whoever pushed, review itself. The outage policy for tier 3 (hold, by default) applies.
- **The hold says why.** The change's reasons carry `provenance:unvouched-commits` with the commits as its subject
  ("2 commits in no merged pull request: 1a2b3c4, 5d6e7f8", the first 8 and a count), which a UI's why-this-tier view shows;
  the `deploy.request` record's result reads "tier 3: holding for ...: 2 commits no merged pull request contains (a
  direct push or a merge made outside a pull request), so no review vouches for them", and its body keeps every commit.
- **Fail closed.** No reason, or `unrecorded-agent`, denies. A reason with any `proposerKind` but `unknown`, an unknown
  reason, `unvouched-commits` without commits, commits without `unvouched-commits`, a malformed or repeated commit, or
  more than 250 are a 400 (`schemas/change-request.schema.json` encodes the same rules).
- **Unchanged.** Agent impersonation is still an absolute deny. The token's provenance level for such a change stays
  `unknown`. The proposer rules, the approval rules, the UI, the audit records, the clear and `/retest` flow are those
  of every hold; there is no new record type.

**The threat, reasoned.** This loosens an absolute deny into a two-person hold, so what could go wrong:

- *The pusher is not excluded.* A commit's author and committer are claims the pusher writes, so nobody can name who
  pushed an unvouched commit, and the pusher is not in the change's excluded set. They may be one of the two
  approvers. They cannot be both (one person never fills both seats), so landing the change still takes a second,
  distinct person from the other side, who sees the commits named in the hold. No single person can land unreviewed
  code; that is the guarantee the two-person rule gives, and the reviewers are told exactly which commits had no review.
- *An agent pushing directly.* An agent with push rights that bypasses pull requests produces unvouched commits, not
  an agent PR, so the agent gates never see it. It is held for two people (automation can never approve), not denied.
  An agent PR without a Clearance record stays denied.
- *A verifier claiming the softer case.* The reason is the verifier's statement, as `proposerKind` already is; only a
  verifier (`CLEARANCE_VERIFIERS`) registers, and a verifier that lied could already send `proposerKind: person` and
  get less than a tier-3 hold. The field gives a verifier no new power. A verifier must send `unvouched-commits` only
  when the unvouched commits are the **only** gap: if any pull request's verdict is not one Clearance accepts, or
  Clearance could not answer, it sends `unrecorded-agent` or nothing.
- *Any path with fewer than two distinct non-proposer people is a bug*, and the tests hold it:
  `internal/gate/unvouched_test.go` (the decision table, the approval rule, the parser), and the schema/parser
  agreement test.

**What a verifier sends.** With `proposerKind: "unknown"`:

```json
{"proposerKind": "unknown", "provenanceReason": "unvouched-commits",
 "unvouchedCommits": ["1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"]}
```

`unvouchedCommits` is 1 to 250 distinct 40-hex lowercase commits, with `unvouched-commits` only. `"provenanceReason":
"unrecorded-agent"` (no commits) asks for the deny explicitly. The fields are optional: a verifier that sends neither
keeps today's deny.

**Upgrading.** A change already denied under `DG-PROVENANCE` stays denied: its id is the repo, PR, head and target, and a
re-registration of a decided change returns it unchanged. A new head (a new release PR, or a new push to it) registers
a new change that gets the hold. One exception: a change a release before 0.69.1 denied is stored under the old id
([the change id](subjects.md#the-change-id)), so the same request registered again computes the new id and opens a new change,
classified again (denied again, or held when the verifier now sends `unvouched-commits`) and decided again; the old denial stays as it was.
