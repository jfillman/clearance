---
summary: "Decision (accepted, not built): policy can ask for a person, who approves exactly one refused call. It is then allowed once."
brief: >-
  The runtime decision can only allow or deny, and a standard gateway cannot hold a call open while a person
  thinks. The decision is to refuse the call with a request number and let the agent send the same call again
  after a person approved it. The approval is tied to a digest of the whole call and is used once. The approver
  signs in to the core and belongs to the agent's owner group. Where the core knows whose session it is, that
  person cannot approve; where a gateway does not say, the approval counts and the evidence says that this was not
  checked. The approver sees only the argument fields that the policy names, and those values are deleted
  afterwards. Accepted; not built.
audience: [author, audit]
depth: 3
component: agent-path
---

# 0016. A person approves one tool call

## Status

Accepted (implementation pending: nothing described here is in a release)

## Date

2026-12-26

## Context

`POST /access/v1/evaluation` answers allow or deny. A policy author who meets a risky but useful tool has to block it or
let it run. There is no route, table or record of the core's own for a person's answer to an agent. A gateway can report
`human.answer` through `POST /v1/records`. The core knows which provider sent it and when; the person and the answer are the
gateway's claim.

[0009](0009-foreign-enforcement-points.md) refuses a call that needs a person, because a standard gateway cannot wait. It
asks for a new record before that changes, one that keeps its decisions 1 to 8 for gateways that cannot wait.

Considered:

- **Hold the call open until a person answers.** Envoy ext_authz and AuthZEN clients give up after seconds, and a person
  takes minutes. Each waiting call would also hold a connection.
- **Let the gateway ask the person and report the name.** Then the approver is a claim, and the evidence cannot show that a
  person decided.
- **Approve a tool for a while, not a call.** Simple, and the agent can then do things the approver never saw.

## Decision

1. **Policy asks.** A policy bundle can hold a list of approval rules, for tool calls in both request profiles. They are read
   only when every other rule allows the call, so an approval never turns a deny into an allow. The first rule that matches
   decides.
2. **The call is refused at once, with a request number.** The answer is `decision: false` with the reason
   `approval-required`. Nothing is held open. A gateway that knows nothing of approvals sees an ordinary deny, so
   decisions 1 to 8 of 0009 stay true for every gateway. `human.request` is refused with the same reason today, and no
   approval resolves that: such a refusal carries no number.
3. **In the native profile this refusal is not a denial of the session.** The answer carries the reason, which that profile
   does not have today, and no denial is spent. Otherwise an agent that asks again while it waits would trip its own session
   before anybody could approve.
4. **An approval is for one call.** The request is bound to a digest over the provider, the principal, the agent, the task
   where there is one, the tool, the digest of the arguments, and the approval rule. Any change to these is a new request.
   The same call sent again while it waits gets the same number.
5. **An approval needs the whole arguments.** While a loaded bundle has approval rules, a call whose arguments came only in
   part, or are not a JSON object, is refused and makes no request, whatever the tool. An approval rule can read the
   arguments, so a cut call could slip past the very rule that asks for a person; and one approval could later fit another
   call. This is what 0009 already does for a bundle whose other rules read the arguments. With no approval rules loaded,
   nothing changes.
6. **A person decides in the core,** with their own sign-in or through a configured delegate, as for a change. The approver
   is in the `owner` group of the agent's definition; an agent with no owner, or an empty group, gets a refusal and no
   request. Automation cannot approve, and an admin outside the group cannot either. One approver is enough; a second one can
   be added later without a change to what is written here. The core lists the requests that wait for a person, for those who
   may answer them. An approver therefore does not need the number, which a gateway may drop from its answer.
7. **Not the person whose session it is, where the core knows that person.** In the native profile it is the principal of the
   session. When that is a workload, there is no such person to compare. A standard gateway names the agent and nobody else.
   In both of these cases the approval counts, and the record says that the approver could not be compared.
8. **The approver sees the fields the policy names,** which are top-level argument names, and the names of the fields that are
   not shown or are absent. The values are kept only until the request is used, denied or expired. The evidence chain never
   holds them; it holds a digest of what was shown.
9. **The approved call is allowed once.** The agent sends the same call again and the whole policy runs again, with the
   rules of that moment. Only an allow uses the approval. Marking it used and writing the decision's record are one
   transaction. Of two such calls at the same time, one is allowed and the other makes a new request.
10. **Requests and approvals end.** The approval rule sets how long a request waits and how long an unused approval lasts:
    60 and 10 minutes unless it says otherwise, a day at most. After a deny the same call is refused, without a new request,
    until the waiting time has passed.
11. **The core writes the evidence.** The request, the answer, the expiry and the use are records of the core's own. One that
    cannot be written did not happen, and the call is refused. The end of an approval is its time, not the record of it: a
    lapsed approval is never used, also when its expiry could not be written. `clearance verify` checks offline that they belong together.

To be carried out by: `schemas/policy.schema.json` and `internal/decide` (the rule), `internal/server` (the answer and the
routes), the store (the requests), `schemas/evidence.schema.json`, `contract/`, `extauthz/` (the number
and the state, such as waiting or approved, in its answer), `internal/packet` and `internal/verify` (the offline check), and a
page in clearance-ui. `docs/core/foreign-profile.md` says today that only `human.request` gets the reason
`approval-required`; that changes with the first part.

## Consequences

- Once this is built, a policy author has a third answer, and it works with a gateway that was never written for it. The agent or its harness
  has to send the same call again; one that never does stays refused.
- The approver decides on what the policy author chose to show. A badly chosen list hides what matters, so the approver
  is told the name of every hidden field.
- If the answer to the approved call is lost on the way, the approval is used and the call did not run. A person has to
  approve again. That is the safe direction.
- The core cannot see what a gateway does after an allow. For a foreign gateway the outcome stays not observed (0009,
  decision 7).
- For a few minutes to hours the database holds argument values that a policy author chose. Backups made in that time hold
  them too.
- New public surface, beta when it is first released: the approval rules in a policy bundle, the routes to approve and deny,
  `context.reason` in the native profile, new reasons, and new record kinds.
