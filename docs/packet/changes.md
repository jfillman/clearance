---
summary: "How the evidence packet reads one change: its state, an apply that its clearance did not cover, and who cleared it."
brief: >-
  The page explains the rows of the packet's Changes and Human-cleared changes sections: which record gives a change its
  state, when an apply counts as not cleared or as claimed only, how each approval is tied to its own record, and what the
  packet prints when it cannot tell.
audience: [audit]
depth: 3
component: trust
---

# How the packet reads a change

The [packet](../packet.md#sections) has one row per change, and one per change that a person cleared. This page says how the
records of a change become those rows.

## The state of a change

A row starts at what the gate had made of the change before the window, and follows the change's records in it. An apply before the window
is not in the row. `expired` also means that a newer change took its place. `degraded` means that a provider let the change through while
it could not reach the core (`deploy.degraded` with `allow`) and the change still waited: it is no clearance. An exception of kind
`attempted-refused` leaves the state as it is, because nothing landed. So does any exception about a change that the gate had already closed, unless the window has an apply of it.

## An apply outside its clearance

A clearance ends with the change's own `deploy.revoke`, or with a `deploy.exception` about a cleared change. An apply after
that, with no new `deploy.clear`, is not cleared before apply, also when it is a sync of a version that was applied while the
clearance stood. The end changes nothing about an apply before it. The row then keeps the state that the end gave it
(`revoked`, `exception` or `expired`) and not `applied`; its outcome still says `applied`. `clear_seq` and `clear_verified`
stay too: they say which record cleared the change and what that record proves, not that the clearance still stood.

- **Applied before the clearance.** When the window has an apply of a change and, after it, the `deploy.clear` that ended the
  change's wait, the apply is not cleared, whatever was cleared or synced later. The assertion gives the `seq` of the first such
  apply. An outcome that does not say `applied: true` is no apply.
- **A newer version is registered while this one runs.** The core writes a `deploy.expire` and keeps the token until the newer
  one is applied. When the `deploy.clear` names a token, that `deploy.expire` alone ends nothing, and a sync of the running
  version is cleared.
- **No tokens** (the `deploy.clear` names none). There is no `deploy.revoke`, so the order of the records decides. After the
  `deploy.expire`, a sync is cleared if the change was applied before it and no other change was applied on the target since.
  It is not cleared if the change was never applied before. It is claimed only when the window does not show it: an earlier
  outcome does not say whether it applied anything, or an apply between the two is dated outside the window.
- **A late report.** An outcome recorded after the end whose `outcome.started_at` is after the clear and before the end is
  claimed only. The start time is the provider's claim. Without a start time, or with one that does not fit, the order of the
  records decides. Times are compared in whole seconds, and the same second as the clear or the end does not fit.
- **A clearance that ran out at its horizon** has no record of its own, and the `deploy.clear` does not say when the token ends.
  An apply after it therefore counts as cleared.

The assertion's note counts the applies of each kind, and the PDF prints that note when there is one.

## Who cleared a change

**Human-cleared changes.** One row per change, from the `deploy.clear` that ended its wait, with the approvals that counted: person, subject, issuer, role, delegate, time and the
**kind** the approval route recorded (C-14). The line "approvers: distinct subjects, none automation" is printed by
`token.ApproversStatement` and only when it holds; an approval recorded before the kind existed prints "not provable
from the records". `own_change_check` is on an approver when the record has it
([what it says](../gate/people.md#own-change-check)). The PDF prints a line for an approval whose name could not be compared,
or that had no person's name to compare with: "not established whether they cleared their own change". It prints nothing
for `compared`, which does not say that two people were involved, and nothing for an approval of an older release. The CSV
does not have `own_change_check`.

`approval_seq` on an approver is the `seq` of the `deploy.clear` that the person's own approval wrote. Look it up in the
packet's records: the packet carries every record of its window. For the approval that ended the wait it is the row's
`clear_seq`. When the policy wrote that last clear, as after a wait for the evidence ledger, each approval has a record of
its own before it. The field is absent in two cases, and the row's `printed` line (in the CSV `approvers_statement`, and in
the PDF) names the person and says which: "approval recorded before this packet's window" (a packet from an earlier time has
the record), or "no single record of this packet fits the approval" (two records fit it equally, or none does). How the person signed in is in `iss` and `via`: the identity
provider that signed them in, or `delegate:<principal>` for an approval a delegate passed on, whose word for the person
the core took ([approvals name the person](../core/tokens.md#approvals-name-the-person)). `unattested` means that no issuer was recorded. The CSV has
`approval_seq` as its last column, and the PDF prints the record and the issuer.
