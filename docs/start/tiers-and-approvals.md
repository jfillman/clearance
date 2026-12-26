---
summary: "A change's tier is the highest of anything it touches; the tier decides whether policy or one or two named people clear it."
brief: >-
  A change's tier is the highest tier of anything it touches. Tier 0, docs and tests, and tier 1, an image bump of
  400 changed lines or fewer, are cleared by policy at once when their checks hold; if a check does not hold they
  become tier 2. Tier 2, any other change to an object's spec, needs one person from the app's owner group.
  Tier 3, secrets, access control, clearance.yaml and any secret, service-account or security field, needs two: one from the owner group and one from an outside group. The proposer and
  anyone behind the change can never clear it, and no one counts twice. A repository can only tighten the rules.
audience: [operate, author]
depth: 2
component: gate
---

# Tiers and approvals

*Following along? Go back to [step 6](follow-along.md#step-6).*

<figure class="clr-diagram" markdown>
![Tiers and who must clear them](../visuals/tiers.svg)
<figcaption>Tiers and who must clear them. The tier is the highest of anything the change touches.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Tier 0 (docs, tests, labels) and tier 1 (an image bump of 400 changed lines or fewer) are cleared by policy when checks hold, else they become tier 2. Tier 2 (any other change to an object's spec: replicas, resources, probes, a ConfigMap or a Service) needs one person from the owner group. Tier 3 (Secrets, RBAC, AppProject, Jobs, clearance.yaml, and any secret, service-account or security field such as secretKeyRef, envFrom, serviceAccountName or securityContext) needs two people, one from outside the owner group. The proposer never clears.
</details>
</figure>

## Clear a change that waits

**What you do.** Sign in, list the changes that wait for you, look at one, and clear it. Use its id in place of `c-123`.

```shell
clearance login
clearance inbox
clearance changes show c-123
clearance changes clear c-123 --reason "reviewed the new limits"
```

**What you should see.** After you confirm, a tier 2 change is cleared by its one approval:

```text
approved c-123: the change is cleared, owner 1/1 (record <n>)
```

**If you do not.** An answer with a code that starts with `DG-` says why you may not clear it. If your sign-in is too old, run
`clearance login` again. To refuse a change, use `clearance changes deny c-123 --reason "why"`.

**Read more:** [the person CLI](../cli.md)

## What it is

The tier says how much attention a change needs. It is computed from the rendered diff, not from a label the author
writes. Tier 1 means **400 changed lines or fewer**; a bigger image bump is tier 2 (`lines>400`). The tier 2 and 3 holds
last 7 days by default.

A registration lists at most 400 changed fields for each object and 4,000 changed files. A full list counts as not complete, so
an object with 400 or more changed fields, or a change with 4,000 or more changed files (agent definitions excepted), is tier 3
(`fields>=400`, `paths>=4000`). Look at the Git diff before you clear it.

| Tier | Covers | Cleared by |
|---|---|---|
| 0 | docs, tests, labels | policy, when the render is ok |
| 1 | image bump, trusted image, CI and provenance pass | policy, when every check holds |
| 2 | any other change to an object's spec: replicas, resources, probes, ConfigMaps, Services | one person from the owner group |
| 3 | Secrets, RBAC, AppProject, Jobs, `clearance.yaml`; a secret, service-account or security field (`secretKeyRef`, `envFrom`, `serviceAccountName`, `securityContext`, ...) | two people: owner group and an outside group |

## When you need it

When you decide who may clear what, or a change is held and you need to know why. A repository's `clearance.yaml` can
add paths and kinds to higher tiers, raise the people required, or shorten the TTL; it can never lower anything.
Clearing a tier 3 change takes two people, and the command line tool then asks each of them to confirm on a terminal.

**Who is "outside".** The second person of a tier 3 change must be in one of the outside groups. Whoever installs Clearance
names those groups for the whole install, in `vocabulary.gateOutsideGroups`
([the setting](../install/settings/gate.md)). A repository's `clearance.yaml` cannot name them; it can only ask for
more people. The list is empty by default, and then nobody can clear a tier 3 change.
[How the gate decides who clears](../gate/design.md#who-clears-and-how) has the rest.

## Three things that go wrong

!!! warning "Caution: three things that go wrong"
    1. **Clearing your own change.** The proposer, a source author or merger, and the promoter cannot clear it
       ([DG-PROPOSER](../e/DG-PROPOSER.md)). Ask someone else from the owner group.
    2. **Counting one person twice.** Tier 3 needs two different people. The same person again is
       [DG-TWICE](../e/DG-TWICE.md); the same approver by another alias is
       [DG-APPROVER-SAME](../e/DG-APPROVER-SAME.md).
    3. **No owner group.** An app with none cannot be cleared at tier 2 or 3
       ([DG-NO-OWNER](../e/DG-NO-OWNER.md)). Set the owner in the directory. A stale sign-in is refused too
       ([DG-AUTH-NOT-FRESH](../e/DG-AUTH-NOT-FRESH.md)): run `clearance login` again.

## Go deeper

- [The deployment gate: tiers, the baseline and `clearance.yaml`](../gate.md)
- [The group directory file](../directory.md)
- [The Argo CD plugin](../install-argocd-plugin.md), [Slack](../slack.md) and [the web UI](../web.md) for clearing
