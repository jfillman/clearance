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

<figure class="clr-diagram" markdown>
![Tiers and who must clear them](../visuals/tiers.svg)
<figcaption>Tiers and who must clear them. The tier is the highest of anything the change touches.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Tier 0 (docs, tests, labels) and tier 1 (an image bump of 400 changed lines or fewer) are cleared by policy when checks hold, else they become tier 2. Tier 2 (any other change to an object's spec: replicas, resources, probes, a ConfigMap or a Service) needs one person from the owner group. Tier 3 (Secrets, RBAC, AppProject, Jobs, clearance.yaml, and any secret, service-account or security field such as secretKeyRef, envFrom, serviceAccountName or securityContext) needs two people, one from outside the owner group. The proposer never clears.
</details>
</figure>

## What it is

The tier says how much attention a change needs. It is computed from the rendered diff, not from a label the author
writes. Tier 1 means **400 changed lines or fewer**; a bigger image bump is tier 2 (`lines>400`). The tier 2 and 3 holds
last 7 days by default.

| Tier | Covers | Cleared by |
|---|---|---|
| 0 | docs, tests, labels | policy, when the render is ok |
| 1 | image bump, trusted image, CI and provenance pass | policy, when every check holds |
| 2 | any other change to an object's spec: replicas, resources, probes, ConfigMaps, Services | one person from the owner group |
| 3 | Secrets, RBAC, AppProject, Jobs, `clearance.yaml`; a secret, service-account or security field (`secretKeyRef`, `envFrom`, `serviceAccountName`, `securityContext`, ...) | two people: owner group and an outside group |

## When you need it

When you decide who may clear what, or a change is held and you need to know why. A repository's `clearance.yaml` can
add paths and kinds to higher tiers, raise the people required, or shorten the TTL; it can never lower anything.

## One example: clear a held change

```shell
clearance login                                   # a recent sign-in is required for every clear
clearance inbox                                   # the changes you may clear now
clearance changes show c-123                      # why this tier, and who has approved
clearance changes clear c-123 --reason "reviewed the new limits"
```

Use `clearance changes deny c-123 --reason ...` to refuse it. Tier 3 asks for a terminal and a second person.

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
- [The group directory file](../directory.md) and [the person CLI](../cli.md)
- [The Argo CD plugin](../install-argocd-plugin.md), [Slack](../slack.md) and [the web UI](../web.md) for clearing
