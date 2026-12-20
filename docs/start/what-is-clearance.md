---
summary: "Clearance decides whether a change or an agent's call may proceed and records every decision in an evidence chain; it enforces nothing itself."
brief: >-
  Clearance sits in the path of every change and answers one question: may this proceed? An AI agent gateway asks
  before a tool call, a model call, a session open or a spawn. A deployment gate asks before a change lands in a
  protected environment, where it is tiered 0 to 3 and cleared by policy or by named people. Every decision and
  outcome is a record in a hash-chained evidence chain that a packet can carry to an auditor. The caller enforces;
  Clearance decides and records. It installs on its own, on Kubernetes with Postgres.
audience: [evaluate]
depth: 2
component: overview
---

# What Clearance is

<figure class="clr-diagram" markdown>
![Clearance at a glance: its eleven parts and how a change flows through them](../visuals/overview.svg)
<figcaption>Clearance at a glance. Gates and the agent path bring changes to the core; every decision becomes a record.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Four parts bring changes to the core: the agent path, the deployment gate, the Terraform and CI gates, and the observe collectors. The core decides and is the one writer of the evidence chain. Trust makes packets from the records and verifies them offline. The SDK, the API and CLI, and Install surround the core.
</details>
</figure>

## What it is

Clearance is change assurance in the path of every change. It **decides and records; it enforces nothing**. At runtime an
AI agent gateway sends it a request before a call and enforces the answer. At deployment a gate asks whether a change
may land in a protected environment. A change is tiered 0 to 3 from its rendered diff, and cleared by policy or by
named people. Every decision and outcome is a record in a hash-chained evidence chain in Postgres, written by one
core. A denial names a stable rule and a hint for the fix.

It installs on its own: the core, a read-only API and a CLI, with no other platform required.

## When you need it

- You run AI agents and want a deterministic gate each call must pass, with a record of what it decided.
- You deploy with Argo CD or Terraform and want a person, not only a pipeline, to clear risky changes.
- An auditor asks what changed, who cleared it, and how you know. The records answer, and verify offline.

## One example: see it work

The quickstart builds a throwaway kind cluster with Argo CD and Clearance, holds one sync, and lets you clear it. It
needs `kind`, `kubectl`, `helm` 3.14 or later, `openssl`, `curl`, `python3` and a running container runtime, Docker or Podman.

```shell
git clone https://github.com/jfillman/clearance.git && cd clearance
hack/quickstart-kind.sh            # about ten minutes; run it again to resume
hack/quickstart-kind.sh cleanup    # delete the cluster
```

## Three things that go wrong

!!! warning "Caution: three things that go wrong"
    1. **Expecting Clearance to enforce.** It returns a decision. The gateway, Argo CD or the CI job must act on it.
       A caller that ignores a deny is not stopped.
    2. **Treating a silent core as a yes.** If the core is unreachable or cannot record, nothing was decided: a
       runtime caller must deny ([the agent path](the-agent-path.md)); a gate holds tiers 2 and 3
       ([troubleshooting](troubleshooting.md)).
    3. **Installing without a product domain.** The chart refuses to render until you name one
       ([installing](installing.md)).

## Go deeper

- [The Clearance overview](../index.md), with every part and what is built
- [The deployment gate](the-deployment-gate.md), [tiers and approvals](tiers-and-approvals.md),
  [the evidence chain](evidence-and-packets.md), [the agent path](the-agent-path.md)
- [The Go core](../core.md) and [the architecture decisions](../adr/README.md)
