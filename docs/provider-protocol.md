---
summary: "The provider protocol and its conformance harness, in two pages."
brief: >-
  What a provider implements to ask Clearance before it acts, and how to prove that it does, in two pages: the
  protocol with its four roles; and the conformance control interface, the harness and the reference fakes. Old links
  into the long page keep working: this page moves them to the new page that holds the section.
audience: [author]
depth: 3
component: core
---

# The provider protocol and the conformance harness

A **provider** is an enforcement point: the thing that actually does a tool call or lands a change, and that asks Clearance first. The contract is split into the pages below.

## The pages

- [The provider protocol](provider-protocol/protocol.md): The contract a provider implements to ask Clearance before it acts: its guardrails, registration and four roles.
- [The conformance harness](provider-protocol/conformance.md): The test-only control interface and the clearance conformance harness that prove a provider keeps the protocol.

## Links to the old page

This page used to hold the whole reference. A link into one of its old sections, such as `/provider-protocol/#running-it`,
moves you to the page that holds the section now. That move needs JavaScript; with it off, pick the page from the list above.
