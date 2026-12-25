---
summary: "The Kubernetes audit collector, in pages: what it does and how to run it, its design choices, and OpenShift."
brief: >-
  The collector takes the API server's audit webhook and reports who changed what to the evidence chain. Its
  reference was one long page and is now three: what it does and how to run it; the design choices; and OpenShift
  through the cluster log forwarder. Old links into the long page keep working: this page moves them to the new
  page that holds the section.
audience: [operate]
depth: 3
component: observe
ids: [O-3]
---

# The Kubernetes audit collector

The collector watches what is written to a Kubernetes cluster and tells the evidence chain. Its reference is split into the pages below.

## The pages

- [The Kubernetes audit collector: what it does and how to run it](observe-k8s/collector.md): The Kubernetes audit collector takes the API server's audit webhook and reports who changed what to the evidence chain.
- [The Kubernetes audit collector: design choices](observe-k8s/design.md): The Kubernetes audit collector's design choices: the durable queue, authentication, attribution, noise rules and counting.
- [The Kubernetes audit collector on OpenShift](observe-k8s/openshift.md): Feeding the audit collector on OpenShift through the cluster log forwarder. Built, not verified on a cluster.

## Links to the old page

This page used to hold the whole guide. A link into one of its old sections, such as `/observe-k8s/#design-choices`,
moves you to the page that holds the section now. That move needs JavaScript; with it off, pick the page from the list above.
