---
summary: "Installing Clearance, in pages: which settings matter, Argo CD, the chart itself and Helm, and the chart values."
brief: >-
  The guide to installing the core and the read API, in pages: which settings matter, and when; installing with Argo CD,
  which is the main way; the chart, with Helm, the witness, sizing and operation; the values for the image, callers, identities and the database; and the values for
  workloads, the ledger, network and routes. Old links into the long page keep working: this page moves them to
  the new page that holds the section.
audience: [operate]
depth: 3
component: install
---

# Installing Clearance

Clearance installs from its image and Helm chart on Kubernetes 1.27 or newer, with a Postgres database
(PostgreSQL 15 to 18 are supported; CI tests 15, 17 and 18). Argo CD is the main way
to install the chart; Helm is the second. The guide is split into the pages below.

## The pages

- [Which settings matter, and when](install/settings.md): Five settings to install, a few before production, one row for each optional feature, and four lists with every setting.
- [Installing Clearance with Argo CD](install/argocd.md): One Application, your values in Git, and no secret in Git; checking, upgrading and rolling back the same way.
- [Installing Clearance: the chart, sizing and operation](install/chart.md): Installing the Clearance core and read API with the Helm chart on Kubernetes 1.27 or newer: install, witness, sizing and operation.
- [Chart values: image, callers, identities and database](install/values.md): The Clearance chart values for the image, callers and policy, people and other identities, the database and External Secrets Operator.
- [Chart values: workloads, the ledger, network and routes](install/values-workloads.md): The Clearance chart values for workloads, the evidence ledger, NetworkPolicy, the other charts' egress to the core, and routes.

## Links to the old page

This page used to hold the whole guide. A link into one of its old sections, such as `/install/#every-value`,
moves you to the page that holds the section now. That move needs JavaScript; with it off, pick the page from the list above.
