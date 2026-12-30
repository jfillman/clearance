---
summary: "The Argo CD plugin's guide in pages: the sidecar and doctor, every setting, operating it, and troubleshooting."
brief: >-
  clearance-cmp is the deployment gate's Argo CD half, a sidecar of argocd-repo-server. Its guide was one long
  page and is now five: prerequisites and the sidecar; doctor; settings, last-known-good and render limits;
  metrics, gating, turning off and upgrades; and troubleshooting with the error codes. Old links into the long
  page keep working: this page moves them to the new page that holds the section.
audience: [operate]
depth: 3
component: gate
---

# Installing the Argo CD plugin (`clearance-cmp`)

`clearance-cmp` is the deployment gate's Argo CD half, a sidecar of `argocd-repo-server`. Its guide is split into the pages below.

## The pages

- [Installing the Argo CD plugin: prerequisites and the sidecar](install-argocd-plugin/sidecar.md): Prerequisites for the clearance-cmp Argo CD plugin, and adding its sidecar to the repo-server.
- [The Argo CD plugin with more than one repo-server](install-argocd-plugin/ha.md): A values file for two replicas, what the replicas do not share, and what a drain does.
- [The Argo CD plugin: checking it with doctor](install-argocd-plugin/doctor.md): clearance-cmp doctor, the preflight of the Argo CD plugin: every check, when it fails, and a sample of its output.
- [The Argo CD plugin: settings, last-known-good and render limits](install-argocd-plugin/settings.md): Every environment variable of the Argo CD plugin sidecar, the optional last-known-good fallback, render limits and the filesystem sandbox.
- [The Argo CD plugin: metrics, gating, turning off and upgrades](install-argocd-plugin/operating.md): Running the Argo CD plugin: metrics and alerts, gating an Application, turning it off, verifying, upgrade and rollback, and limits.
- [The Argo CD plugin: troubleshooting](install-argocd-plugin/troubleshooting.md): The Argo CD plugin's failure messages: the stable CMP error codes and the common messages, each with what to do.

## Links to the old page

This page used to hold the whole guide. A link into one of its old sections, such as `/install-argocd-plugin/#every-setting`,
moves you to the page that holds the section now. That move needs JavaScript; with it off, pick the page from the list above.
