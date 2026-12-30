- The documented installs of the Argo CD plugin (the `argo-cd` Helm chart, plain manifests, the Argo CD Operator and the
  follow-along) now copy `helm` and `kustomize` out of your Argo CD's image with an init container and set
  `CLEARANCE_CMP_TOOLS_DIR`, so the plugin renders with the versions of your Argo CD. An install you already have does not
  change until you take the new values over. A render can change on that day, and a changed render is a new change that can be
  held: check it first, as in [Before you upgrade Argo CD](docs/install-argocd-plugin/operating.md#before-you-upgrade-argo-cd),
  and do a hard refresh of the Applications after it. The example for OpenShift GitOps is as it was.
