- `CLEARANCE_CMP_TOOLS_DIR` in the Argo CD plugin's sidecar (beta): the directory `helm` and `kustomize` come from, so that the
  plugin can render with the versions of your Argo CD. Not set, nothing changes. Set, no other `helm` or `kustomize` is ever
  used: when one is missing or cannot be started, the render fails with `CMP-FAULT-TOOL`. `doctor` warns when the directory's
  `argocd-version` file does not name the Argo CD that runs. The programs of OpenShift GitOps have not been tried. See
  [the settings](docs/install-argocd-plugin/settings.md#helm-and-kustomize-from-argo-cd-optional).
