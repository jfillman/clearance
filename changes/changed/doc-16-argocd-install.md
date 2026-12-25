- Docs: Argo CD is now the main way to install and upgrade Clearance, and Helm the second. A new page,
  [Installing with Argo CD](docs/install/argocd.md), and an example folder to copy, `docs/examples/argocd/`: one Application
  that takes the published chart by version, your values in your own Git repository, and no secret in Git. CI installs and
  upgrades the folder with a real Argo CD and compares the result with `helm install`. The docs check refuses a fixed
  Clearance version in an Application too.
