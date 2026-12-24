# A Helm release behind the CLI gate (no Argo CD)

`gate.yaml` describes each object `helm template` renders as an item of `com.example.helm-release` (`pack.json`):
workloads are tier 2, Secrets, RBAC and NetworkPolicies tier 3, ConfigMaps and Services tier 1, and a kind the pack
does not list is refused. The chart (`chart/**`) and the values (`values-prod.yaml`) are bound; the rendered output is
not (it carries Secret data). Only each object's kind, namespace and name leave the runner.

```
clearance kinds lint pack.json
clearance gate hold --dry-run --repo example/app --head $(git rev-parse HEAD)   # needs helm on the PATH
```

`helm-template.sample.yaml` is what `helm template` renders for this chart. `workflow.yml` is the GitHub Actions job.
See [docs/cli-gate.md](../../../docs/cli-gate.md).
