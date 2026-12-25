# Schemas for the chart checks

`tools/kubeconform.sh` checks what the charts render against these files, in the `render` job of
`.github/workflows/chart.yaml`. It downloads nothing. No image and no chart contains them.

| Folder | Source | Commit | Licence |
|---|---|---|---|
| `kubernetes/v<version>/` | [yannh/kubernetes-json-schema](https://github.com/yannh/kubernetes-json-schema), `v<version>-standalone-strict` | `KUBERNETES_SCHEMAS_COMMIT` | Apache-2.0, [kubernetes/LICENSE](kubernetes/LICENSE) |
| `crds/<group>/` | [datreeio/CRDs-catalog](https://github.com/datreeio/CRDs-catalog) | `CRDS_CATALOG_COMMIT` | MIT, [crds/LICENSE](crds/LICENSE) |
| `crds/route.openshift.io/` | generated from the Route CRD of [openshift/api](https://github.com/openshift/api) | | Apache-2.0 |

The commits and the Kubernetes version are in [versions.env](versions.env), and nowhere else.

**A chart renders a new kind.** The check fails and names the kind. Add its schema and commit the file:

```
tools/schemas/fetch.sh batch/v1 CronJob
```

**A newer Kubernetes or catalog.** Change `versions.env`, then download every file again and read the diff:

```
tools/schemas/fetch.sh
```

`CustomResourceDefinition` is the one kind that is skipped: neither source has a schema for it.
