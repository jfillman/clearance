# clearance-observe-k8s

The Kubernetes audit collector. `values.yaml` documents every value; `docs/install.md` is the install guide.

## Required: the product domain

The chart refuses to render until `productDomain` is set; there is no default (`docs/product-domain.md`). A new install:

```yaml
productDomain: clearancehq.dev
```

An existing install names the legacy domain instead and keeps its names; the render's error and `docs/upgrade.md` (0.75.0)
give the line. An install whose `grantAPI` names a ClearanceGrant group of its own needs none.

## OpenShift and platform-assigned IDs

`podSecurity.ids` takes `fixed` (the default) or `platform`.

- `fixed`: pods and containers run as uid and gid 65532, as in every earlier release. The default render is unchanged.
- `platform`: `runAsUser`, `runAsGroup` and `fsGroup` are omitted, so the platform assigns them. On OpenShift the default
  `restricted-v2` SCC takes them from the namespace's range and runs the process with group 0. `runAsNonRoot`, the read-only root
  filesystem, dropped capabilities, `allowPrivilegeEscalation: false` and the `RuntimeDefault` seccomp profile stay in both modes.

```
helm install <release> <chart> --set podSecurity.ids=platform -f your-values.yaml
```

With `fixed` on OpenShift, SCC admission refuses the pods (uid 65532 is outside the namespace's range). Every path a process
writes is a mounted volume, so an arbitrary uid can write it; no image directory needs to be writable. `tools/image-uid-test.sh`
starts an image as a random uid with group 0 and a read-only root.

Values are checked by `values.schema.json`.
