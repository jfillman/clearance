# clearance-argocd-agent

The Argo CD gate agent and the grant-expiry job. `values.yaml` documents every value; `docs/install.md` is the install guide.

## Required: the product domain and the step

The chart refuses to render until `productDomain` is set, and with a new domain until `domainMigration.step` is too; neither
has a default (`docs/product-domain.md`). A new install:

```yaml
productDomain: clearancehq.dev
domainMigration:
  step: 3
```

An existing install names the legacy domain instead and keeps its names; the render's error and `docs/upgrade.md` (0.75.0)
give the line. An install whose `grantAPI` names a ClearanceGrant group of its own needs neither. Give the plugin sidecar the
same domain (and step) in `CLEARANCE_PRODUCT_DOMAIN` and `CLEARANCE_DOMAIN_STEP`; the install notes print them.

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
