# clearance-witness

The ledger witness. `values.yaml` documents every value; `docs/install.md` is the install guide.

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

## Names and the state volume

| Value | Default | Meaning |
|---|---|---|
| `nameOverride` | `""` | Replaces the chart name in `<release>-<name>` (and the `app.kubernetes.io/name` label). |
| `fullnameOverride` | `""` | When set, the name of every object the chart renders, truncated to 63 characters. Empty: `<release>-<name>`, as in every earlier release. |
| `persistence.existingClaim` | `""` | An existing PersistentVolumeClaim to mount as the state volume. When set, the chart renders no claim and `persistence.size`, `storageClass` and `accessMode` are not used. Empty: the chart's own claim, `<fullname>-state`. |

The default names do not change: a release called `clearance-witness` still names its objects
`clearance-witness-clearance-witness`.

## Adopting an existing witness

A witness installed some other way can move onto this chart without losing its state (the latest checkpoint it cosigned per
log; a witness that starts empty can be rolled back).

1. Set `fullnameOverride` to the name of the existing Deployment and `persistence.existingClaim` to the name of its state
   claim. Keep `existingSecret` and `key` pointing at the existing signing key, and list the same logs in `logs`.
2. Delete the old Deployment (`kubectl delete deployment <name>`). A Deployment's selector cannot change, so Helm cannot
   take it over. Do not delete the claim.
3. Install the chart (`helm install <release> <chart> -f your-values.yaml`). The chart's ServiceAccount, ConfigMap and Service
   are created under `fullnameOverride`; delete the old ones first if they exist, or Helm refuses to overwrite them.
4. Check that the witness logs the same latest checkpoint for each log as before the move, and that `GET /healthz` answers.

Values are checked by `values.schema.json`.
