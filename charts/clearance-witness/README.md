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

A witness installed some other way can move onto this chart without losing its state: the latest checkpoint it cosigned for
each log. A witness that starts on empty state could be made to cosign a rolled-back log, so keep the claim.

1. Pause the callers that request cosignatures (the log operators and the core, whatever sends checkpoints to the
   witness's Service), and keep them paused until step 6 finishes. The new witness answers as soon as it is ready, and
   it may validly cosign a newer checkpoint, so the comparison in step 6 is exact only while no request reaches it.
   Then stop the old witness and wait for its pods to exit (`kubectl scale deployment <name> --replicas=0`, then
   `kubectl wait --for=delete pod -l <its selector>`). Do this before anything else: a running witness keeps writing
   its state file, so a copy taken while it runs can be stale, and a state file that is a copy of an older one lets a
   witness cosign a rolled-back log.
2. Find the witness's state file. The chart runs the witness with `--state-file=/var/lib/clearance-witness/state.json`, and the
   claim is mounted at `/var/lib/clearance-witness`, so the file must be `state.json` at the root of the claim you adopt.
   A missing file is read as empty state, and a witness on empty state can cosign an older checkpoint. If the old witness
   kept its file elsewhere or under another name, now that it is stopped keep a copy and move it to `state.json` at the
   claim root before installing. Record each log's `size` and `root` from it (the file is a JSON object keyed by log origin).
3. Set `fullnameOverride` to the name of the existing Deployment and `persistence.existingClaim` to the name of its state
   claim. Keep `existingSecret` and `key` pointing at the existing signing key, and list the same logs in `logs`.
4. Delete the old Deployment (`kubectl delete deployment <name>`). A Deployment's selector cannot change, so Helm cannot
   take it over. Do not delete the claim.
5. Helm refuses to install over objects it does not own. For each existing ServiceAccount, ConfigMap and Service with the
   `fullnameOverride` name, and a NetworkPolicy with that name if you set `networkPolicy.enabled`, either let Helm adopt it
   (Helm 3.2 or later):
   `kubectl label <kind> <name> app.kubernetes.io/managed-by=Helm` and
   `kubectl annotate <kind> <name> meta.helm.sh/release-name=<release> meta.helm.sh/release-namespace=<namespace>`,
   or delete it. Adopting the Service keeps its address; deleting it drops traffic until the chart recreates it. Then install
   the chart (`helm install <release> <chart> -f your-values.yaml`).
6. With the callers still paused, compare the state file after the move with the one you recorded: read
   `/var/lib/clearance-witness/state.json` in the new pod (`kubectl exec <pod> -- cat /var/lib/clearance-witness/state.json`,
   or from the claim if the image has no shell) and check that every log's `size` and `root` are exactly the same as before.
   Also check that the witness can write there. It saves state by creating a temporary file in `/var/lib/clearance-witness`
   and renaming it over `state.json`, and it runs as uid and gid 65532 (or the platform-assigned ids with
   `podSecurity.ids=platform`). A volume that skips the `fsGroup` ownership change (NFS, for example) can leave the adopted
   claim root owned by another uid with mode 0755, and the witness would then fail on its first cosignature. From the new
   pod: `kubectl exec <pod> -- sh -c 'touch /var/lib/clearance-witness/.w && rm /var/lib/clearance-witness/.w'`. If the image
   has no shell, run a one-off debug pod that mounts the same claim with the same `runAsUser` and `runAsGroup` and run the
   `touch` and `rm` there. If it fails, fix the ownership or mode of the claim root (`chown` to the witness uid and gid, or
   `chmod g+w` with a matching group) and repeat the check before going on.
   When the comparison passes, resume the callers and check that `GET /healthz` answers. From then on sizes may grow and
   roots change as the witness cosigns valid newer checkpoints, so the comparison is only meaningful before requests resume.

Values are checked by `values.schema.json`.
