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
| `fullnameOverride` | `""` | When set, the name of every object the chart renders, truncated to 63 characters. Empty: `<release>-<name>`, as in every earlier release. The chart's own claim is `<fullname>-state`, appended after that truncation, so a 63-character override gives a 69-character claim name (valid: claim names may be up to 253). Setting it on an installed release renames the chart's own claim, so the witness would start on empty state: set `persistence.existingClaim` to the current claim name in the same upgrade (see "Renaming an installed release in place" below). |
| `persistence.existingClaim` | `""` | An existing PersistentVolumeClaim to mount as the state volume. When set, the chart renders no claim and `persistence.size`, `storageClass` and `accessMode` are not used. Empty: the chart's own claim, `<fullname>-state`. |

The default names do not change: a release called `clearance-witness` still names its objects
`clearance-witness-clearance-witness`.

## Renaming an installed release in place

For a release this chart already installed, a new `fullnameOverride` renames every object, including the Service, and
would move the witness onto a new, empty `<fullname>-state` claim. Do not delete or reinstall anything.

1. Pause the callers that request cosignatures. Read the claim the old Deployment actually mounts, not one derived from
   its name (after an adoption or an earlier rename it can differ from `<old fullname>-state`):
   `kubectl get deployment <old fullname> -o jsonpath='{.spec.template.spec.volumes[?(@.name=="state")].persistentVolumeClaim.claimName}'`
   (the chart names its state volume `state`). Call the result `<old claim>`.
2. Stop the old witness, whatever the claim's access mode: `kubectl scale deployment <old fullname> --replicas=0`, then
   `kubectl wait --for=delete pod -l <its selector>`. An accepted in-flight request could otherwise be saved by the old
   witness after the new one has loaded its state, and a ReadWriteOncePod claim could not be mounted by the new pod
   anyway.
3. Run one `helm upgrade` that keeps the release's other values and sets the two new ones: pass the release's existing
   values file (`-f your-values.yaml`) or `--reuse-values`, plus
   `--set fullnameOverride=<new name> --set persistence.existingClaim=<old claim>`. Without the other values
   (`existingSecret`, for one) the upgrade renders an empty signing-key secret name and fails. The chart keeps the old
   claim when it stops rendering it.
4. Wait for the new pod to be ready and check that `GET /healthz` answers.
5. The Service now has the new name: point every caller at it, then resume them.

## Adopting an existing witness

A witness installed some other way can move onto this chart without losing its state: the latest checkpoint it cosigned for
each log. A witness that starts on empty state could be made to cosign a rolled-back log, so keep the claim. The steps
check the claim before the new witness first starts, so the state comparison is exact for every access mode.

1. Pause the callers that request cosignatures (the log operators and the core, whatever sends checkpoints to the
   witness's Service), and keep them paused until step 7. Then stop the old witness and wait for its pods to exit
   (`kubectl scale deployment <name> --replicas=0`, then `kubectl wait --for=delete pod -l <its selector>`). Do this
   before anything else: a running witness keeps writing its state file, so a copy taken while it runs can be stale, and
   an older copy lets a witness cosign a rolled-back log.
2. Find the witness's state file. The chart runs the witness with `--state-file=/var/lib/clearance-witness/state.json` and
   mounts the claim at `/var/lib/clearance-witness`, so the file must be `state.json` at the root of the claim you adopt.
   A missing file is read as empty state. If the old witness kept its file elsewhere or under another name, keep a copy and
   move it to `state.json` at the claim root. Record each log's `size` and `root` from it (the file is a JSON object keyed
   by log origin).
3. Check the claim from a debug pod, before the new witness exists. The image has no shell, and a ReadWriteOncePod claim
   cannot be mounted by a second pod, so use a pod that mounts the claim with the same `runAsUser` and `runAsGroup` as the
   witness (uid and gid 65532, or the platform-assigned ids with `podSecurity.ids=platform`) and run in it:
   - `touch /var/lib/clearance-witness/.w && rm /var/lib/clearance-witness/.w`, because the witness saves state by
     creating a temporary file in the claim root and renaming it over `state.json`;
   - `ls -ldn /var/lib/clearance-witness /var/lib/clearance-witness/state.json`: a volume that skips the `fsGroup`
     ownership change (NFS, for example) can leave the root or `state.json` owned by another uid. The root's mode must not
     show `t` or `T` (sticky; mode 1770 shows `T`) unless `state.json` is owned by the witness uid, because a sticky root
     stops the rename over a file owned by another uid;
   - read `state.json` and check that every log's `size` and `root` are exactly the ones you recorded in step 2.

   If a write check fails, fix the claim (`chown` to the witness uid and gid, or `chmod g+w` with a matching group) and
   repeat it. If the state differs, stop and find out why before going on. Then delete the debug pod and wait for it to
   exit.
4. Set `persistence.existingClaim` to the name of the existing state claim, and `fullnameOverride` to the name of the existing
   Deployment. Always set both together: `fullnameOverride` alone makes the chart create a new, empty `<fullname>-state`
   claim. Keep `existingSecret` and `key` pointing at the existing signing key, and list the same logs in `logs`.
5. Delete the old Deployment (`kubectl delete deployment <name>`). A Deployment's selector cannot change, so Helm cannot
   take it over. Do not delete the claim.
6. Helm refuses to install over objects it does not own. For each existing ServiceAccount, ConfigMap and Service with the
   `fullnameOverride` name, and a NetworkPolicy with that name if you set `networkPolicy.enabled`, either let Helm adopt it
   (Helm 3.2 or later):
   `kubectl label <kind> <name> app.kubernetes.io/managed-by=Helm` and
   `kubectl annotate <kind> <name> meta.helm.sh/release-name=<release> meta.helm.sh/release-namespace=<namespace>`,
   or delete it. Adopting the Service keeps its address; deleting it drops traffic until the chart recreates it. Then install
   the chart (`helm install <release> <chart> -f your-values.yaml`).
7. Check that `GET /healthz` answers, then resume the callers. From then on sizes may grow and roots change as the witness
   cosigns valid newer checkpoints.

Values are checked by `values.schema.json`.
