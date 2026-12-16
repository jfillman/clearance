- The admission policy `clearance-argocd-limits` now refuses the Argo CD application controller's delete of a Namespace
  labelled `clearance.hangar.io/protected=true` (a warning while `gate.enforce` is false). It is the same rule as for the
  label, which the controller already may not remove: a namespace deleted and created again without the label would be
  out of the gate. To retire a protected namespace, a person removes the label first; otherwise the Argo CD Application
  stays stuck deleting ([docs/upgrade.md](docs/upgrade.md#0730-argo-cd-may-not-delete-a-protected-namespace)).
