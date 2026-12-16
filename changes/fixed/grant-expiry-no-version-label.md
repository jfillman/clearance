- The `clearance-grant-expiry` ValidatingWebhookConfiguration (`clearance-argocd-agent` chart, `grantExpiry.enabled`)
  no longer carries the `app.kubernetes.io/version` label, so an upgrade that changes only the app version no longer
  makes Argo CD patch a live admission webhook. Every other object keeps its labels. The upgrade to this release itself
  still patches the object once, as the label is removed.
