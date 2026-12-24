- `argocd.additionalApplicationControllers` in the Argo CD agent chart: the cluster's other Argo CD application controllers, each
  `{serviceAccount: <namespace>/<name>, requireGrant: false}`. The admission policies matched one controller, so a second
  instance could delete a protected Namespace or take its label off. Every listed controller is now held to
  `clearance-argocd-limits`; one with `requireGrant: true` also to `clearance-protected-writes` and the grant-expiry webhook.
  Default empty: the render is unchanged. The webhook's `--argocd-user` (`CLEARANCE_ARGOCD_USER`) takes a comma-separated list,
  and an empty element is a start error. `grantExpiry.argocdUser` stays one username: the render refuses a comma, quote,
  backslash or line break in it. With `grantExpiry.enabled`, a `requireGrant: true` entry and an `image.tag` that is a version
  before 0.77.0 are refused together: that webhook would match no controller.
