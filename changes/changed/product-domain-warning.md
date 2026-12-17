- **Set the product domain before the next minor release.** Its default becomes `clearancehq.dev` there; nothing changes its
  names in this release. An install that never set it keeps today's names with `productDomain: clearance.hangar.io` on the
  clearance, clearance-argocd-agent and clearance-observe-k8s charts, and `CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io` on
  the Argo CD plugin sidecar. Until it is set, the core, the api, the Argo CD agent, the grant-expiry webhook, observe-k8s
  and the plugin each log one warning at start with the line to add, and the charts' install notes say the same
  ([docs/upgrade.md](docs/upgrade.md#0740-name-the-product-domain-before-the-next-minor-release)).
