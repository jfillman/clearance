- **Name the product domain before you upgrade: the charts and the programs take no default (SEP-5).** Add one line on each of
  the `clearance`, `clearance-argocd-agent` and `clearance-observe-k8s` charts, and on the Argo CD plugin sidecar:

  | | the three charts' values | the agent chart, also | the plugin sidecar's environment |
  | --- | --- | --- | --- |
  | an existing install (keeps its names) | `productDomain: clearance.hangar.io` | nothing more | `CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io` |
  | a new install | `productDomain: clearancehq.dev` | `domainMigration: {step: 3}` | `CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev`, `CLEARANCE_DOMAIN_STEP=3` |

  An install that set `productDomain` on 0.74.0, as its upgrade note asked, has nothing to add (except an agent install that
  named a new domain and ran step 1 by default: it writes `domainMigration: {step: 1}`, below): it renders the objects 0.74.0
  rendered, apart from the setting itself. Without the line each chart refuses to render, so `helm upgrade` and Argo CD stop
  before they touch anything, and the error gives both lines. The agent chart also refuses a new domain without
  `domainMigration.step`, which no longer defaults to 1 (an install on step 1 by default writes `domainMigration: {step: 1}`). `grantAPI` is
  empty by default on the agent and observe-k8s charts (the domain's group at `v1`); an install whose `grantAPI` names a
  ClearanceGrant group of its own keeps that group's names and needs no `productDomain`. The observe-k8s chart carries the
  legacy domain as a fixed value, `legacyDomain`, which it refuses to take with any other value. Run without a chart, the core, the
  api, the Argo CD agent, the grant-expiry webhook and observe-k8s exit at start with the same lines (`CLEARANCE_PRODUCT_DOMAIN`);
  the plugin stays up and refuses each render with them, and serves no last-known-good render in its place. Nothing looks
  in the store or on the cluster to guess the kind of install.
  `clearancehq.dev` is now the compiled-in default (ADR 0004): the SDK-1 schemas' `$id`s (agent-definition,
  change-description, clearance-yaml, kind, policy) are `https://clearancehq.dev/schemas/<name>/v1.json` (were under
  `https://clearance.hangarplatform.dev/schemas/`; the statement, change-request, change-attestation and evidence schemas
  keep theirs), the SDK's
  reserved first-party kind prefix is `dev.clearancehq.`, and `clearance verify` and `clearance attest verify` accept the
  predicate type `https://clearancehq.dev/change-attestation/v1` beside the legacy one, which every verifier still accepts, so
  packets signed before stay valid. **What stays legacy in this release, on a new install too:** the namespace labels
  `clearance.hangar.io/protected`, `/environment` and `/protected-by`, the Application annotations `/protect` and `/switched`,
  and the grant-expiry webhook's name. They move in a later release, before 1.0. See
  [upgrade.md](docs/upgrade.md#0750-name-the-product-domain-on-every-install) and
  [product-domain.md](docs/product-domain.md).
