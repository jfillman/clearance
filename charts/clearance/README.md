# clearance

The core, api, web UI, Slack service, GRC service and hosted verify page. `values.yaml` documents every value; `docs/install/settings.md` says which matter, and when; `docs/install.md` is the install guide.

## Required: the product domain

The chart refuses to render until `productDomain` is set; there is no default (`docs/product-domain.md`). A new install:

```yaml
productDomain: clearancehq.dev
```

An existing install names the legacy domain instead and keeps its names; `docs/upgrade.md` (0.75.0) gives the line,
which the render's error points to. Set the same value on the agent and observe-k8s charts.

## Sync receiver: witness keys

`sync.receive.witness.keys` is a list of witness cosignature verifier keys (public, one per line, as `clearance ledger keygen --witness`
prints them); `sync.receive.witness.min` (default 1) is how many distinct witnesses must have cosigned. With keys the core refuses a
mirrored checkpoint whose cosignatures do not satisfy them (`409 witness-unverified`) and re-verifies the ones already stored when a
stream is read; empty, nothing is checked and the render is unchanged. A change restarts the core. See `docs/sync.md`.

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

### Exposure

Each of core, api, web and slack can be exposed by any mix of a Gateway API `HTTPRoute` (`httpRoutes.<component>`), an OpenShift
`Route` (`openshiftRoutes.<component>`) and a Kubernetes `Ingress` (`ingress.<component>`). All are off by default, and `parentRefs` is
required only when the HTTPRoute is on.

```yaml
openshiftRoutes:
  core:
    enabled: true
    host: clearance.apps.example.test   # optional: the platform assigns one when empty
    tls:
      termination: edge                 # or reencrypt (core and api, with tls.enabled)
      insecureEdgeTerminationPolicy: Redirect
```

Edge termination sends plain http to the pod, so `tls.plainHttp` stays true; `reencrypt` sends https to the pod's `tls.port` and
takes `tls.destinationCACertificate` for the CA that signed it. A core or an API that takes only https (`tls.plainHttp: false`)
therefore needs `reencrypt`; the chart refuses `edge` there:

```yaml
tls: {enabled: true, plainHttp: false}
openshiftRoutes:
  core:
    enabled: true
    tls:
      termination: reencrypt
      destinationCACertificate: |       # ca.crt of the Secret <fullname>-core-tls
        -----BEGIN CERTIFICATE-----
        ...
```

The web UI and Slack serve plain http only, so their Routes are always `edge`. They, an `Ingress` and an `HTTPRoute` of these two
also work with `tls.plainHttp: false`; an `Ingress` or an `HTTPRoute` of the core or the API does not. With `networkPolicy.enabled`, allow the router in
`networkPolicy.<component>.from` (on OpenShift, a namespaceSelector on `network.openshift.io/policy-group: ingress`).

The verify page has the same three choices: `verifyPage.httpRoute.enabled` (default true), `verifyPage.openshiftRoute` and
`verifyPage.ingress`. A host is required for the Route and the Ingress, and only `/s/` reaches the pod.
