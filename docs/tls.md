---
summary: "How to serve the core and the API over https from cert-manager certificates, and how callers verify them. Off by default."
brief: >-
  Callers send a projected service-account token as a bearer token, and over plain http anything that can watch
  pod traffic can replay it for up to an hour. The core and the API can serve https beside plain http, and
  callers can verify them. Enabling tls adds a second https listener from a certificate and key file; setting
  plainHttp to false removes the plain listener and the Service and probes use https only. Certificates are re-
  read when they change, so a cert-manager renewal needs no restart, and a bad pair keeps the last good
  certificate. The page also covers the grant-expiry webhook's certificate, the client side, a rollout order
  that interrupts no gate, and the known limits. With tls disabled the chart renders exactly what it did before.
audience: [operate]
depth: 2
component: core
---

# TLS between Clearance and its callers

<figure class="clr-diagram" markdown>
![Install shapes: the core alone, with the Argo CD plugin, and on OpenShift](visuals/install-shapes.svg)
<figcaption>The parts that call each other with a service-account token: the core, the api, the plugin and the agent. TLS protects those calls.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
The core is one writer and the api reads, both on Postgres. Providers and people call them with a projected service-account token. With the Argo CD plugin, a sidecar of the repo-server registers each change with the core, and an agent chart reads cleared grants from the api. OpenShift uses the same charts with platform-assigned IDs and a Route.
</details>
</figure>

Callers of the core and clearance-api send a projected service-account token (audience `clearance`, one hour) as a bearer
token. Over plain http anything that can watch pod traffic can replay it for up to an hour. The core and the API can serve
https beside plain http, from cert-manager certificates, and the callers can verify them. All of it is **off by default**:
with `tls.enabled` false the chart renders exactly what it did before.

## Server side

| Setting | Environment | Meaning |
|---|---|---|
| `tls.enabled` | `CLEARANCE_TLS_LISTEN` (`:8443`), `CLEARANCE_TLS_CERT_FILE`, `CLEARANCE_TLS_KEY_FILE` | a second, https listener beside the plain one. All three or none. |
| `tls.plainHttp: false` | `CLEARANCE_LISTEN=off` | no plain listener (needs the https one). The Service and the probes use https only. |

The certificate and key are read from the files again when they change (checked at most every 10 seconds, on a handshake), so a
cert-manager renewal needs no restart. A bad or half-written pair keeps the last good certificate; an unreadable pair at start stops
the start. TLS 1.2 or later.

The chart creates the certificates (`tls.certManager.enabled`, default on when TLS is on): either its own namespaced CA (a
self-signed Issuer, a CA Certificate and a CA Issuer; the install needs nothing but cert-manager) or, with
`tls.certManager.issuerRef`, an existing Issuer or ClusterIssuer such as a shared cluster CA. No Secret is made by hand. With
`tls.certManager.enabled: false`, name your own `kubernetes.io/tls` Secrets in `tls.existingSecrets`. For a release `clearance` in the namespace `clearance`,
the certificate of the core must name `clearance-core.clearance.svc` and `clearance-core-status.clearance.svc`, and the
certificate of the API must name `clearance-api.clearance.svc`. Add each other name that a caller uses.

## Client certificates

Beta (ADR 0009 decision 2). A gateway that calls the core directly, such as an AuthZEN 1.0 client, can authenticate with a
client certificate instead of a workload token. Off by default.

| Setting | Environment | Meaning |
|---|---|---|
| `tls.clientCAConfigMap` | `CLEARANCE_CLIENT_CA_FILE` (`/etc/clearance/client-ca/ca.pem`) | the name of a ConfigMap in the release namespace holding, under `ca.pem`, the PEM bundle of the CAs whose client certificates the core accepts. Needs `tls.enabled`. The core only: the API reads no client certificates. |

- The https listener asks for a certificate and verifies it against that bundle alone: not the system roots, and not the
  chart's own server CA unless you put it in the bundle (it signs servers, so you should not). The certificate must be valid
  now and allow client authentication.
- A verified certificate's single URI SAN is the caller's principal (`spiffe://<trust-domain>/...`), matched against the
  registered providers' `principals` like any other, and recorded as the `caller.principal` of the records it writes. No header
  can state it: the identity is read from the TLS connection only. A certificate with no URI SAN, with two, or whose URI is not
  `spiffe://authority/...` is refused with 401 (the last keeps a certificate from naming a `user:` or `<ns>/<sa>` principal).
- A certificate that does not verify (another CA, expired, wrong key usage) fails the TLS handshake. There is no fallback to a
  token for a certificate that was presented and refused.
- **Precedence: a bearer token wins.** When a request sends a bearer token, the token is the credential and the caller is
  who the token names, even beside a good certificate; the certificate is the credential only when no token is sent. A caller
  that sends neither is refused 401, as before.
- Only a SPIFFE ID is accepted: a URI SAN with any other scheme (`user://alice`, `gitlab://x/y`, `https://x/y`) is refused with
  401, since it could match a `principals` glob meant for another kind of caller (`user:*`, `gitlab:*`).
- A URI SAN with a query or a fragment (`spiffe://td/x?a=1`, `spiffe://td/x#y`) is refused with 401, so one principal
  cannot be written several ways.
- A CA file that is set but unreadable, or holds no certificate, stops the core at start. **Rotating the client CA needs a
  restart:** the file is read once at start, so change the ConfigMap, then restart the core (unlike the server pair, which
  is reloaded on change).
- Plain http never reads a certificate.

## The grant-expiry webhook's certificate

The agent chart's grant-expiry webhook (`charts/clearance-argocd-agent`, `grantExpiry`; [gate.md](gate/grant-expiry-webhook.md#the-grant-expiry-webhook-i-44-built))
is called by the API server over https and uses the same scheme: a cert-manager Certificate for its Service, signed by the chart's own
namespaced CA (a self-signed Issuer, a CA Certificate and a CA Issuer, so it needs nothing but cert-manager) or by
`grantExpiry.tls.certManager.issuerRef` (a shared cluster CA). cert-manager's CA injector writes the ValidatingWebhookConfiguration's
`caBundle`; no trust-manager Bundle is involved, since the API server is the only client. Without cert-manager, name a `kubernetes.io/tls`
Secret (`grantExpiry.tls.existingSecret`) and its CA (`grantExpiry.tls.caBundle`). The certificate is re-read when it changes.

## Client side

TLS says which server answered. It does not say that the core's signing key signed a clearance: for that, give the gates the
core's key ([gate/trust-model.md](gate/trust-model.md)). Use both.

Every client takes an optional CA file (`CLEARANCE_CA_FILE`, or `--ca-file`): extra roots trusted **besides** the system roots,
for a private CA. The server is always verified; there is no skip setting. A missing or empty CA file stops the client at start.

| Client | Setting |
|---|---|
| Argo CD plugin (CMP) sidecar | `CLEARANCE_URL=https://...`, `CLEARANCE_CA_FILE` |
| wait Job (PreSync) | the plugin injects it; `CLEARANCE_WAIT_CA_CONFIGMAP` on the plugin names the ConfigMap it mounts at `/etc/clearance-ca/ca.crt` |
| agent (`charts/clearance-argocd-agent`) | `apiURL`, `coreURL` as https, `tls.caConfigMap`, `waitJob.caConfigMap` |
| observe-k8s (`charts/clearance-observe-k8s`) | `coreURL` as https, `tls.caConfigMap`, `tls.caKey` (default `ca.crt`); the binary reads `CLEARANCE_CA_FILE` or `--ca-file` |
| observe-aws (`charts/clearance-observe-aws`) | `apiURL`, `coreURL` as https, `tls.caConfigMap`, `tls.caKey` (default `ca.crt`) |
| the web UI (`charts/clearance`) | `web.tls.caConfigMap`, `web.tls.caKey` (default `ca.crt`); `CLEARANCE_CA_FILE` is used only for the calls to the core and the api; the gateway keeps the system roots, and the people IdP has [a setting of its own](#an-identity-provider-behind-a-private-ca). With `tls.plainHttp: false` the web UI calls the core and the api as `https://...:<tls.port>` and the chart refuses to render unless `web.tls.caConfigMap` is set |
| clearance-slack (`charts/clearance`) | `slack.tls.caConfigMap`, `slack.tls.caKey` (default `ca.crt`); `CLEARANCE_CA_FILE` is used only for the calls to the core and the api, Slack's own endpoints keep the system roots, and the IdP has [a setting of its own](#an-identity-provider-behind-a-private-ca). With `tls.plainHttp: false` the chart's Slack deployment calls the core and the api as `https://...:<tls.port>` and the chart refuses to render unless `slack.tls.caConfigMap` is set |
| Go `client` package | `client.Options.CAFile` |

The CA must reach each client's namespace as a ConfigMap (a public certificate, never the key). With the chart's own CA that is the
`ca.crt` key of the `<release>-<core|api>-tls` Secret in the release namespace: copy the certificate (not the key) to a ConfigMap,
or let trust-manager publish it. With a shared cluster CA, trust-manager's `Bundle` is the cleaner way (one source, a ConfigMap in
every namespace that asks for it); a Bundle can read its source only from the trust namespace.

### An identity provider behind a private CA

The CA of the people's identity provider has a setting of its own (new in 0.81.0). Put the CA certificate into a ConfigMap in the
chart's namespace and name it:

```yaml
oidc:
  caConfigMap: idp-ca   # the CA certificate, in PEM
  caKey: ca.crt         # its key in the ConfigMap; this is the default
```

The chart mounts it in each component that calls the provider, and sets `CLEARANCE_OIDC_CA_FILE`:

| Component | What it asks the provider for |
|---|---|
| `core`, `api` | the keys (`oidc.jwksURL`) |
| `web` | the discovery document, the token endpoint and the keys |
| `slack` | the same three, for the link pages |

The CA is trusted **besides** the system roots, and **for the calls to the provider only**. It does not vouch for the core, the api, Slack or
GitHub, and `CLEARANCE_CA_FILE`, the CA of the core and the api, does not vouch for the provider. Each component reads the file when it
starts: after a change of the CA, restart them. A file that is missing or holds no certificate stops the start with an error that names the
setting.

Up to 0.80.x the way was `SSL_CERT_FILE` with a mounted file. It still works. It is trust for the whole process, so the provider's CA can
then also vouch for every other server that the component checks against the system roots. Use the setting above in its place.

## Rollout order (no gate is interrupted)

1. Turn TLS on beside plain http (`tls.enabled: true`). The core restarts once (Recreate). Plain callers are untouched.
2. Distribute the CA ConfigMap to the clients' namespaces.
3. Move clients one at a time: the agent, the plugin sidecar, then the wait Job's pin and the admission policy's matching optional
   volume. Each moves its URL to `https://...:8443` and gains its CA.
4. Move every other client to https first. Then, in one final update, set `tls.plainHttp: false`. Not supported yet while
   clearance-grc or clearance-otel (`otelExport.enabled`) is enabled, or while the core or the api has an HTTPRoute, an Ingress or an
   `edge` Route: each of them uses the plain port, and the chart refuses it. The web UI and clearance-slack may have any of the three:
   they serve plain http whatever `tls.plainHttp` says. The hop from the router or the gateway to these two therefore stays plain http
   inside the cluster; admit only the router there (`networkPolicy.web.from`, `networkPolicy.slack.from`).
   clearance-slack and the web UI are supported but stay on plain http while `tls.plainHttp` is true; in that same final update, set
   `web.tls.caConfigMap` and `slack.tls.caConfigMap` to a ConfigMap holding the CA that signed the core's and the api's certificates (the `ca.crt` of the
   `<fullname>-core-tls` Secret, or of your `tls.existingSecrets`), and the chart moves each to https URLs (and its NetworkPolicy
   egress to `tls.port`). `<fullname>` is the chart's full name: for release `demo` it is `demo-clearance`, so the Secret is
   `demo-clearance-core-tls`; a `fullnameOverride` changes it. Find it with `kubectl get secret -n <ns> | grep core-tls`.

Rollback: set `tls.plainHttp: true` (and the clients' URLs back to http); then `tls.enabled: false`.

## Known limits

- The admission policy's wait-Job exemption (`providers/argocd/crd/admission.yaml`) admits the optional CA volume and mount
  exactly as the plugin builds it: a second volume `clearance-ca`, a ConfigMap volume of the pinned ConfigMap with the one item
  `ca.crt`, mounted read-only at `/etc/clearance-ca`, after the token's. The installer renders the pinned name
  (`ca-bundle.invalid` in the file) from the same value it gives the plugin's `CLEARANCE_WAIT_CA_CONFIGMAP`, and renders the policy
  first: a Job with the CA volume is refused by a policy without it. The agent's validator knows the same shape (`WaitPin.CAConfigMap`).
- Moving the wait Job's URL (`http://...:8080` to `https://...:8443`) changes the URL the policy pins. For one release the policy may
  also admit the previous URL (`clearance-core-previous.invalid` in the file), so a wait Job or
  cached manifest made before the change is not refused where the binding denies. The agent's exception scan accepts the previous URL too when `waitJob.previousURL` is set
  (`--wait-previous-url`), so a held wait Job still on it is not reported as out-of-band, provided its other pinned fields match too:
  a Job made before the move has no CA volume, so while `waitJob.caConfigMap` is set the scan still reports it. With the value
  empty the scan pins one URL only. The scan has no expiry of its own: clear `waitJob.previousURL` after one release, once no
  wait Job on the old URL remains, or the old URL stays accepted.
- clearance-grc still calls the core and the API over plain http.
