- `oidc.caConfigMap` and `oidc.caKey` in the chart, `CLEARANCE_OIDC_CA_FILE` in the core, the api, the web UI and clearance-slack
  (beta): the CA of an identity provider behind a private CA. It is trusted for the calls to that provider only, unlike
  `SSL_CERT_FILE`, which is trust for the whole process. Not set, nothing changes. See
  [an identity provider behind a private CA](docs/tls.md#an-identity-provider-behind-a-private-ca).
