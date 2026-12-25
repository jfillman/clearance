- The Argo CD plugin, its wait Job and the agent can be given the core's public signing key (Beta, off by default;
  [docs/gate/trust-model.md](docs/gate/trust-model.md)): `CLEARANCE_TRUSTED_KEY_FILE` or
  `CLEARANCE_TRUSTED_KEY_THUMBPRINTS` on the plugin, `trustedKeys` in the agent chart. With a key, the plugin writes and
  remembers manifests only for a change whose clearance token that key signed for the rendered tree, app, environment, cluster and
  repository, the wait Job ends only on such a token, and the agent writes grants only from a feed the key signed. A registration's
  answer now carries the token of a cleared change (`token`, as `GET /v1/clearances/{id}` serves it; `RegisterChangeWithToken` in the Go
  client). A cleared change that is past its 7 days has no token, and the answer then has a signed statement that its tree may
  still be rendered (`render`), which only the plugin takes. `CLEARANCE_REQUIRE_TOKEN` and `CLEARANCE_TOKEN_ISSUER` are new on the plugin, and `clearance-cmp doctor` checks the
  key. The agent can serve metrics of its own (`metricsListen` in its chart, off by default): how many keys it
  trusts, and how many feeds it refused because no trusted key signed them. Upgrade order: [docs/upgrade.md](docs/upgrade.md).
