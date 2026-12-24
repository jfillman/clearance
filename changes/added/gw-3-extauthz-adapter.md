- **The Envoy ext_authz adapter, `clearance-extauthz` (beta, new public surface).** A gateway that speaks
  `envoy.service.auth.v3.Authorization/Check` can ask Clearance through a new image of its own, built from its own Go
  module (`extauthz/`) so the core takes no Envoy or gRPC dependency. It maps the `CheckRequest` (an MCP `tools/call`
  body, or a call to a model API) to the foreign profile, answers `OK` with a `clearance-record` header carrying the
  `decision_id`, or `PERMISSION_DENIED` with the rule and the hint in the body, and denies on every error, timeout or
  unreachable core. A partial body is sent as truncated, with no arguments, and a cut MCP call is always denied. The chart deploys it with `extauthz.enabled`
  (default `false`; `extauthz.subjects` is required) and registers it at the core as a foreign provider; the image is
  released as `ghcr.io/<owner>/clearance-extauthz` with the other images.
