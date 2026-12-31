- A verifier skips a kind of key it does not know in a key set (`GET /v1/keys`, or a key file that is a JWKS), as RFC 7517 asks,
  instead of refusing the whole set: the Go gates and `sdk/gate`, the Argo CD plugin, its wait Job and agent, `clearance attest
  verify`, `clearance verify` and the Python client's `verify_token`. No other kind of key is accepted: a token still needs an
  ES256 signature by a P-256 key, and one bad key of that kind still refuses the set. A key file's skipped key is named on stderr,
  and a refusal names the kinds when a set held no other. `clearance keys thumbprint --url` prints `not checked: <kty>` for one.
  Verifiers of earlier releases go on refusing such a set. What the core serves does not change.
