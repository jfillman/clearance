- A successful `GET /readyz` reports `tokenSigning: {enabled, keyId}`: whether the core signs clearance tokens and the RFC 7638
  thumbprint of the active key, the `kid` `GET /v1/keys` serves for it (`enabled: false`, no `keyId`, when the core has no
  key; readiness is unchanged). New `clearance keys thumbprint` (`--key-file` or `--url`, `--out` for the public key as
  PEM) prints the thumbprint to pin and reports a JWKS `kid` that is not its key's thumbprint as a mismatch (exit 1).
  Beta; see [Getting the pin](docs/core/tokens.md#getting-the-pin).
