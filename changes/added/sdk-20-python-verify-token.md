- Python client: `CoreClient.verify_token(change_id, token, expect=...)` verifies a clearance token (DSSE signature, ES256
  P-256; issuer, expiry, change id, the served nonce, and the subject's root, as `sdk/gate` does), with the options
  `trusted_key_file`, `trusted_thumbprints` and `require_token`. When a pin is configured, keys from `keys()` are used only
  when their recomputed RFC 7638 thumbprint is pinned. It needs `cryptography`, the optional extra `clearance-core-client[verify]`; the base
  install stays dependency-free, and a client with no pin and no `require_token` behaves as before (beta, off by
  default). Shared vectors for Go and Python: `schemas/vectors/token-v1.json`.
