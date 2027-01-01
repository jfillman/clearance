- `clearance keys revoke` no longer names a command that does not exist. For each verification statement that the revoked key signed it now
  says which two requests to send: `POST /v1/statements/{id}/revoke`, then `POST /v1/statements` with `reissue`.
