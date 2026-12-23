- **Client-certificate authentication on the core's https listener (beta, new public surface).** With
  `CLEARANCE_CLIENT_CA_FILE` (chart `tls.clientCAConfigMap`, a ConfigMap holding `ca.pem`; needs `CLEARANCE_TLS_LISTEN` /
  `tls.enabled`) the listener asks for a client certificate and verifies it against that bundle only. A verified certificate's
  single URI SAN (`scheme://authority/...`) is the caller's principal, matched against provider `principals` and recorded as the
  record's `caller.principal`. A certificate from another CA, expired or not for client authentication fails the handshake; one
  with no URI SAN, two, or a URI of another shape is refused 401; none falls back to a bearer token. A caller with no certificate
  authenticates by bearer token as before. An unreadable or empty CA file stops the start. Unset, nothing changes.
