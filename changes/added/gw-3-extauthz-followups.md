- `clearance-extauthz` limits: at most 1 MiB of a body is read (longer is truncated), a gRPC message is at most 2 MiB and
  one connection has at most 16 calls at once. A renewed listener certificate is served without a restart, and a cut body
  from a gateway that gives no size (-1 or unset), or a size longer than the body, is marked truncated.
