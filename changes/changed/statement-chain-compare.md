- `POST /v1/statements` makes the packet from the core's own chain and compares the two before it signs. A difference is a `422` that
  names the part. On a long chain the first answer can be `503` with `Retry-After`: repeat the same request until it is answered
  ([the comparison at issue](docs/verify.md#comparison-at-issue)).
