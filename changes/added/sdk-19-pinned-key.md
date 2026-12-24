- Gates can pin the core's token signing key and require a verified clearance token (Beta, off by default;
  [docs/gate/trust-model.md](docs/gate/trust-model.md)). `clearance hold`, `clearance release` and `clearance register`
  take `--trusted-key-file` (a PEM public key or JWKS file), `--trusted-key-thumbprint` (RFC 7638, repeatable) and
  `--require-token`, or `CLEARANCE_TRUSTED_KEY_FILE`, `CLEARANCE_TRUSTED_KEY_THUMBPRINTS` (comma separated) and
  `CLEARANCE_REQUIRE_TOKEN`; the `terraform` and `register` actions take `trusted-key-file`, `trusted-key-thumbprint`
  and `require-token`. With a pin, a token verifies only against a pinned key (a key the core serves counts only when
  its recomputed thumbprint is pinned) and a change without a token is refused, so a substituted core cannot clear a
  change the real core never cleared; `--require-token` alone refuses a change whose token is missing or does not verify
  (exit 1). A `--require-token=false` given beside a pin has no effect, and the command says so. `release` now verifies
  the token against the plan file's digest when either option is set. With neither, the gates behave as before and print
  one line on stderr saying the token is not pinned or required. `sdk/gate` (Beta API change): `Config.TrustedKeys`,
  `TrustedThumbprints` and `RequireToken`, `LoadTrustedKeys`, `Runner.Pinned`, `Runner.RequireToken`, `ErrUnpinnedKey`
  and `ErrNoToken`; `VerifyFeed` follows the pin too, and `VerifyToken` checks tokens of kinds loaded from a pack (bound
  to their root as `tree_root`) instead of refusing them. With a pin or `RequireToken`, `Run` holds every tier while the
  core is unreachable, tiers 0 and 1 included, unless the gate already holds a valid signed token for that exact change,
  and `New` refuses a `Config.Outage` of `allow-and-record`: the tier is the core's unsigned word.
