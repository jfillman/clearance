- `clearance conformance` loads signed kind packs (beta), so a gate of a pack kind can be tested from a shell. The
  gate and deployment roles read the core's own `CLEARANCE_KIND_PACKS`, `CLEARANCE_KIND_SIGNERS`,
  `CLEARANCE_KIND_TRUSTED_ROOT` and, for `source:` entries, `CLEARANCE_BUNDLE_SOURCES` and
  `CLEARANCE_BUNDLE_SOURCE_WAIT`. No new flag or variable, and the signature check is the core's
  ([provider-protocol.md](docs/provider-protocol.md#gate-sdk-4)).
