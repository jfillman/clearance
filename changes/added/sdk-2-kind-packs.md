- Beta: kind packs. The core loads third-party subject kinds from signed packs (`CLEARANCE_KIND_PACKS`,
  `CLEARANCE_KIND_SIGNERS`, `CLEARANCE_KIND_TRUSTED_ROOT`; chart `gate.kindPacks`, `gate.kindSigners`,
  `gate.kindTrustedRoot`): a pack that is unsigned, signed by an unlisted signer, claims a reserved name or collides
  fails the start, and packs reload like policy bundles. `POST /v1/clearances` takes a change `description` of a loaded
  kind and tiers it by the kind's rules (a rule that errors at run time gives tier 3); `clearance.yaml` takes
  `tiers.2.items` and `tiers.3.items`, which only raise; `CLEARANCE_PROTECTED_ENVIRONMENTS` entries may name a kind
  (`<kind glob>:<cluster glob>/<env glob>`); every `deploy.*` record about a change carries `kind`
  `{name, pack_version, pack_digest}` (evidence revision 10), and the Go client's `Change` gains `kind`, `description` and `firing`. Nothing changes for an install that sets none of the new
  settings.
