- Beta: kind packs. The core loads third-party subject kinds from signed packs (`CLEARANCE_KIND_PACKS`,
  `CLEARANCE_KIND_SIGNERS`, `CLEARANCE_KIND_TRUSTED_ROOT`; chart `gate.kindPacks`, `gate.kindSigners`,
  `gate.kindTrustedRoot`): a pack that is unsigned, signed by an unlisted signer, claims a reserved name or collides
  fails the start, and packs reload like policy bundles (a validly signed older version of a kind in force is refused).
  The signing format (ADR 0012) is a DSSE in-toto Statement v1 of predicate type `https://clearancehq.dev/kind-pack/v1`
  naming the pack file's sha256, which stock cosign signs with `cosign attest-blob --statement`. `POST /v1/clearances` takes a change `description` of a loaded
  kind and tiers it by the kind's rules (a rule that errors at run time gives tier 3); `clearance.yaml` takes
  `tiers.2.items` and `tiers.3.items`, which only raise; `CLEARANCE_PROTECTED_ENVIRONMENTS` entries may name a kind
  (`<kind glob>:<cluster glob>/<env glob>`); every `deploy.*` record about a change carries `kind`
  `{name, pack_version, pack_digest}` (evidence revision 10), and the Go client's `Change` (and so `sdk/gate`'s) gains `kind`, `description` and `firing`; `sdk/gate`'s
  `Expect` gains `Kind`, which pins the subject kind a token is for. Nothing changes for an install that sets none of the new
  settings.
