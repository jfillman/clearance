---
summary: "A kind pack is signed as a DSSE in-toto Statement v1 with predicate type https://clearancehq.dev/kind-pack/v1 whose one subject is the pack file's sha256; stock cosign can sign one."
brief: >-
  The core loads third-party subject kinds from packs, so it needs one signing format that it verifies and that
  authors can produce with tools they already have. A pack's Sigstore bundle sits beside it as
  <pack>.sigstore.json and holds a DSSE envelope of an in-toto Statement v1 with predicate type
  https://clearancehq.dev/kind-pack/v1, exactly one subject naming the pack file's lowercase sha256, and an object
  predicate. internal/attest VerifyArtifact checks it with the same envelope and keyless code as change
  attestations. A static-key signature may carry no key id, as cosign writes it. A keyless signer needs a
  configured trusted root, because no public Sigstore root is embedded. CI signs a test pack with a pinned stock
  cosign release and loads it.
audience: [author]
depth: 3
component: overview
---

# 0012. Kind packs are signed in-toto statements

## Status

Accepted

## Date

2026-12-20

## Context

SDK-2 lets the core load subject kinds that a third party writes: schemas and CEL rules that decide a change's tier.
A pack that the core loads changes how changes are tiered. It must therefore be signed by a signer the deployment
lists, and the signature must be checked before any byte of the pack is read. Clearance already verifies Sigstore
bundles of DSSE-wrapped in-toto statements for change attestations (`internal/attest`). Pack authors sign with stock
Sigstore tools, so the format must be one that `cosign` produces without a plugin.

The alternatives were these:
- A bare signature over the file (`cosign sign-blob`). It carries no statement of what the file is, so the same
  signature could pass a file off as another kind of artifact.
- A detached JWS. It is a second format to verify and is not Sigstore-native.
- A statement whose predicate carries the pack itself. That doubles the bytes and makes the predicate, rather than
  the file the core reads, the thing that is signed.

## Decision

- A pack's bundle is `<pack file>.sigstore.json`, beside the file or at the same location with that suffix for a
  `source:` entry. The bundle is a Sigstore bundle (or a bare DSSE envelope) of payload type
  `application/vnd.in-toto+json`.
- The payload is an in-toto Statement v1 (`_type` `https://in-toto.io/Statement/v1`) with predicate type
  `https://clearancehq.dev/kind-pack/v1` (`kinds.PackPredicateType`). It has **exactly one subject**, whose `sha256`
  is the pack file's digest in 64 lowercase hex characters, compared exactly. Its predicate is a JSON object, and the
  core does not read it.
- `internal/attest/artifact.go` `VerifyArtifact` checks the bundle. It uses the envelope, signature and keyless checks
  that `Verify` applies to change attestations. `internal/kinds/pack.go` `Trust.Verify` tries each listed signer:
  - A static key verifies only a signature by that key. A signature with no key id, as cosign writes it, is checked
    against the one key of that signer (`VerifyOptions.KeyIDOptional`).
  - A keyless signer matches the certificate identity and issuer exactly. It needs `CLEARANCE_KIND_TRUSTED_ROOT`,
    because no public Sigstore trusted root is embedded.
- Authors sign with stock cosign, using the commands in
  [change-description.md](../change-description.md#signing-a-pack). `internal/kinds` `TestAPackSignedWithStockCosignLoads`
  runs those commands in CI. The `go` job installs the cosign release that `tools/install-cosign.sh` pins, and that
  test's PASS line is required.

## Consequences

- One verifier serves change attestations and packs, so a fix to envelope or keyless checking covers both.
- Because the statement names its predicate type, a bundle made for another artifact type never loads as a pack.
  Because it names exactly one subject, one signature never covers two files.
- The statement is the author's to write. Cosign's `--predicate`/`--type` path writes a Statement v0.1, which the core
  refuses, so authors pass `--statement`. A cosign release that changes that flag, or what it writes, fails the pinned
  CI test before anyone relies on it.
- Keyless signing needs a trusted-root file until a later card embeds the public Sigstore root. A bundle whose
  transparency-log entry uses a format the verifier does not parse is refused; the documented command signs without
  one.
- A later format is a new predicate type, accepted beside this one. This one is never redefined.
