# An evidence packet made and signed by v0.74.0

`packet/` is an evidence packet as the v0.74.0 release wrote it. `cmd/clearance/verify_previous_release_test.go`
runs `clearance verify` on it with the current code and requires a full pass (SEP-5: "`clearance verify` on a
checked-in packet signed by the previous release passes"). Do not edit anything under `packet/`: `MANIFEST.json`
names every file, and the test is only worth something while the bytes are the ones v0.74.0 wrote.

## What is in it

Every name, id and value is synthetic (`fixture-*`, `example/*`, `*.example.test`). No account id, host name, path or
real key.

- 12 chain records (2026-12-18, a window of about a minute): a runtime decision and its outcome, two gate changes
  (`ch-761725f60b12d972`, `ch-7aa5f59e8dca4481`) registered, cleared by policy at tier 0 and reported applied, the
  core's `deploy.attestation` for each, and an observer's `observation.health` for the scope `fixture-cluster` before
  and after.
- `ledger/checkpoint.txt`: the ledger checkpoint over all 12 records, signed by the log `sep5-fixture-log` and
  countersigned by the witness `sep5-fixture-witness` (the v0.74.0 `clearance-witness` image).
- `evidence/proofs.json`: an inclusion proof for each record.
- `attestations/`: the two change attestations, signed by the core's static-key backend. Their predicate type is the
  legacy one (`product.LegacyPredicateType`), what v0.74.0 signs with when no product domain is named.
- `oscal/`: the OSCAL component definition, signed (`--signing-key`).

`trust/` holds the **public** halves only, as a verifier would be given them: the log's vkey, the witness policy and
the attestation key. The private keys were generated for this one run, used, and discarded; none is checked in. The
witness policy names `https://witness.example.test`: the run's witness had a local address, and a policy's URL plays
no part in verification.

## How it was made

1. `SHA256SUMS` and `clearance-v0.74.0-images.json` downloaded from the v0.74.0 GitHub release; the sha256 of the
   images file matched its line in `SHA256SUMS` (`6b89bba0714a99b1db98f226418f2ccb7bca1102788591a7b84ec816591450b0`).
2. The two images it names pulled by digest (linux/arm64):
   `ghcr.io/jfillman/clearance@sha256:2e3bab12235bbcc54541991721dcc8722d5c8c744ad645bcaf0715e25dd0109f` and
   `ghcr.io/jfillman/clearance-witness@sha256:b34c7ee14f542ba45f0d7696c2daf6989a6aa9a962adc4fe0554dbcecf6caa4e`.
   `clearance version` printed `v0.74.0`.
3. Keys, all throwaway: `clearance ledger keygen --name sep5-fixture-log` and
   `clearance ledger keygen --name sep5-fixture-witness --witness` (v0.74.0), and two ECDSA P-256 keys from
   `openssl ecparam -name prime256v1 -genkey` (the attestation key and the OSCAL signing key).
4. Containers on one local network: Postgres 17, the v0.74.0 witness, and the v0.74.0 core (`clearance core`) with
   `CLEARANCE_DSN`, `CLEARANCE_ATTEST_KEY_FILE`, `CLEARANCE_LEDGER_DIR`, `CLEARANCE_LEDGER_KEY_FILE`,
   `CLEARANCE_LEDGER_WITNESS_POLICY_FILE`, `CLEARANCE_LEDGER_CHECKPOINT_INTERVAL=2s`, no product domain, and two
   providers: `fixture-deploy` (principal `clearance-test/fake-provider`) and `fixture-observer` (principal
   `clearance-test/fake-observer`, kinds `observation`, `observation.health`). There was no cluster: callers were
   authenticated by TokenReview against a stand-in API server that answered TokenReview and nothing else.
5. A script posted, as those principals: one `observation.health`, an evaluation (`POST /access/v1/evaluation`) and
   its outcome, two changes (`POST /v1/clearances`) each followed by a `deploy.outcome` (`POST /v1/records`) with the
   cleared tree digest, and a second `observation.health`. The core signed an attestation for each applied outcome,
   and the witness countersigned a checkpoint at 12 records.
6. `clearance packet --dsn ... --out packet --from 2026-12-18T03:39:52Z --to 2026-12-18T03:41:00Z
   --ledger-log-keys log-vkeys.txt --ledger-witness-policy witness-policy.txt --signing-key oscal-key.pem`, run from the
   same v0.74.0 image (the policy given here is the one in `trust/`).
7. The whole directory was read before it was checked in for anything that is not synthetic.

To make another one for a later release, repeat these steps with that release's images and a new directory beside
this one.
