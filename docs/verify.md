---
summary: "How clearance verify, or the standalone clearance-verify binary, checks an evidence packet on a machine that cannot reach Clearance."
brief: >-
  clearance verify checks an evidence packet on a machine with no route to Clearance, its database or the
  recorder. It also ships as clearance-verify, a small binary an auditor can install alone. A packet carries its
  own copy of the log keys and witness policy, which prove nothing by themselves, so the verifier takes the
  trust inputs from you (log keys, witness policy, attestation trust root, attestation key, recipient keys,
  signer identity and issuer) and marks any check that fell back to the packet's own copy as SELF-VOUCHED. The
  page lists what it checks, acceptance receipts, samples, statements, and the NOT CHECKPOINTED outcome. Exit
  code 0 means every check passed, 1 means something failed and the report names it, and 2 means nothing failed
  but something could not be established; never read 2 as a pass. It also says what verification cannot prove.
audience: [audit]
depth: 3
component: trust
ids: [C-4]
---

# Verifying a packet offline

`clearance verify <packet-dir>` checks an [evidence packet](packet.md) on a machine that cannot reach Clearance, its
database or the recorder. It also ships as its own small binary, `clearance-verify`, so an auditor can install it
without the rest of Clearance:

```sh
go install github.com/jfillman/clearance/cmd/clearance-verify@latest
clearance-verify ./packet-2026-10 \
  --log-keys log-vkeys.txt --witness-policy witness-policy.txt \
  --trust-root trusted-root.json --identity clearance-recorder@hangar-prod --issuer https://oidc.example
```

Status: **Built** (C-4). Exit code **0** every check passed; **1** something failed (the report names it); **2** nothing
failed but something could not be established. A caller must not read 2 as a pass.

## Trust inputs: who vouches for the keys

A packet carries its own copy of the log's keys and witness policy so it can be read without asking anyone. A packet
that vouches for its own keys proves nothing: whoever forged the records could have written the keys beside them.
So the verifier takes the trust inputs from **you**, and says in the output which it used:

| Input | Flag | When you do not give it |
| --- | --- | --- |
| The log's public keys (signed-note vkeys, one per line, the key in use first, retired keys after) | `--log-keys` | The packet's `ledger/log-keys.txt` is used, and the checks that rest on it print **SELF-VOUCHED** with "TAKEN FROM THE PACKET ITSELF" |
| The witness policy | `--witness-policy` | The packet's `ledger/witness-policy.txt`, reported the same way |
| The attestation trust root: a Sigstore TrustedRoot JSON (`clearance trust-root build`), or Fulcio certificates (PEM) with `--rekor-key` | `--trust-root` | Keyless attestations are **NOT CHECKED** |
| A static-key attestation's public key (PEM or JWKS) | `--attest-key` | Static-key attestations are **NOT CHECKED** |
| Each assurance recipient's public keys (PEM or JWKS), as that recipient gave them to you | `--recipient-keys <recipient>=<file>` (repeatable) | Each acceptance receipt's own copy of its key is used and the check prints **SELF-VOUCHED** |
| Who must have signed a keyless attestation | `--identity` with `--issuer` | The signer is read from each attestation's own certificate and labelled "not pinned": the signature and chain verify, but who signed is the attestation's own claim |

The top of the report lists each input and where it came from. Only a checkpoint authenticated by log keys you
supplied is written to the note of checkpoints seen (below).

## What it checks

1. **Manifest.** Every file `MANIFEST.json` names exists with that SHA-256, and no file is in the directory that the
   manifest does not name. The manifest is not signed: it catches a changed file, not a changed file with a rewritten
   manifest. The next checks are what bind the content.
2. **Records.** Each line of `evidence/records.jsonl` is re-hashed from its original (drop `hash`, canonicalize,
   SHA-256). A line whose content does not hash to the hash it states is named ("line 12 (seq 11): ALTERED"). Where
   two carried seqs are adjacent, the later record's `prev_hash` must be the earlier one's recomputed hash, so a record
   altered together with its own hash is named by the link after it. Seqs must be strictly ascending; the last record
   of the chain must hash to the head the packet states. A packet carries every record from the first of its window to
   the last, so a seq missing between those two is named and fails ("seq 11 is not in the packet").
3. **The checkpoint.** `ledger/checkpoint.txt` must carry a signature by one of the log keys (a key list that lacks a
   retired key fails here, which is why `--log-keys` takes the retired keys after the one in use: **key rotation leaves
   old entries verifiable**), and its witness countersignatures must satisfy the witness policy. A checkpoint signed by
   the log alone is exactly what a truncated or re-signed log looks like (the log's own key can sign any tree; only a
   witness that has seen the real one refuses), so it fails with "WITNESS POLICY NOT SATISFIED". The two are
   looked for apart, and by key: a witness's signature never counts as the log's, whatever name its key has, nor the
   log's as a witness's. The packet's own description of its checkpoint (origin, size, root) must agree with the file,
   and the checkpoint cannot cover more records than the packet says the chain had.
4. **Inclusion proofs.** Every carried record under the checkpoint must have an RFC 6962 audit path in
   `evidence/proofs.json` that proves its recomputed hash into the checkpoint's root. A record that was changed after
   it was logged is named; a record under the checkpoint with no proof is a failure, not a skip. Records after the
   checkpoint are `recorded-not-checkpointed`: chained, not seen by a witness, and counted as such.
5. **Counted figures.** The figures in `packet.json` are recounted from the carried records: the header's carried,
   in-window and first/last seq counts; the coverage statement's total, its counts by coverage state and by assurance
   state, and their cross; the verification section's counts under and after the checkpoint, proofs and attestations. A
   figure that no longer recomputes is named with the value the packet says and the value the records give. A state that a
   record has and the packet does not list is a failure. A packet made before a state was added does not list it: when no
   record has it, that is no failure by itself, and the report names the state. The tables and sentences of the packet (changes, assertions, exceptions) are not
   recomputed; they present the records the earlier checks bind. (The packet header records `scopes_named`, so an observed record with no scope is recounted as the builder counted it: in when no scopes were named, out when some were.)
   **Coverage statements.** Each observed scope's statement is rebuilt from the carried records with the function the
   packet and `GET /v1/coverage` use (`observe.Build`), at the clock the packet was made at, and the packet's feed state,
   `clean`, cleared and seen counts, the seconds that could not be seen and the source-integrity counts must match. A
   scope the packet calls healthy and clean over a window whose health records show the collector stopped does not pass,
   even when the file was edited and the manifest made to match. The scopes with a statement must be those the header
   lists, each scope the carried records observe must be one of them, and `window_verified` is worked out again. A packet
   that was asked for named scopes (`--scope`) may leave others out: the report then says so and names the ones its
   records also observe.
6. **Attestations.** For each change attestation in `attestations/`: the DSSE signature; the Fulcio chain and the Rekor
   signed entry timestamp under your trust root, using the material in the bundle (nothing is fetched, so a
   pre-cutover Rekor entry that the current key could re-sign is checked as it was); the Rekor **inclusion proof** the
   bundle carries, from the entry to the root it states and, when the bundle carries Rekor's checkpoint, that
   checkpoint's size and root agree (the signature on Rekor's checkpoint is not checked; the signed entry timestamp is
   what binds the entry to Rekor's key); that the statement is about the change the packet says (a valid attestation
   of another change is refused); that the statement names the commit and the tree or plan digest the packet records
   for that change (`changes[].subject.git_commit`, and `changes[].subject.sha256` for a `manifest-tree` or
   `terraform-plan` change; a statement that names another commit or tree **FAILS**, and a digest the packet does not
   record, as in older packets, is not compared and says so in a note, never a pass); and that the bundle is the
   envelope the packet and the chain's `deploy.attestation` record name.
7. **Checkpoints seen.** The weak-witness behaviour. A local note (`--seen-file`, default
   `<user config dir>/clearance/verify-seen.json`, `--no-seen` to turn it off) keeps the checkpoints this verifier has
   accepted. A later packet whose checkpoint has the same size as one in the note and a different root is a **FORK**:
   one of the two trees is not the log's. A smaller or larger checkpoint is reported as such but cannot be called
   inconsistent, because the packet carries no consistency proof (a witness's cosignature is what attests that).

## Acceptance receipts

When the packet's Acceptances section carries receipts ([assurance.md](assurance.md)), one more check runs for all of them:
the section's printed fields are the signed payload's own (a table saying "accepted" over a receipt that says "rejected" fails
even when the manifest was rewritten to match); the DSSE signature holds under the recipient's key (yours from
`--recipient-keys name=file` for the recipient the receipt names, else the receipt's carried copy, **SELF-VOUCHED**; a key supplied for another recipient never vouches); the receipt hashes to the digest the section states;
when the chain record the core wrote for it is among the carried records it is the right one (so the packet's hash checks and
inclusion proofs bind it; when it is not carried the check is **NOT CHECKED**, signature only); and the checkpoint the receipted packet stood on is consistent with this packet's (same log, never
later, the same root at the same size: a different root is a **FORK**). It cannot check that the receipted packet's id is the digest
of its manifest (that packet is not here): whoever holds it can.

**Revoked recipient keys.** When the section carries `key_revocations` ([assurance.md](assurance.md#a-recipients-key)), a receipt signed with a revoked key
**fails** if it was signed at or after the revocation's `as_of` time (or recorded after the revocation record), and is reported valid as signed, with the revocation
printed, if it was signed before. The time is read from the packet and its carried `assurance.key.revoke` record, never from a live call. A revocation recorded after the packet was cut is not in it:
cut a new packet to see it.

## Samples

`clearance verify --sample sample.json [--packet dir]` checks a sample of a packet's cleared changes ([sampling.md](sampling.md))
the same way: every record's hash, every inclusion proof under the checkpoint, the checkpoint's signatures and the witness policy,
the population's digest, that the selection is the one the rule draws from the population and seed, and, with `--packet`, that the
sample is of that packet. A missing proof, a missing or extra record, or a record outside the population **fails**; without the
log keys, the packet or the core's own `packet.sample` record (`--sample-record`) the result is SELF-VOUCHED or NOT CHECKED (exit 2), never a pass.
A sampled record that was one approval of a change that still waited after it, and so not the change's clearance, gets a note that
names the change. The note does not change the check's status or the exit code.

## Statements

`clearance verify --statement statement.json` checks a [verification statement](statement.md) (P-3) the same way: the seven checks (signed by the
issuer's identity; the signature; every cited record under a checkpoint; a witness the issuer does not run; the counts recompute; exceptions
and health present and matching; not superseded or revoked), each reported on its own line, exit 0 only when every one was run and passed against
trust inputs you supplied. `--statement-keys` and `--statement-issuer` (the issuer's statement keys, `GET /v1/statement-keys` or `/s/<id>/keys.json`, and its name), `--log-keys` and `--witness-policy`,
`--independent-witness` (a witness you know the issuer does not run: `<name>=<its key from the witness policy>`; a bare name is refused), `--packet` (the packet the subscriber opened to you) and `--status` (the
signed status, fetched now, at most an hour old by default) are its trust inputs; each one missing leaves its check NOT CHECKED, SELF-VOUCHED or NOT INDEPENDENTLY WITNESSED
(exit 2), never a pass. A revoked or superseded statement fails (exit 1).

## No checkpoint: "NOT CHECKPOINTED"

A packet from a deployment whose ledger is off, or has not yet published a witnessed checkpoint, has no checkpoint,
proofs or countersignatures. The verifier reports that as **NOT CHECKPOINTED**, with the words that it is not a pass of
the witness check, exits 2, and still checks the records, the chain links, the figures and the attestations. A packet
that says it has a checkpoint but whose checkpoint file is missing is a **failure** (a checkpoint removed to make a
packet look unwitnessed), not a NOT CHECKPOINTED.

A [packet of a mirrored stream](packet.md#a-packet-of-a-mirrored-stream) is checked the same way, with the sender's
log keys (`--log-keys`). The report says the packet is of a mirrored stream, and fails a checkpoint of another log
than the one the packet names. The stream label is not signed: checking the checkpoint with keys you got from the
sender is what proves whose records it covers. Carried records after the last checkpoint have no signature of the
sender's in the packet, so the verifier exits 2, as `verify --stream` does for records that are only received. A
partial attestation is not carried and does not count. A packet of an install's own chain is not judged this way: such
records are a finding there, and the exit code can still be 0. So exit 2 for them depends on the label. If someone who
handled the packet removed it, the packet is judged as an install's own chain. When you receive a packet, read the
findings for records after the checkpoint, and do not rely on the exit code alone.
With no checkpoint the report says none of the sender's log is held, and exits 2.

## Offline, and installable alone

The verifier opens only the packet directory, the key files you name and the seen-checkpoints note. The
verifier's own code imports neither `net` nor `net/http` (a test reads its sources), and it fetches nothing: not Rekor,
not Fulcio, not the recorder. (`internal/attest`, which it reuses for the signature checks, also holds the Rekor and
Fulcio clients that signing uses; the verifier never calls them.) Two more tests hold that:
`TestVerifyThirtyDayLabPacketOffline` verifies the 30-day lab packet with the HTTP transport and DNS replaced by ones
that fail the test, and `TestVerifyBinaryRunsWithNoNetwork` runs the built `clearance-verify` as a process that has no
network at all (`sandbox-exec` on macOS, `unshare -n` on Linux).

It links nothing of the core or a database. `go list -deps ./cmd/clearance-verify` shows the clearance packages it
uses: `internal/verify`, `internal/canon` (the record hash), `internal/attest` (the attestation verifier, reused:
`clearance attest verify` is the same code), `internal/token` and `internal/evidence` (vocabulary), and no store, gate,
ledger, packet builder, server, `pgx` or `database/sql`; `TestVerifierLinksNothingOfTheCoreOrADatabase` fails if one
appears. To make that true the signing side of attestations (`Attestor`, `BuildStatement`) moved from `internal/attest`
to `internal/attestor`; the verify side stayed.

## Memory and file size

The verifier reads the records one line at a time and the inclusion proofs one at a time. It does not hold them, so a large
packet does not need a large machine. What memory still grows with:

- **The records**: about 150 bytes for each one, for its `seq`, its hash and how it is counted.
- **The observations in the window**: a few fields of each, to rebuild the coverage statements.
- **`packet.json`**: its text is held once, while it is decoded. A packet with many changes is the one that needs memory.

Measured on 2026-12-25 with 100,000 records of about 1 KB, all under the checkpoint: the verifier held 22 MiB at most.

Two kinds of packet need more, because part of them is read again in the way that takes memory. The result is the same.

- A `proofs.json` that is not written as `clearance packet` writes it (damaged, a key twice, an unknown key) is read whole.
- When the records are not in `seq` order, or the header writes its times in another form than the records do, the
  observation records are held.

If you verify packets from people you do not trust, run the verifier with a memory limit. If it runs out of memory, the packet
has not passed.

**A file over 1 GiB is refused**, and the packet then fails. `clearance packet` prints a warning when it writes such a file.
Make packets of shorter windows instead.

## What it cannot do

- It cannot show that a record was *right*, only that it is the record the log committed to and that the packet's
  counts follow from it. A record's claimed fields are what their writers said and are labelled so in the packet.
- It cannot tell a log that never showed a witness a rewritten tree from one that did, if no witness policy it trusts
  is available: that is why a missing policy is NOT CHECKED, and a packet-supplied one SELF-VOUCHED.
- It cannot show that no record was taken off the start or the end of the window. No seq is missing then, and only the
  chain shows the record. The report says how many records the chain has before the first and after the last one of the
  period; in a genuine packet those are of other times. To settle it, ask the install for its records of the period, or
  for the packet by its id. When an install signs a [statement](statement.md) over a packet, it makes [this comparison](#comparison-at-issue).
- It cannot show a scope that the packet leaves out and no carried record observes, such as one whose collector never
  reported. Compare the scopes in the packet with the ones you expect.
- It does not check the signature on Rekor's checkpoint, nor consistency between checkpoints (no proof is carried).
- It does not recompute the packet's tables, assertions or sentences, nor read the PDF or the CSV files beyond their
  manifest hash.

## The comparison at issue {#comparison-at-issue}

`clearance verify` reads only the packet. The core that signs a [statement](statement.md) over a packet also holds the chain that the packet
is read from. At `POST /v1/statements` it makes the packet again from that chain, as the chain was when the packet was made, and compares
the two: the records (none of the period left out, each one the chain's), the scopes, and every figure, change, approval, exception and
receipt that a statement is made of.

- **A difference is a `422`** that names the part, and nothing is signed. The sentences of the packet are not compared, so a packet that an
  older release made is accepted when its figures are the same. If a later release counts something in another way, make the packet again.
- **`503` with `Retry-After`** means that the comparison takes longer than a request may: it reads the chain up to the packet's head. Wait
  that many seconds and send the same request again, more than once if need be, until the answer is another one. The comparison goes on
  meanwhile and is not started anew. No client does this for you: the route is called with `curl` or your own code.
- **A packet of a mirrored stream is refused**, because its records are not in this core's chain.
- **Memory:** beside the packet itself, which the core also holds, the comparison took about 2.2 kB for each record of the packet and at most
  10 bytes for each record of the chain. For a packet of 59 MiB that was 35 MiB (a core takes packets of up to 64 MiB). This was measured
  once, with generated records, on chains of up to 100,000. A core makes one comparison at a time.
- The comparison is made once, when a statement is issued, and not again when one is read or verified.
