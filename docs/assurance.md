---
summary: "How a subscriber opens one packet to one recipient, such as an auditor, and how the recipient's signed acceptance receipt returns to the ledger."
brief: >-
  An evidence packet is for someone: an audit firm, a GRC hub or a customer's security reviewer. The subscriber
  opens one packet to one recipient for a window and hands over a credential; Clearance records that it did and
  never submits a packet on anyone's behalf. The recipient reads the packet and signs an acceptance receipt with
  its own key, which comes back into the ledger and the next packet. Verification, witness operation and
  acceptance are free and need no account. The page covers the three rules, the full flow, revocation, sampling,
  the verification statement, known limits and what this is not. It is built and proven against fakes.
audience: [audit]
depth: 3
component: trust
ids: [P-1]
---

# Assurance providers: giving a packet to a recipient and taking its receipt

An [evidence packet](packet.md) is for someone: an audit firm, a GRC hub, a customer's security reviewer. This page is
how the subscriber opens one packet to one recipient for a window, how the recipient reads it, and how the recipient's
signed **acceptance receipt** comes back into the ledger and into the next packet.

Status: **Built** (P-1). Proven against fakes: `go test ./internal/server -run TestP1` is the whole flow (one command).

## Three rules

- **Verification, witness operation and acceptance are free and need no account.** A recipient reads a packet with
  the credential it was handed and signs a receipt with its own key. It never signs in to Clearance.
- **The subscriber grants access and Clearance records it.** Clearance never submits a packet on anyone's behalf and
  never pays a recipient. The subscriber names the recipient and hands over the credential; the core records that it did.
- **No page ever scores or ranks a subscriber.** A receipt is a recipient's statement about one packet.

"Never a Clearance account" means: no Clearance role or permission record, no password. A recipient is identified by a
key it registered (P-1) or, later, an external OIDC identity of its own (a hosted magic-link login is fine); it is never
a principal the core's authenticator maps to roles.

## The flow

```text
subscriber (admin)                       core                                recipient (no account)
 clearance packet --out dir ...
 clearance packet publish dir      -> POST /v1/packets                       (packet.publish record)
 clearance packet deliver pk-.. \  -> POST /v1/packets/{id}/deliveries       (packet.deliver record)
     --recipient firm --for 168h        returns the credential, once
 hand over credential + delivery id ------------------------------------>   GET /v1/packets/{id}   (packet.fetch record)
                                                                             sign a receipt with its own key
                                       POST /v1/packets/{id}/receipts <---   (packet.receipt record)
 clearance packet ... (next packet)    carries the receipt in Acceptances; `clearance verify` checks it offline
```

### Registering a recipient

A recipient is a provider of class `assurance` in `CLEARANCE_PROVIDERS`: a name, a version and its public keys (ECDSA
P-256, PKIX PEM, as `openssl ec -in key.pem -pubout` writes them), and nothing else:

```json
{"name": "acme-audit", "version": "1", "class": "assurance", "keys": ["-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"]}
```

It has no `principals`, `kinds`, `targets` or `definitions`: it is not a caller of the core and `POST /v1/records` refuses
it. At most 8 keys (a key in use and the ones being rotated). Adding a key is how a recipient rotates.

### The packet in the core

`clearance packet` writes a directory. `clearance packet publish <dir>` (an admin: `CLEARANCE_ADMINS`, or a delegate
naming one) uploads it as a **bundle**: the directory as one JSON document (`clearance.packet-bundle/v1`, every file
base64, `MANIFEST.json` included), unchanged. The core checks every file against the manifest and that the packet was read
from **this** chain (the head it names is the hash the core holds at that count), keeps it in `clearance_packets`, and
writes `packet.publish`.

A packet's **id** is its content's address: `pk-` and the first 32 hex digits of the SHA-256 of `MANIFEST.json`, which
lists the SHA-256 of every other file. The same chain, window and parameters give the same packet, so the same id; publishing
it again records nothing. Any change to any file changes the id. That is what "forwarded unchanged" means here.

### Opening it to a recipient: the credential

`POST /v1/packets/{id}/deliveries` (admin) takes `{recipient, scope?, window: {from?, to}, engagement?}`:

- `recipient` is a registered assurance provider.
- `scope` is the parts of the packet it may read: `summary` (`packet.json`, the PDF, the CSV files) and `evidence` (the
  originals, proofs, checkpoint, attestations, OSCAL). Default both. `MANIFEST.json` goes with every part. A recipient cut
  to one part gets a partial packet, which `clearance verify` says.
- `window` is at most 30 days and at least a minute.
- `engagement`, when set, is the engagement the receipt must name.

The delivery is the `packet.deliver` record: the person (and delegate), the recipient, the scope and the window. The
answer carries the **credential**, once. It is a compact JWS (ES256) signed by the **core's own signing key** (the one
that signs clearance tokens, published at `GET /v1/keys`), `typ: clearance-packet-access+jwt`, with claims `iss`, `aud`
(`clearance-packets`: good for the packet routes and nothing else), `sub` (the delivery id, `dl-<seq of the record>`),
`packet`, `digest`, `recipient`, `scope`, `iat`, `nbf`, `exp`. The core issues it and verifies it itself, and it is
self-contained: a hosted front that only passes it through, and keeps its own register of grants, needs nothing but the
string. It is never stored: the chain holds the delivery, not the secret. A second delivery is a second credential.
A delivery can be [revoked](#revocation) before its window ends.

### Reading it

`GET /v1/packets/{id}[?part=summary|evidence]` with `Authorization: Bearer <credential>`. **Always credentialed**: there is
no public or unauthenticated read of a packet, and recipient-level detail is never served on a public route.

The credential's signature is checked first: anything the core did not sign is a bare 401 and writes nothing (the caller is
nobody). From there **every answer is a `packet.fetch` record, written before the answer**: an allowed read is recorded
before a byte is served (a read that cannot be recorded is not served: 503); a refusal is recorded with its rule, and
answered with it:

| Rule | Status | Meaning |
| --- | --- | --- |
| `PK-EXPIRED` | 401 | past the delivery's window |
| `PK-NOT-YET` | 403 | before the window |
| `PK-SCOPE` | 403 | another packet, or a part outside the credential's scope |
| `PK-REVOKED` | 403 | the delivery was [revoked](#revocation) |
| `PK-RECIPIENT` | 403 | the recipient is no longer registered |
| `PK-GONE` | 404 | the core does not hold the packet |

A request that arrives while the core cannot read the revocation state is refused 503 and written nowhere: a revocation that cannot
be read is never taken as absent. The path id must be a packet id (`pk-` and 32 hex digits): anything else is 404 with no record, before anything is read.
A leaked credential cannot fill the chain: per delivery and per hour, at most 60 refusals are recorded (past it the refusal
is answered 429 and not written) and at most `CLEARANCE_PACKET_READS_PER_HOUR` (default 60) allowed reads are served and
recorded (past it 429 with `Retry-After`, no record). The core keeps the last few validated packets in memory, so a read does
not reload and re-hash the whole bundle.

`clearance receipt pull --core URL --packet pk-... --out dir` (credential from `--credential-file`, `-` or
`$CLEARANCE_PACKET_CREDENTIAL`, never a flag) reads and unpacks it; `clearance verify dir` checks it.

### The receipt

A receipt is a DSSE envelope (`application/vnd.clearance.acceptance-receipt.v1+json`, ECDSA P-256 over the SHA-256 of the
pre-authentication encoding: the signing path tokens, grant feeds and attestations share) over this payload:

| Field | Meaning |
| --- | --- |
| `packet_id`, `packet_digest` | the packet (the id is derived from the digest) |
| `delivery`, `recipient` | the grant this answers, and the registered recipient |
| `engagement` | the recipient's own label for the review |
| `framework_mapping_versions` | the mappings the packet carried (`soc2/2017`, ...) |
| `checkpoint` | `{origin, size, root}` of the ledger checkpoint the packet stood on, or null |
| `verdict` | `accepted`, `accepted-with-notes` (at least one note), `questioned`, `rejected` |
| `control_notes` | notes keyed to a control id or an assertion id of the packet's mapping rows |
| `signed_at` | RFC 3339 |

`POST /v1/packets/{id}/receipts` takes the envelope. **The signature is the authentication** (no bearer token, no
credential: a firm signs offline and submits when it likes). The core checks that a key registered for the named recipient
signed it, that the delivery is a `packet.deliver` of this packet to that recipient, that the receipt binds this packet's
digest, mappings and checkpoint, that the engagement matches the delivery's if it set one, and that every note names a
row the packet's mappings have. Then it records `packet.receipt`: the envelope as received, the key it was checked with
and the payload's SHA-256. A receipt for a packet the recipient was not given, or signed with a key it did not register,
is refused (and not recorded: the caller is not attributable).

`clearance receipt sign --packet-dir dir --delivery dl-.. --recipient name --engagement E --verdict accepted --key key.pem`
makes one offline, for a firm with no system to sign from; `clearance receipt submit --core URL --receipt file` sends it.
A receipt is refused (403, not recorded) when its delivery is revoked (`PK-REVOKED`) or its key is revoked (`PK-KEY-REVOKED`): see
[Revocation](#revocation). Receipts are append-only statements: a later receipt for the same delivery does not replace the first; both are carried.
Submitting the same signed receipt again is idempotent: the answer is 200 with `created: false` and the record already written,
and nothing is written. Every decision and recorded field comes from the verified payload, never the unsigned envelope. A receipt
may be signed and submitted after the delivery's window ends (a firm finishes its review after its access lapses); it may not be
signed before the window began or in the future.

### The next packet

`clearance packet` carries every `packet.receipt` in the chain in its **Acceptances** section (packet.json
`acceptances`, `csv/acceptances.csv`, the PDF): each as signed, with the registered key it was checked with and its
record's seq and hash; the records themselves are carried too, so they have inclusion proofs when checkpointed.
`clearance verify` checks each receipt offline ([verify.md](verify.md#acceptance-receipts)). When a key a carried receipt was signed
with has been revoked, the packet also carries that revocation (`acceptances.key_revocations`, with its chain record): see
[Revocation](#revocation).

## Revocation

Three things can be revoked. Each is an admin call (`CLEARANCE_ADMINS`, or a delegate naming one; a recipient credential, a
recipient's signature or any other principal cannot), each writes a chain record **before** it answers, and each is idempotent:
the same call again is the first answer (`created: false`) and writes nothing. None can be undone.

| What | Call | Record | Effect |
| --- | --- | --- | --- |
| A delivery (its credential) | `POST /v1/packets/{id}/deliveries/{delivery}/revoke` `{reason}`; `clearance packet revoke <pk-id> <dl-id> --reason R` | `packet.revoke` | every read and sample under it is refused `PK-REVOKED`; a receipt for it is refused |
| A recipient's key | `POST /v1/assurance/recipients/{recipient}/keys/{kid}/revoke` `{reason, as_of?, backdate?}`; `clearance packet revoke-key <recipient> <kid> --reason R [--as-of T [--backdate]]` | `assurance.key.revoke` | a receipt signed with it is refused at submit; `clearance verify` fails one the core recorded at or after `as_of` |
| One of the core's retired token keys | `POST /v1/keys/{kid}/revoke` `{reason}`; `clearance keys revoke <kid> --reason R` | `token.key.revoke` | nothing it signed verifies; `GET /v1/keys` and `GET /v1/statement-keys` stop listing it |

`reason` is 1 to 200 printable characters: no control character (the C1 range too), no format character (bidirectional controls, zero-width
characters and joiners) and no line or paragraph separator. It is in the chain and in the packets that carry the record: put no secret in it.

### A delivery

After the record, a read of the packet (`GET /v1/packets/{id}`, any `part`) or a sample under the credential is answered 403 `PK-REVOKED`,
and the refusal is a `packet.fetch` (or `packet.sample`) record with that rule, like every other refusal. The refusal is subject to
the existing per-delivery caps: at most 60 refusals of a delivery are recorded an hour, and past that the answer is 429 and nothing is
written (the 429 still carries `rule: PK-REVOKED`). The check comes after the scope check, so a revoked credential asked for another
packet gets `PK-SCOPE` exactly as a live one does: the answer does not say whether a packet exists. A delivery that was never issued,
or is another packet's, is one 404 `no such delivery`.

**Receipts.** A receipt for a revoked delivery that is not recorded yet is refused `PK-REVOKED` (403, not recorded). Receipts already
recorded stay, and sending one of them again is still the same 200 `created: false`. A delivery is the subscriber's grant; revoking it
withdraws the grant, and a receipt answers a grant. A reviewer who signed offline before the revoke and submits after is refused; the
subscriber opens a new delivery for the same recipient and packet (fresh caps, a new credential) and the reviewer signs again naming it.

**How fast, and what the lock covers.** A read does its slow work (loading and cutting the packet, drawing a sample) without the revocation
gate. It then takes the gate, checks again that the credential's key is still accepted and the delivery is not revoked, writes its `packet.fetch`
(or `packet.sample`) record, and lets go. A revoke holds the gate from its own read of the chain until its record is written and the state
updated. So in the process that took the revoke, at once: a read is recorded before the revocation record or refused, and no read that begins after
the answer is served. (A read already recorded may still be streaming its bytes: nothing can recall it.) The gate covers one check and one
append, so a slow read cannot hold up a revoke or other recipients; every wait for it, and for the other locks on these paths, ends with the request's own
deadline (503 `busy`, Retry-After). Another server object over the same store sees a revocation within **one second plus one store read**: each keeps the
revocations it read from the chain, and a request that finds that copy older than one second reads the chain's tail first (one indexed read when nothing is
new). A store that cannot be read refuses the request (503): a revocation that cannot be read is never taken as absent.

**At start.** The core reads the revocation index (and the receipt index) in the background, a page at a time. Until it has, credentialed routes
(read, sample, receipt) and the revoke routes wait up to two seconds and then answer 503 with Retry-After: never a scan inside a request, never a
read served on state that was not read. A read that fails part-way resumes where it stopped (the revocation index and the receipt index both) and the index counts as read only
after the last page. **An urgent delivery or recipient-key revoke during this warm-up is refused 503 with Retry-After until the indexes are warm**; a token-signing-key revoke does
not wait (it needs no index). The core stays ready meanwhile (it is one replica that serves everything else): `GET /readyz` carries `indexes` `{warm, revocations, receipts,
failed_attempts}`, and a warm-up that has failed for over a minute is logged at error level on every further failed attempt.

**Replicas.** The Postgres store takes a single-writer advisory lock, so a second Clearance process cannot serve credentialed reads today. The
one-second bound across processes therefore matters only at a failover (the new process reads the chain before it serves); the test that exercises it
(`TestASecondServerObjectSeesARevocationWithinTheIndexAge`) shows only that a second server object over the same store refreshes its index from the chain,
not that two processes work. The token-key check reads the key table on every request and needs no such bound.

### A recipient's key

A key is revoked **as of** a time. `as_of` is RFC 3339 and defaults to now. The rules, in the order the core applies them:

- whole seconds: the core truncates `as_of` (and "now") to whole seconds at the door, so the stored value, the 409 count and the verifier use one instant, and the 24-hour boundary
  below is compared in whole seconds;
- not more than the core's clock-skew allowance (5 minutes) after the core's clock: 400;
- more than 24 hours before now only with `backdate: true`; without it the answer is 409 `PK-BACKDATE` saying how many receipts already recorded with the
  key would fail verification (`affected_receipts`). `clearance packet revoke-key --as-of T --backdate` shows that count in its confirmation;
- not before the first delivery the core recorded to that recipient: 422. The core does not record when a key was registered (the keys come from
  `CLEARANCE_PROVIDERS`), so the first delivery is the earliest time the core can say a credential of the recipient existed. A recipient the core has recorded **no delivery**
  to has no receipt in the chain, so a back-dated revocation (more than 24 hours back) for it is refused 422 ("nothing to back-date"); an `as_of` within 24 hours is accepted.

The first revocation of a key stands: a repeat is the first answer, whatever `as_of` it carries; nothing un-revokes or moves it. The record carries both `as_of` and
`recorded_at`, the core's own time. Removing the key from `CLEARANCE_PROVIDERS` does not undo the revocation; the key must be a registered key of that recipient.
A receipt signed with the key is refused `PK-KEY-REVOKED` at submit, whatever its signing time (403, not recorded); receipts already recorded stay recorded.

**How the offline verifier learns it.** Not from a live call. The next packet carries, in `acceptances.key_revocations`, the revocation of every
key a carried receipt was signed with: the recipient, the key id, `as_of`, `revoked_at` (the core's time) and the seq and hash of the core's
`assurance.key.revoke` record, carried among the packet's records. `clearance verify` reads revocations from the section **and** from the carried records
(the same provenance test the packet builder applies: provider `clearance`, boundary `deployment`, `tool` and `revocation` among the fields the core verified), and:

- **fails** the packet when a carried core revocation record for a key that signed a carried receipt is missing from the section, or a row differs from its record
  (recipient, key, `as_of`, `revoked_at`, provenance, hash);
- **fails** a receipt the core recorded (the record's own time, not the signer's `signed_at`) at or after `as_of`, and one recorded after the revocation record;
- reports a receipt recorded **before** `as_of` as valid as recorded, printing "revoked as of X, recorded by the core at Y", with a warning when the two differ by
  more than a day (a back-dated revocation);
- where a receipt's own record is not carried (it is then not bound to the ledger, and says so), falls back to `signed_at`;
- says when the revocation's chain record is not among the carried ones (the packet's word only).

A packet cut before the revocation does not carry it, so it verifies as it did: cut a new packet. A key that signed no carried receipt is not listed.
**What it cannot catch.** A packet whose `key_revocations` row AND carried record were both removed fails the figures check (`packet.json: counted figures
recompute from the records`: the revocation record is one of the records the packet counts), but whoever rewrites `packet.json` and the manifest can rewrite those
figures too, and nothing else the verifier holds catches it: the manifest and the packet id change with any edit and only help a reader who has the original id from elsewhere; inclusion
proofs cover the records a packet carries, not the ones it left out. A record taken out from between the first and the last of the period is named by the
verifier, and a statement is signed only over a packet that the chain itself gives; one taken off an end is for the reader to ask about ([what the verifier cannot do](verify.md#what-it-cannot-do)). A reader who needs to know every revocation holds the chain (`GET /v1/evidence`), not a packet.

### One of the core's token keys

The core signs clearance tokens, packet credentials and grant feeds with one key (the key in use) and keeps the public half of
retired keys in `GET /v1/keys` for 24 hours, plus 30 days for credentials. Revoking a **retired** key (`POST /v1/keys/{kid}/revoke`) commits the record
and the key's revoked flag together. From then:

- a packet credential it signed is an unknown key: a bare 401, nothing written. The check reads the key table on every request, so it holds at once in every process, and a read that
  passed the check just before is recorded before the revocation (the gate above);
- `GET /v1/keys` (the core's and clearance-api's) leaves the key out. It is omitted, not flagged: a verifier that does not know a flag would go on trusting a flagged
  key, and one that does not find the `kid` refuses what it signed. A verifier that caches `GET /v1/keys` (the grant-sync agent: 5 minutes; the response says `max-age=300`)
  keeps trusting the key until its cache lapses;
- the key can never be used again: the core refuses to start with a revoked key.

The key **in use** is refused (409): rotate first (start the core with another key, [core.md](core.md)), then revoke the old one.

**Statements.** A revoked token key is revoked for [verification statements](statement.md) too. It is no longer listed at `GET /v1/statement-keys` (so an offline
`clearance verify --statement` fails closed on a statement it signed), `/s/<id>/keys.json` serves no key for it, and the hosted page of a statement it signed shows
the signature check **failed** with the reason "signing key revoked; the issuer must reissue this statement" (never a pass). The answer to the revoke lists the ids of the
statements that stood (`statements`; the CLI prints them): revoke each (`POST /v1/statements/{id}/revoke`) and issue it again with `reissue` under the key in use. The same
request without that is refused 409 and says so. The revoked state is read with the key table's row once and kept; the process that took the revoke updates it at once. **Another process** that serves the verify page
learns of it from the statement loop, which re-reads the signing keys' revoked flags about once a minute (the loop starts only from the start-up pass when statements exist, an admin issue, revoke
or list, or the verify listener, never from an anonymous request, and an anonymous request makes no store call for this): it sees a key revocation within one loop tick plus the 5-minute
`max-age` of `/s/<id>/keys.json`. Because `keys.json` is cacheable for 5 minutes, a verifier that caches it may trust a revoked statement key for that long.

**Clearance tokens and the grant feed signed by the revoked key.** They are short-lived (15 minutes) and re-issued: a key that is no longer in use has had every
live token re-signed at the first refresh after the rotation (`gate.Service.Refresh` re-issues a token signed by any key but the one in use, and a read of a token does
too); the feed is re-signed by the core's minute loop for the same reason (`RefreshFeeds`). The revoke call runs both at once. Their old signatures stop verifying as soon as a
consumer re-reads `GET /v1/keys`, and the consumer holds the re-signed ones. A consumer holding a stale feed refuses it (fails closed) until it fetches the new one.

## Sampling a packet

A recipient with both parts in its scope can draw a sample of the packet's cleared changes with an inclusion proof per record,
under the same credential, caps and record-before-serve ordering: see [sampling.md](sampling.md).

## The verification statement

A subscriber who wants to hand someone a link, not a packet, cuts a [verification statement](statement.md) from a published packet: a signed public summary with
no recipient-specific detail, checked on a hosted page and by `clearance verify --statement`. The recipient detail it was cut from is this page's packet route.

## Known limits

- **A leaked credential can use up a delivery's caps** (reads and refusals per hour; the sampling call's 20 distinct samples)
  and so lock the real recipient out of that delivery. It cannot read more than the recipient could. Remedy: [revoke](#revocation) the
  delivery, and create a new one for the same recipient and packet, which has fresh caps.
- The refusal and read counters are per core replica (the core is one replica) and per wall-clock hour.
- **Revocation does not recall a packet.** A recipient who already downloaded it still has it, and a revoked delivery's earlier
  reads stay in the ledger as reads. Revoking stops further reads, samples and receipts; it cannot un-send bytes.
- The credential verifies against the core's token keys: the key in use and keys retired within the last 24 hours plus the longest
  credential life (30 days) are accepted, so a retired key keeps verifying credentials it signed until they expire **unless it is
  [revoked](#one-of-the-cores-token-keys)**. Rotating the key does not by itself invalidate credentials already issued.
- A key revocation reaches an offline verifier only through a packet cut after it (see [Revocation](#a-recipients-key)); a verifier that is
  handed an older packet cannot know.
- **A receipt submitted with a stolen key before the revocation is recorded cannot be told from an honest one.** The core's record time is the only
  bound it has, and the key was valid until then. `as_of` exists for that case: revoke the key as of the time it was stolen (with `backdate`), and every receipt the core
  recorded at or after it fails `clearance verify`, whatever `signed_at` says. Receipts recorded before that time stay valid.
- A delivery is not listed or read back by an admin route: the revoke answer is how its state is seen (and the `packet.revoke` records in the chain).
  No route lists deliveries yet; packets cut later carry key revocations, not deliveries.
- `Bundle.Unpack` writes slash paths as given; it has not been run on Windows file systems.
- `clearance verify --recipient-keys <recipient>=<file>` (repeatable) binds keys to recipients: a receipt naming A verifies
  only under keys supplied for A. Without a key for a recipient the receipt's own copy is used (SELF-VOUCHED). A receipt whose
  chain record the packet does not carry is NOT CHECKED (signature only).

## What this is not

- Not a review: a receipt shows a recipient signed a statement about a packet with a registered key, not that the review was right.
- No OIDC recipient identity yet: a recipient is a registered key. An external OIDC identity (keyless signing, or a hosted
  login in front of the credential) is a later step; the receipt format does not change.
- No push of a packet to a recipient's system: the subscriber hands the credential over. (What Clearance does push, a summary and a link and never the packet, is the [GRC push](grc-push.md).)
