---
summary: "What a Clearance deployment must back up, how to restore and check a restore before the core starts, a restore drill, and the support bundle."
brief: >-
  The PostgreSQL database is the evidence: it holds the hash-chained records, so back it up first. The page
  lists each thing to back up, where it lives as a chart value or Secret, why, and what is lost without it: the
  database, the token signing key, the attestation key when it is a static key, the ledger's log key, and the witness's state and key when you run a witness.
  Restoring is followed by clearance restore verify, which checks the restore before the core starts on it; a
  core with the ledger on also asks its witnesses itself at every start, before it writes. A
  restore drill lets you rehearse the whole procedure. The last section covers the support bundle for a support
  case. Restore verify and support-bundle are beta, so their flags and output may change in a minor release.
audience: [operate]
depth: 3
component: install
ids: [N-11]
---

# Backup, restore and the support bundle

What a Clearance deployment must back up, how to restore it and check the restore before the core starts on it, a
restore drill to rehearse that, and the support bundle for a support case.

`clearance restore verify` and `clearance support-bundle` are **beta**: their flags and output may still change in a minor
release ([CLI](cli/chain-and-support.md#clearance-restore-verify-beta)).

## What must be backed up

| What | Where it lives (chart value, Secret, setting) | Why | If it is lost |
|---|---|---|---|
| **The PostgreSQL database** | The core's DSN: `database.existingSecret` (key `database.key`, default `uri`) as `CLEARANCE_DSN`; with `cnpg.enabled` the CloudNativePG cluster and its Secret `<fullname>-pg-app`; with `database.auth: iam` the database named by `database.connection` | **It is the evidence.** It holds the hash-chained chain (`clearance_evidence`) and what the core keeps beside it: the last witnessed checkpoints (`clearance_ledger_checkpoints`), the public halves of the token signing keys (`clearance_signing_keys`) and of the ledger's minted log keys, and the chain-suspect markers | The evidence is gone. Nothing else holds the records; the ledger volume holds only their hashes |
| **The token signing key** | `token.signingKey.existingSecret` (item `token.signingKey.key`, default `signing-key.pem`), mounted as `CLEARANCE_SIGNING_KEY_FILE` | The core signs every clearance token with it | No new token can be signed under the published key: put a new key in the Secret and restart, which is a rotation ([The key](core/tokens.md#the-key)). Tokens and packets the old key signed still verify against its public half, which is in the database |
| **The attestation key** (a static key only) | `attestation.existingSecret` (item `attestation.key`, default `attest-key.pem`), mounted as `CLEARANCE_ATTEST_KEY_FILE`. Keyless attestation (`attestation.keyless.fulcioURL`) has no key to keep | The core signs change attestations with it | Attestations can no longer be signed with that key; earlier ones still verify against its public key |
| **The ledger's log key** | Key source `file`: `ledger.key.existingSecret` (item `ledger.key.item`, default `ledger-key`), mounted as `CLEARANCE_LEDGER_KEY_FILE`, and `ledger.retiredKeys` (public). Key source `minted`: the Secrets `<fullname>-ledger-key-<N>`, one per key generation, in the core's namespace (`CLEARANCE_LEDGER_KEY_SECRET_PREFIX`) | The log signs every checkpoint with it, and the witnesses trust only the keys they were given | No new checkpoint can be signed under a key the witnesses know: the ledger stalls until a new key is rolled out to every witness ([Rotating the log key](core/ledger-keys.md#rotating-the-log-key)). Checkpoints the old key signed still verify against its public key (a minted key's public half is in the database; a file key's is in the witness's log list and `ledger.retiredKeys`) |
| **The witness's state** (when you run `clearance-witness`) | The `clearance-witness` chart's claim `<fullname>-state` (or `persistence.existingClaim`), file `/var/lib/clearance-witness/state.json` (`--state-file`, `CLEARANCE_WITNESS_STATE_FILE`); its key is the chart's `existingSecret` (item `key`, default `witness-key`) | The witness keeps the latest checkpoint it cosigned for each log; that is what makes a truncated or rewritten log refusable | A witness that forgets can be rolled back: it would cosign a shorter or different log. `clearance restore verify` reports a witness that holds less than the database as **behind** |

A witness run by someone else keeps its own state and key; you back up neither. That is the point of a witness you do not
operate.

**Not needed:** the ledger volume (the claim `<core name>-ledger`, `ledger.persistence`, `CLEARANCE_LEDGER_DIR`) is a
cache of the chain's record hashes. The core rebuilds a lost or empty volume from the chain at start and holds it to the
roots the witnesses signed ([The volume, and rebuilding it](core/ledger.md#the-volume-and-rebuilding-it)). A rebuild reads the
whole chain, so a start after a restore without the volume takes time in proportion to the chain's length.

Keep the chart values and the witness policy (`ledger.witnessPolicy`) where you keep the rest of your configuration:
`clearance restore verify` needs the policy.

### Taking the database backup

Use your PostgreSQL tooling: `pg_dump --format=custom` (one consistent snapshot), a base backup with WAL archiving for
point-in-time recovery, a CloudNativePG backup, or your provider's snapshots. The backup must be one consistent snapshot of
the whole database: the chain and the checkpoint table are checked against each other.

Every record written after a backup was taken, and cosigned by a witness, is missing from a restore of that backup. That
is not hidden: `clearance restore verify` reports it and records it (below). The interval between backups (or the WAL
archive) is how much evidence a restore can lose.

## Restoring

### First, if Argo CD runs the install: stop its automated sync

The first step below scales the core to 0. With `selfHeal: true`, Argo CD puts back what differs from Git
([Argo CD: automatic self-healing](https://argo-cd.readthedocs.io/en/stable/user-guide/auto_sync/#automatic-self-healing)), and the chart
says one core, so Argo CD would start it again in the middle of the restore. Make the pause in Git:

1. In the Application that installs Clearance, remove `automated` from `syncPolicy`. In the same commit, set `targetRevision` to the
   version that ran when the backup was taken. Push it.
2. Wait until Argo CD shows the change. This must print that version, and no `{"prune":true,"selfHeal":true}` after it. An
   Application with two sources, like the one in the example folder, also prints the branch of the second: `{{ clearance_version }} main`.

    ```shell
    kubectl -n argocd get application clearance -o jsonpath='{.spec.source.targetRevision}{.spec.sources[*].targetRevision} {.spec.syncPolicy.automated}{"\n"}'
    ```

3. Do step 1 below, then wait four minutes: Argo CD reads Git about every three. The core must still be at 0 before you touch
   the database: `kubectl -n clearance get deploy clearance-core clearance-api`.

**A change to the Application in the cluster is not enough when something manages it.** A parent that heals itself, such as
`clearance-apps` in [the example](install/argocd.md), puts `automated` back, unless it is set to
[ignore that field](https://argo-cd.readthedocs.io/en/stable/operator-manual/cluster-bootstrapping/#ignoring-differences-in-child-applications).
If you cannot push to Git, pause the parent first and then the Application:

```shell
for app in clearance-apps clearance; do
  kubectl -n argocd patch application $app --type merge -p '{"spec":{"syncPolicy":{"automated":null}}}'
done
```

An ApplicationSet has [a way of its own](https://argo-cd.readthedocs.io/en/stable/operator-manual/applicationset/Controlling-Resource-Modification/).

**Put `automated` back only after `clearance restore verify` has passed**, with Git on the version that fits the restored
database. If you paused the parent, apply it again too (`kubectl apply -f clearance/bootstrap.yaml`). The sync then starts the
core and `clearance-api`.

### The steps

1. **Stop the core** (scale its Deployment to 0). It is the chain's only writer. Scale `clearance-api` to 0 as well: it
   reads the same database and holds connections to it, so `dropdb` (or a `pg_restore --clean`) of that database is
   refused while it runs (`There are N other sessions using the database`).
2. **Restore the database** into an empty database, with the tool that made the backup.
3. **Restore the key Secrets** under the same names, if they were lost.
4. **Check the restore** before the core starts on it, from a host or pod that reaches the database and every witness:

    ```
    clearance restore verify --dsn "$CLEARANCE_DSN" --witness-policy witness-policy.txt
    ```

    A deployment that never ran the ledger passes `--no-witness` instead: then only the chain is checked (and the command
    refuses `--no-witness` when the database holds a witnessed checkpoint).

    The witness URLs in the policy are the ones the core uses, often in-cluster names (`http://<witness>.<namespace>.svc:8080`).
    Run the check from a pod in the cluster, or from a host with `kubectl port-forward` to the database and to each witness
    and a copy of the policy whose URLs point at the forwards. Change only the URLs: the names and vkeys must stay as they are.

    **The core asks too.** A core with the ledger on asks its witnesses the same question at every start, before it
    writes ([what it does with each answer](core/ledger.md#the-witnesses-are-asked-at-every-start)). So a restore that
    lacks witnessed records starts in chain-suspect even if you skip this step. The exception is a backup that holds no
    witnessed checkpoint: the core then has nothing to ask about, and it writes, also with
    `ledger.requireWitnessAtStart`. This check fails on such a database, but it can pass with `--checkpoint <file>`, a
    [newer checkpoint](core/binary-api.md#check-a-restore-against-a-newer-checkpoint) from an evidence packet. Add
    `--log-keys <file>` when the database holds no key of the log. Run the check first all the same:

    - It fails when a witness does not answer. The core starts then, and asks again, unless you set
      `ledger.requireWitnessAtStart`.
    - It checks the whole chain and changes nothing but the marker. A starting core first migrates the database to its
      own version.
    - You learn it while the core is stopped and before you touch the ledger volume.
    - A deployment without the ledger has no witness to ask. Only this step checks its chain before the start.
5. **On PASS, start the core** (and `clearance-api`).
    - **Under Argo CD, do not scale it up: put `automated` back, as above.** The Deployment still has the version that ran
      before the restore, and only the sync changes it to the one in Git.
    - With Helm, when the backup is from an older version, run `helm upgrade` with that `--version` instead of scaling it up:
      the newer core would migrate the restored database again.

    If the ledger volume survived and holds more records than the restored chain (it was not restored with the database),
    delete its claim first: the core refuses to start on a volume that is ahead of the chain (`ErrChainBehind`). The chart
    renders that claim, so the sync, or `helm upgrade` with the same values, creates it again; scaling the Deployment back up
    alone leaves the core's pod `Pending` on a claim that does not exist. An empty volume is rebuilt from the chain. The first
    records the core writes continue from the witnessed head, and its next checkpoint goes to the witnesses as usual.
6. **On FAIL**, read the lines above the verdict:
    - **A finding** (`finding recorded as chain-suspect marker ...`): the restored chain does not continue from what
      the witnesses cosigned. Either it lacks records a witness has seen (the backup is older than the last witnessed
      checkpoint), or a witness cosigned a different tree. The finding is written to the database as a chain-suspect
      marker, so a core started on it is in chain-suspect: it refuses every write and `/readyz` answers 503. A core
      that finds it by itself at its start writes the same kind of marker, and its reason begins with `core start:`.
      A core that opens its ledger log does not start while the database's own witnessed checkpoint holds more
      records than its chain (the backup was not one consistent snapshot) or the ledger volume does (delete its
      claim). The log stays closed, and the core starts, in two cases: in chain-suspect after a finding or while a
      witness has not answered, and while `ledger.requireWitnessAtStart` holds the writes. Look
      for a newer backup or a later recovery point that holds the missing records and restore that instead. If the
      records are gone for good, the loss is the exception: see
      [When the records are gone for good](#when-the-records-are-gone-for-good).
    - **A failure without a finding** (a witness unreachable, refusing or inconclusive, a witness behind the database, or
      a witness ahead of the database's checkpoint within the chain): the restore could not be confirmed. Fix the cause
      and run the check again. A witness that is behind lost its state: restore the witness's state first.
      When the message says that it needs the log's checkpoint of a size, or that the database holds no witnessed
      checkpoint, the restore may still be complete: run the check again with `--checkpoint <file>`, a newer checkpoint
      from an evidence packet ([A newer checkpoint](core/binary-api.md#check-a-restore-against-a-newer-checkpoint)).
    - **`REFUSED: ...`** (exit 2): the `--checkpoint` file cannot be used. It says nothing about the restore.
    - **`finding (NOT recorded: ...)`**: the marker could not be written. The finding is not durable: do not start a core
      on the database.

### When the records are gone for good

Clearing the marker is not enough. The witnesses still hold the larger log, so a core with the ledger on finds the
same loss at its next start and refuses writes again. Turn the ledger off, then clear the marker. The core then works
again, **without the ledger's protection**: no witness confirms its records, and a tier 3 change no longer waits for
one.

1. Record what was lost where your incident process keeps it.
2. In your values, turn the ledger off. The chart refuses some settings when the ledger is off, so change these too:

    | Setting | Change |
    |---|---|
    | `ledger.enabled` | `false` |
    | `ledger.requireWitnessAtStart` | `false`, or remove it |
    | `ledger.key.source`, `.store`, `.origin`, `.generations`, `.denyTokenSecrets`, `.rotationLead`, `.maxAge` | Remove each one you set |
    | `sync.send` | Remove the whole block if the sender is on. With `binding: checkpoint` it needs the ledger. Do not change it to `none`: the sender would send the second history |

    All other `ledger.*` settings can stay. Mode `hosted-recorder` needs the ledger, so this way is not open to it.
    Without the chart, unset every `CLEARANCE_LEDGER_*` and `CLEARANCE_SYNC_SEND*` variable.
3. Apply the values, with `helm upgrade` without `--wait`, or through Git. The core starts and still refuses writes.
4. Clear the marker: `clearance chain clear-suspect --reason "<what was lost and why>"`.
5. Restart the core: `kubectl -n clearance rollout restart deploy/clearance-core`. It accepts writes, and it records
   the clear in the chain.

A change that was already waiting for the ledger does not clear then, and takes no further approval. It stays held until it
expires. A new push registers a new change, which needs its approvals again.

**Keep the ledger off** until a release can continue the log under a new name. When you turn it on again, a witness
finds the loss again and the core refuses writes. If the chain has by then grown past what the witness holds, the core
starts, but the witness refuses every checkpoint: `/readyz` says `witness-rejected`, and tier 3 changes wait.

## Restore drill

Rehearse a restore on a cluster you own and can break (a kind cluster is enough), never on a shared one. Record the timings
in the table below; they depend on the chain's length and the machine.

**Set up.** Install the `clearance` chart with a PostgreSQL (`cnpg.enabled`, or a database of your own), the ledger on
(`ledger.enabled`) and one `clearance-witness` with its own key and state claim; the policy names that witness. Write
records (changes through the gate, or `POST /v1/records` with a provider's identity) until the chain holds the size you want
to time, and wait until the ledger is current (`GET /readyz`, `ledger`).

Drills 1 and 2 are independent: drill 1 restores into a scratch database and never touches the live one, so drill 2
starts from a database that matches what the witness holds.

**Drill 1, a restore of an older point (negative).**

1. Take a database backup (`pg_dump --format=custom`): the old point.
2. Write more records and wait for the next witnessed checkpoint: the witness now holds more than the old point.
3. Restore the backup from step 1 into a new, empty scratch database (`createdb`, then `pg_restore`), and run
   `clearance restore verify --dsn <scratch database>`.
4. Expect **FAIL** with `witness ... cosigned <n> records, the database's checkpoint <m>` and `records from <m> on are missing` and a recorded marker in the
   scratch database. Drop the scratch database. The live database and the witness are unchanged.

**Drill 1b, the same restore without the check (negative).** It shows what the core does by itself. It breaks the live
database, so do it last, on a cluster you throw away. `tools/chart-install-test/restore-drill.sh` runs
this drill on kind.

1. Take a database backup, write more records and wait for the next witnessed checkpoint, as in drill 1.
2. Stop the core and `clearance-api`. Delete the database and the ledger volume's claim, and restore the backup into
   an empty database. Do not run `clearance restore verify`.
3. Start the core with `helm upgrade` and the same values.
4. Expect `/readyz` to answer 503 with `"state":"chain-suspect"` and a reason that begins with `core start: witness`,
   names the witness and gives both sizes. The number of rows in `clearance_evidence` is the backup's, and the witness
   still holds the size it held before.

**Drill 2, a restore at the witnessed head.**

1. Wait until the ledger is current, then stop the core and `clearance-api` (so nothing is written after the backup, and
   nothing holds the database open) and take a database backup.
2. Delete the database and the ledger volume's claim; restore the backup into an empty database.
3. Run `clearance restore verify`. Expect **PASS**.
4. Start the core with `helm upgrade` and the same values (it re-creates the claim, and the core rebuilds the ledger
   volume), write a record, and wait for the next witnessed checkpoint: the chain continues and the witness cosigns it.

Measured on 2026-12-19 with this drill on an Apple M4 Pro Mac: kind v0.32.0 (Kubernetes v1.36.1) on Podman 6.0.2 (a
libkrun machine with 4 CPUs and 8 GiB), the 0.75.0 images, the plain `postgres:17.6` pod of the chart's install test
(`tools/chart-install-test/postgres.yaml`), one `clearance-witness`, `ledger.checkpointInterval: 10s`. The chain held
20,505 records (observation records of about 1 KB, written through `POST /v1/records`); drill 1's old point held 20,005.
`pg_dump` and `pg_restore` ran in the PostgreSQL pod (`kubectl exec`, which the times include); `clearance restore verify`
ran on the Mac through `kubectl port-forward`.

| Step | Chain length | Time |
|---|---|---|
| Database backup (`pg_dump --format=custom`, 4.3 MB) | 20,005 / 20,505 records | 0.5 s / 0.4 s |
| Database restore (`pg_restore` into an empty database) | 20,005 / 20,505 records | 1.0 s / 1.3 s |
| `clearance restore verify` (drill 1 FAIL / drill 2 PASS) | 20,005 / 20,505 records | 1.1 s / 1.1 s |
| Core start with an empty ledger volume (rebuild) until `/readyz` is ready | 20,505 records | 9 s from `helm upgrade` (3 s provisioning the new claim, 4 s from the container's start to the ledger on, then the 5 s readiness probe period) |
| First witnessed checkpoint after the start | 20,506 records | 11 s from the first new record (`checkpointInterval: 10s`) |

## The support bundle

`clearance support-bundle` writes one `tar.gz` for a support case: the doctor checks this release has, the versions, the
names of the settings in the environment with **every value withheld**, and the most recent error and warning lines of a log
you give it. It sends nothing anywhere; read the archive before you send it. Run it where the core runs, so the settings it
lists are the core's and its log lines are scrubbed of the core's values. The image has no shell; the binary is
`/clearance`. Pipe the core's log into it:

```
kubectl logs deploy/<core> --tail=20000 \
  | kubectl exec -i deploy/<core> -- /clearance support-bundle --logs - --out - > support.tar.gz
```

Run elsewhere, it lists that machine's settings, and the log lines are scrubbed only of that machine's values and of the
credential shapes it recognises.

See [the CLI](cli/chain-and-support.md#clearance-support-bundle-beta) for what it collects and how it redacts.
