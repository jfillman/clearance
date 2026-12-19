- `clearance restore verify` (beta): checks a restored database before a core starts on it: the chain from genesis, the
  last witnessed checkpoint against the chain, and every witness of the policy against that checkpoint. A restore that
  does not continue from the head the witnesses cosigned is recorded as a chain-suspect marker; an unreachable witness
  fails the check. `--no-witness` checks the chain only, for a deployment without the ledger.
- `clearance support-bundle` (beta): one tar.gz for a support case with the doctor's output, the versions, the setting
  names with every value withheld, and the recent error and warning lines of a log, scrubbed of every setting's value.
- `docs/backup.md`: what to back up (the database, the keys, the witness's state), how to restore, and a restore drill.
