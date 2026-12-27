- The core measures how much evidence it is sent, and refuses nothing for its size. New metrics: `clearance_record_size_bytes`,
  `clearance_sender_hour_size_bytes`, `clearance_sender_hour_untracked_total` and `clearance_change_size_bytes`. When one record
  is over 1 MiB, or all records of one signed-in caller in an hour are over 64 MiB, the core logs a line that names the sender,
  the kind of record and the size. `CLEARANCE_EVIDENCE_WARN_RECORD_BYTES` and `CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES` (chart
  `core.evidenceWarn.recordBytes` and `.senderHourBytes`) change the two sizes; `0` turns each off.
