- `GET /v1/evidence` and its counts for one session or one task no longer scan the whole evidence chain, and neither does
  the lookup of who opened each task, which is part of every read by a person who is not an auditor. On a chain of
  millions of records these reads passed the statement timeout and answered 503 `read failed`. The core builds three small
  partial indexes in the background after it starts (`clearance_evidence_session`, `clearance_evidence_task`,
  `clearance_evidence_session_open`); until they are valid, the reads are as slow as before.
