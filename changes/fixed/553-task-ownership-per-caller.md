- The `session-reader` role keys task ownership on the pair (verified caller, `task_id`). Before, whichever caller opened
  a `task_id` first owned it, so one gateway could take another's task by guessing its id. Now two callers that use the
  same id have two separate tasks, and a session reader sees only the records that name it as their caller. Choose task
  and session ids at random, at least 128 bits (for example 32 hex characters). The core builds one more index,
  `clearance_evidence_session_open_caller`, in the background after the upgrade.
