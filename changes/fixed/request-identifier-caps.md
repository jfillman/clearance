- **Requests with longer identifiers are now refused.** `POST /access/v1/evaluation` accepts, in bytes of UTF-8, at most
  512 for `resource.id` and agent names, 2048 for `subject.id` and other principals, 256 for session and task ids and
  4096 for `context.hold.reason`; `POST /v1/clearances` and `POST /v1/provenance` accept at most 512 for `repo`. A longer
  value is a `400`, and from a `foreign` provider a recorded deny (`unparsable-request`) that gives the field, its length
  and the cap. This includes later calls of a session already open with a longer id: open a new session with a shorter
  one. Existing records are unaffected ([agent-path.md](docs/agent-path.md)).
- A `foreign` refusal for a `resource.id` over its cap keeps the request's `subject.id` as the record's `principal`.
- A message over 8192 bytes of UTF-8 is cut on a character boundary and ends with
  `[cut: the message was longer than 8192 bytes]`, in the answer and in the record: a decision's message and a change
  refusal's. In a record-only registration's record, `would_have`'s rule, text and reasons are cut the same way, the
  reasons as one list: whole entries are kept while they fit, the next is cut and the rest are left out.
- `effect.repo` on `POST /v1/decisions/{id}/outcome` is at most 512 bytes and `owner` on `POST /v1/clearances` at most
  200; a longer value is a `400`.
- `POST /v1/records` answers an identifier too long to be indexed with a `400` that names the field where the database
  does, not a `503`; nothing is recorded.
