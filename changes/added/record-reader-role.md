- Beta: the `record-reader` role for service accounts (`CLEARANCE_API_RECORD_READERS`, chart `api.recordReaders`,
  default empty) reads every evidence record by `GET /v1/stream?types=records` and nothing else, so a program that
  follows the chain needs no auditor credential. A record stream that an auditor or a record reader opens with no
  `Last-Event-ID` or `after` now begins with a line `id: <seq>`, with no event or data: the head it starts from.
  clearance-api contract 1.6.0.
