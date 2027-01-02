- On PostgreSQL 18, the coverage statement (`GET /v1/coverage?scope=`) could be slow when one scope holds most of the
  records: some of its reads went through the records of every kind. The answers were right. PostgreSQL 15 to 17 were not
  affected.
