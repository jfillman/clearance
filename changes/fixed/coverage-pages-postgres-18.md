- On PostgreSQL 18, the coverage statement (`GET /v1/coverage?scope=`) could be slow when one scope holds most of the
  records: some of its reads went through the records of every kind. The answers were right. It was not seen on 15 and 17.
