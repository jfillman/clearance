- `GET /v1/coverage` for a window in the past no longer fails with `503 {"error": "read failed"}`: the health look-back
  before the window was bounded only below, so it read every health record written since the window (past the
  statement timeout for a window two weeks back on a chain of millions of records). It is now bounded above by seq too,
  and a past window costs what a recent one does.
