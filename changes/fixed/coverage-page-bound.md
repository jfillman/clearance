- `GET /v1/coverage` no longer times out on a large evidence chain, for a recent window or one that ended long ago. Each
  page of a statement's records read the scope's whole window again and sorted it, and the last page walked the scope's
  history back to the first record. Every page now stays between two bounds on `seq`, taken from `written_at` one hour
  before and after the window, and reads one index. The answer is unchanged.
