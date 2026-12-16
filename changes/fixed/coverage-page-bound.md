- `GET /v1/coverage` no longer times out on a large evidence chain. Each page of a statement's records read the scope's
  whole window again and sorted it, and the last page walked the scope's history back to the first record. Every page now
  stops at a lower bound on `seq`, taken from `written_at` one hour before the window. The answer is unchanged.
