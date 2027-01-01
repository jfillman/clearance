- `clearance verify --statement` no longer fails a statement made before 0.64.0 because it does not list the coverage state
  `recorded-not-gated`. A state that the statement does not list and that has no record is no difference. One that has a record is.
