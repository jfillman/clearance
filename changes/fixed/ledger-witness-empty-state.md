- clearance-witness: a witness with no saved state now accepts the first checkpoint it is sent, including an empty
  log's (size 0). Before, it refused an empty log's checkpoint as a different tree of the same size, so a fresh
  install with no records reported the ledger `witness-rejected` (`holding: true`, `ClearanceLedgerStalled`
  pending) until the first record. A different root at a size the witness has stored is still refused.
