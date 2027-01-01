- `clearance verify` and `clearance verify --statement` look for the log's signature and the witnesses' countersignatures by key, each
  among its own keys. A witness that an issuer declares independent by name counts when exactly one key of the witness policy has that
  name. A key given twice counts once.
