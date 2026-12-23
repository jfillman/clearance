- `POST /v1/clearance-policy/explain` decides protection the way registration does: an app/environment pair the
  cluster's agent reported is protected even when `CLEARANCE_PROTECTED_ENVIRONMENTS` does not name it, and a store
  that cannot be read counts as protected. Explain read the static list alone, so it could answer "unprotected, tier
  0" for a change the gate would hold.
