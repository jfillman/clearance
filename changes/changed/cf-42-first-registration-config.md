- The core now writes a `deploy.config` record on the first registration it sees from any principal that registers a change (not only the Argo CD plugin's), in either
  enforcement mode: `enforcement` set, no `previous_enforcement`, result "enforcement is enforce (first registration from
  this principal)". Before, a principal that only ever ran in `enforce` never had its mode on the chain, and the first
  switch record named a previous mode no record showed. A switch still writes one record with both fields; the same mode
  twice writes nothing. A stored config record with no `enforcement` string counts as no record, so the next registration
  writes a first record. No new field. Upgrade note: an existing install gets one `deploy.config` for each registering principal
  with no stored mode, at its first registration after the upgrade, with no previous mode.
