- Every gate refusal that carries a `rule` now also carries an optional `docs` field: the address of that code's page
  (`https://docs.clearancehq.dev/e/DG-UNBOUND/`). Additive in `GateErrorBody` of `contract/clearance-core.json`, in the Go
  client's `APIError.Docs` and the Python client's `CoreRequestError.docs`; absent when the rule has no page. Every error
  and refusal code has a page under `/e/` on the docs site.
