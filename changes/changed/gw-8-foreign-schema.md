- **The published request schema of `POST /access/v1/evaluation` covers the foreign profile (GW-8).** In
  `contract/clearance-core.json` the request body is now `anyOf` the native shape (`DecideEvaluationRequest`, closed:
  the core refuses an unknown member, as before) and the foreign AuthZEN shape (`DecideForeignRequest`, open: the core
  ignores a member it does not know, so a body that mixes both is accepted from a provider registered with
  `profile: foreign`, as it always was). The foreign branch requires what `DecodeForeign` requires: `subject.id`,
  `action.name`, and `resource.id` unless the action is an MCP protocol method. Nothing the core accepts or refuses
  changes, and the evidence schema stays at revision 12. The generated clients' surface grows and no existing model
  changes: the Python client gains `ForeignRequest` (with `ForeignSubject`, `ForeignAction`, `ForeignEntity` and
  `ForeignArgs`), and the Go client gains `ForeignRequest` (and its parts) and `Client.EvaluateForeign`. `EvaluationRequest` and
  `Client.Evaluate` are as they were; there is no union model.
