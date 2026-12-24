- A held model change from the Argo CD plugin names the model it replaces (CF-43). Registration records
  (`deploy.request`, `deploy.recorded`) carry an optional `serving_models` member: per `InferenceService` of the change,
  its key and each model field's new value, redacted. A plugin registration of a pushed commit fills the `from` of an
  added `InferenceService` from the newest admitted registration of a pushed commit of the same target that names that
  object (a pull request's check and a denied registration are not read), so its reason reads `model changed from
  "…/v2" to "…/v3" (…; from the model last registered, ch-…)` and no longer only `model is "…/v3"`. A record-only
  record's `would_have` gains `reasons`, the reason texts at its tier, so it says which model it would hold. A
  verifier's own `from` is never replaced. Evidence schema revision 14 adds `serving_models` and `would_have.reasons`,
  both additive. A new store read, `LatestModel`, bounded to the target's newest 500 registration records that carry
  `serving_models` (`store.LatestModelWindow`): an object named only further back reads as none, and the reason says
  `model is`.
- **Upgrade note (CF-43): one more index is built in the background.** After the upgrade the core builds a partial index,
  `clearance_evidence_serving_models`, on `clearance_evidence` in the background after it starts (`CREATE INDEX
  CONCURRENTLY`, as `clearance_evidence_config`: no write is held and nothing needs to be done). Until it is valid, the
  read a plugin registration of an `InferenceService` makes walks the evidence chain, so on a long chain such
  registrations are slower for that time. A core rolled back to an earlier release ignores the index; drop it by hand if
  you want it gone (`DROP INDEX CONCURRENTLY clearance_evidence_serving_models`).
