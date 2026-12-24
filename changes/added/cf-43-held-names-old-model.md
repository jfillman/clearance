- A held model change from the Argo CD plugin names the model it replaces (CF-43). Registration records
  (`deploy.request`, `deploy.recorded`) carry an optional `model` member: per `InferenceService` of the change, its key
  and each model field's new value, redacted. A plugin registration of a pushed commit fills the `from` of an added
  `InferenceService` from the target's last registration that names it, so its reason reads `model changed from "…/v2"
  to "…/v3" (…; from the model last registered, ch-…)` and no longer only `model is "…/v3"`. A record-only record's
  `would_have` gains `reasons`, the reason texts at its tier, so it says which model it would hold. A verifier's own
  `from` is never replaced. A new store read, `LatestModel`, with the background index `clearance_evidence_model`.
