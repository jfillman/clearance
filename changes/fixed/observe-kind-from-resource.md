- observe-k8s: a rule that names a kind (noise rules, `rules.extraNoise`, the Crossplane composite and composed kinds,
  controller children, governed scopes) now matches a custom resource's audit events that do not carry the kind (a
  Metadata-level event, a patch, a status update), by the resource being a plural of the kind (`rolloutwatches` is a
  `RolloutWatch`, `policies` a `Policy`). Before, the kind guessed from the resource was misspelt (`Rolloutwatche`) and such
  writes were recorded out-of-band. A guessed kind is now the resource made singular, and the assessment and exception
  name the resource and its group (`rolloutwatches.widgets.example.com/<namespace>/<name>`).
