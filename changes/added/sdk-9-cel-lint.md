- Beta: the CEL library for subject kinds (`glob`, `diffPointers`, `allUnder`, `sha256`, `redact`) and `kinds.Parse` now
  compiles every rule and checks each rule's operational classes (a kind whose CEL does not compile is refused);
  `clearance kinds lint <pack>` and `clearance gate test --kind <pack> --input <description>` check and run a kind pack
  offline; `POST /v1/clearance-policy/explain` answers the tier and every firing rule for a `manifest-tree` or
  `terraform-plan` change description without registering anything. `tests` in `schemas/kind.schema.json` is unchanged.
