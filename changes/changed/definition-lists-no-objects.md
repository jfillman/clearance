- Deployment gate: a release of an agent's definition lists no objects. `POST /v1/clearances` with a `definition` and a non-empty `objects`
  is refused (400), as it is for a Terraform plan and a described change. Leave `objects` out or send an empty list. Register manifests
  as a change of their own.
