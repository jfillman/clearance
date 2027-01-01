- Deployment gate: a registration is answered only by a stored change of its own kind. A definition release and a manifest tree of the
  same commit, app, environment and cluster have one change id; the second of the two is now refused (`DG-CHANGE-MISMATCH`, 409) and
  changes nothing. Register them from different commits or for different environments.
- Deployment gate: a verifier named `app-<app>-cicd/<sa>` registers definition releases for its own app only (`DG-VERIFIER-APP`, 403), as
  manifest trees and described changes, and a new head that it registers supersedes only its own app's changes and those its app's verifiers registered. An older change of an
  app that a new head no longer touches stays until it expires. Every other registrar, such as the Argo CD plugin or one CI account for
  all apps, works as before, and so does every verifier with `gate.verifierAppBinding: "off"`.
- Deployment gate: when a registration sent again changes the decision on a holding change (its state, its tier or who must clear it),
  a `deploy.request` record names the verifier that sent it ([the change id](docs/gate/subjects.md#the-change-id)).
