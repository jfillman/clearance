- **Some registrations that the gate accepted are refused now** (`POST /v1/clearances`). Nothing is stored for a refused one:
  - a `definition` together with a non-empty `objects` (400);
  - a saved Terraform plan registered again with other resources, actions, fields or another `targeted`, or for a protected environment
    after it was cleared for one that is not protected (`DG-CHANGE-MISMATCH`, 409);
  - a registration whose change id belongs to a stored change of another kind, or to the release of another agent (`DG-CHANGE-MISMATCH`, 409);
  - from a verifier named `app-<app>-cicd/<sa>`: a definition release of another app, or again a stored plan for another app that no
    verifier of `<app>` registered first (`DG-VERIFIER-APP`, 403).

  [What to do for each, and how to look for such callers before the upgrade](docs/upgrade/notes-by-release.md#registrations-refused).
