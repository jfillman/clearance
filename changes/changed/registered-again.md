- Deployment gate: a saved Terraform plan has one list of resources. A registration of the same plan that lists other resources, actions or
  fields, or says another `targeted`, is refused (`DG-CHANGE-MISMATCH`, 409) and the stored change stays as it is. Make a new plan when
  the first description was wrong, for example without `--targeted`. The same plan for another app, environment or cluster is judged for
  the target it was registered for first, and a plan that was cleared for an environment that is not protected does not answer for a
  protected one.
- Deployment gate: a registration with a placeholder tree (an empty or a failed render) does not change a holding change that has a
  rendered tree. It is answered with the change as it stands, approvals included. A change that is held on a
  placeholder still takes a rendered tree ([placeholders](docs/gate/subjects.md#the-manifest-tree-digest-built)).
- Deployment gate: a verifier named `app-<app>-cicd/<sa>` may register a stored Terraform plan again only when the plan is for its own app
  or a verifier of the same app registered it first (`DG-VERIFIER-APP`, 403). It may still register a new plan for any app. Every other registrar,
  and every one with `gate.verifierAppBinding: "off"`, works as before.
- Deployment gate: a definition release is answered only by a stored release of the same agent. The releases of two agents of one app
  from one commit to one environment have one change id, and the second is now refused (`DG-CHANGE-MISMATCH`, 409). Release each agent
  from a pull request of its own.
