- **The Argo CD agent writes no grant in a protected namespace from a clearance that does not fit it**: one that the core gave without a
  check because it does not protect the environment, or one for another environment than the namespace's `<domain>/environment` label
  says. A grant that is there already from such a clearance is removed, and with `Deny` admission then refuses the objects. The agent logs
  why and posts one `deploy.exception` (`attempted-refused`) that names the change. It also warns about each protected namespace without
  the label, where it compares no environment. An install with an empty `gate.protectedEnvironments` protects every environment and is
  concerned only by the label. Every grant pass now lists the protected namespaces. Without the right to `list` namespaces the agent writes
  no new grant and the existing ones run out. The chart's role has always had it; an install with its own role must check it. For a tier 0
  change the agent asks clearance-api whether the core protects the environment. **An agent in another cluster must be able to read
  `/v1/clearances/<id>` of clearance-api: open that path before the upgrade**, or tier 0 changes get no new grant in its
  protected namespaces. **Before the
  upgrade**, if a namespace that you labelled as protected is in an environment that is not on the list, correct the list and then make a
  commit that changes the rendered tree: [the command that finds them](docs/upgrade/notes-by-release.md#grant-fits-namespace).
