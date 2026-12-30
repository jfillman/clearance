- Argo CD gate: in a protected namespace, a change to the application's own Namespace (a label or an annotation, for example) is now
  held to the grant like every other object, by a new policy and binding, `clearance-protected-namespace`. With `gate.enforce: true`
  a sync with such a change is refused until the change is cleared, and Argo CD's retry then applies it; with `false` it is admitted with a warning.
  **Upgrade the agent first** if you render the policies yourself: an older agent's grant does not list the Namespace, so a cleared change to it is
  refused until the new agent has written its grants. [What it covers and what it does not](https://github.com/jfillman/clearance/blob/main/docs/gate/argo-design.md#g-argo-2-the-grant-and-the-admission-policy-built).
