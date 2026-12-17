- Chart `clearance-argocd-agent`: the admission policy's exemption for the wait Job now accepts `waitJob.previousImage` as
  well as `waitJob.image`, as the grant-expiry webhook and the agent's exception scan already did. A wait Job rendered
  before an upgrade changed the image got a warning from the policy, and was refused with `gate.enforce: true`. Every other
  condition of the exemption is unchanged; with `waitJob.previousImage` empty the policy renders as before, and with
  `waitJob.image` empty there is still no exemption. With `admission.enabled`, a character in `waitJob.previousImage` that
  the policy will not embed in an expression now fails the render, as for the other `waitJob` values. An installer that
  renders the policy itself from `providers/argocd/crd/admission.yaml` finds a placeholder for the previous image there.
