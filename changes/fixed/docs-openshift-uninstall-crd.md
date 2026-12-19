- `docs/install-openshift.md` Uninstall step 3: the agent chart installs the `ClearanceGrant` CRD with
  `helm.sh/resource-policy: keep`, so `helm uninstall` leaves it; the step no longer says the CRD was applied by hand.
