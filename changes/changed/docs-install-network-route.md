- Install docs: an identity provider in the same cluster needs its own rule in `networkPolicy.extraEgress`, an https-only core
  behind an OpenShift Route needs `termination: reencrypt`, and an old init container on OpenShift GitOps is removed in a step of its own.
