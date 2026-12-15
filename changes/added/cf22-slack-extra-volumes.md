- **`slack.extraVolumes` and `slack.extraVolumeMounts` (CF-22).** The chart's clearance-slack Deployment takes extra volumes and
  mounts, rendered after its own as `core` and `api` render theirs. Both default to empty and the default render does not change.
  Use them to give slack a file for one purpose (for example a CA bundle that `SSL_CERT_FILE` in `slack.extraEnv` points at) without
  widening `slack.tls.caConfigMap`, which is the trust for slack's calls to the core and the api (`docs/slack.md`).
