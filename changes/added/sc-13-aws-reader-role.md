- The AWS collector can assume a **reader role** in the account it observes (beta, off by default), so that account trusts a
  role with an external id and needs no identity provider for the cluster. Chart `aws.reader.roleARN` and `.externalId`, and
  `aws.trailReader.*` for the logging account in place of `aws.trailRoleARN`; `aws.roleARN` is then the collector's own identity.
  A role that cannot be assumed is never replaced by the own identity: the new health check `role-assumed` fails and the
  account is blind on the next health record. Commercial AWS Regions only: a reader role in GovCloud (US) or China is refused.
  `ruleRegions` checks the EventBridge rules and the Config recorder in several
  regions. **If you pin `image.tag`:** the image must be this release or newer before you set `aws.reader`; an older image ignores
  it and reads with its own identity. See [Onboarding an account](docs/observe-aws.md#onboarding-an-account).
