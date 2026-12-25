- The Go modules of the AWS SDK (`aws-sdk-go-v2` 1.51.1) and `github.com/coder/websocket` (1.8.17) are updated. With
  `database.auth=iam`, the pod's AWS credentials are now refreshed earlier. When the source of the credentials cannot be
  reached, credentials that are still valid go on being used. When they have expired, new database connections fail with
  `the AWS credentials expired at <time> and could not be refreshed`, and the log has the reason as a warning. The next
  try then comes after at least 60 seconds: up to 90 seconds when the credentials have expired, up to 10 minutes when
  they are valid for longer. When AWS STS refuses the role itself, for example with `AccessDenied`, new database
  connections fail with that error at the first refresh, also while the old credentials are still valid.
