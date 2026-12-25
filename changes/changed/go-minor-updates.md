- The Go modules of the AWS SDK (`aws-sdk-go-v2` 1.51.1) and `github.com/coder/websocket` (1.8.17) are updated. With
  `database.auth=iam`, the pod's AWS credentials are now refreshed earlier, and credentials that are still valid go on being
  used when a refresh fails. When they have expired and cannot be refreshed, new database connections fail with
  `the AWS credentials expired at <time> and could not be refreshed`, and the log has the reason as a warning. After a
  failed refresh the next try comes after at least 60 seconds: up to 90 seconds when the credentials have expired, up to
  10 minutes when they are valid for longer.
