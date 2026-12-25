- The Go modules of the AWS SDK (`aws-sdk-go-v2` 1.51.1) and `github.com/coder/websocket` (1.8.17) are updated. With
  `database.auth=iam`, a failed refresh of the pod's AWS credentials now shows differently. When their source (such as STS
  or the EKS Pod Identity agent) cannot be reached, the SDK goes on using the credentials it has, even after they expire,
  and tries again after 60 to 90 seconds once they have expired. New connections then fail because the database refuses the
  sign-in; before, the error was `iamauth: minting the token: failed to refresh cached credentials`. If the database
  suddenly refuses IAM sign-ins, check that the pod can still get its AWS credentials.
