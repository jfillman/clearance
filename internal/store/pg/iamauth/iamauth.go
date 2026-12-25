// Package iamauth mints database authentication tokens (database.auth=iam, docs/core.md, Database authentication).
//
// A TokenSource turns "this endpoint, this region, this user" into a short-lived token that the database accepts as the
// password. The interface is what keeps the pool code independent of any one cloud: a second provider is a second
// TokenSource, selected by name (CLEARANCE_DB_IAM_PROVIDER), with no change to the pools.
//
// This package and internal/applypath/awsiam (clearance doctor gate's IAM trust read, SDK-10) are the only ones in the
// module that import the AWS SDK (TestOnlyIamauthImportsTheAWSSDK checks it); here the SDK is reached only for the
// aws-rds provider, only when database.auth=iam. A token is never cached, written or
// logged: Token returns one and keeps no copy.
package iamauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
	"github.com/aws/smithy-go/logging"
	"github.com/aws/smithy-go/middleware"
)

// TokenSource mints a database token. endpoint is "host:port" of the server the connection is for; region is where the
// token is scoped (the caller resolves it: CLEARANCE_DB_IAM_REGION or RegionFromHost); user is the database role.
//
// An implementation must return a token valid now, must not cache one across calls (each physical connection mints its
// own), and must not put the token in an error.
type TokenSource interface {
	Token(ctx context.Context, endpoint, region, user string) (string, error)
}

// ProviderAWSRDS is the name of the AWS provider.
const ProviderAWSRDS = "aws-rds"

// DefaultProvider is used when CLEARANCE_DB_IAM_PROVIDER is unset.
const DefaultProvider = ProviderAWSRDS

// Providers lists the provider names New accepts.
func Providers() []string { return []string{ProviderAWSRDS} }

// New returns the provider called name. It does not touch the network or the credential chain: the aws-rds provider
// loads the default chain on its first Token call.
func New(name string) (TokenSource, error) {
	switch name {
	case ProviderAWSRDS, "":
		return &AWSRDS{}, nil
	}
	return nil, fmt.Errorf("iamauth: unknown provider %q (known: %v)", name, Providers())
}

// AWSRDS mints an RDS IAM authentication token: a SigV4-presigned "connect" request (15 minutes), signed locally with
// the SDK's default credential chain (environment, shared config, web identity / pod-level role binding, instance or
// container role). Signing makes no network call of its own; resolving the chain's credentials may (STS, a metadata
// endpoint), which is the SDK's refresh and is not ours to cache or log.
type AWSRDS struct {
	// Credentials, when set, replaces the default chain (tests use static fake credentials).
	Credentials aws.CredentialsProvider

	mu    sync.Mutex
	chain aws.CredentialsProvider // the loaded default chain: the SDK caches and refreshes credentials, not tokens
}

var _ TokenSource = (*AWSRDS)(nil)

func (a *AWSRDS) credentials(ctx context.Context, region string) (aws.CredentialsProvider, error) {
	if a.Credentials != nil {
		return a.Credentials, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.chain != nil {
		return a.chain, nil
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithDefaultRegion(region)) // the SDK's own region, if any, wins
	if err != nil {
		return nil, fmt.Errorf("iamauth: loading the AWS credential chain: %w", err)
	}
	a.chain = cfg.Credentials
	return a.chain, nil
}

// sdkLog passes the SDK's warning about a failed refresh, with its reason, to the log: Token's error cannot name the
// reason, because the cache returns no error then. The reason is the source's own error, the same text that Token returns
// when there are no credentials yet. The SDK writes one for each try, at least a minute apart.
var sdkLog = logging.LoggerFunc(func(level logging.Classification, format string, v ...interface{}) {
	if level == logging.Warn {
		slog.Warn("iamauth: AWS SDK: " + fmt.Sprintf(format, v...))
	}
})

// Token implements TokenSource.
func (a *AWSRDS) Token(ctx context.Context, endpoint, region, user string) (string, error) {
	if endpoint == "" || region == "" || user == "" {
		return "", errors.New("iamauth: aws-rds needs an endpoint, a region and a user")
	}
	creds, err := a.credentials(ctx, region)
	if err != nil {
		return "", err
	}
	// When a refresh fails, the SDK's cache goes on returning the credentials it has, also after they expired. A token
	// signed with expired credentials is refused by the database, which names no cause: refuse here instead. The token is
	// signed with exactly the credentials checked, not with a second read of the cache.
	c, err := creds.Retrieve(middleware.SetLogger(ctx, sdkLog))
	if err != nil {
		return "", fmt.Errorf("iamauth: minting the token: %w", err)
	}
	if c.Expired() {
		return "", fmt.Errorf("iamauth: minting the token: the AWS credentials expired at %s and could not be refreshed; "+
			"check the pod's credential source", c.Expires.UTC().Format(time.RFC3339))
	}
	checked := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return c, nil })
	tok, err := auth.BuildAuthToken(ctx, endpoint, region, user, checked)
	if err != nil {
		return "", fmt.Errorf("iamauth: minting the token: %w", err)
	}
	return tok, nil
}

// rdsHost matches an RDS or Aurora endpoint's region label: <name>.<id>.<region>.rds.amazonaws.com (and the .cn form).
var rdsHost = regexp.MustCompile(`\.([a-z]{2,}(?:-[a-z]+)+-[0-9]+)\.rds\.amazonaws\.com(?:\.cn)?$`)

// RegionFromHost returns the region an RDS endpoint host name carries, or "" when it carries none (a proxy name, a
// private DNS alias, an address): the caller then needs CLEARANCE_DB_IAM_REGION.
func RegionFromHost(host string) string {
	if m := rdsHost.FindStringSubmatch(host); m != nil {
		return m[1]
	}
	return ""
}
