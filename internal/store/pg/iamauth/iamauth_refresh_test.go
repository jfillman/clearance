package iamauth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
)

// refreshing is a credential source whose first call gives credentials and whose later calls fail, such as STS or the
// EKS Pod Identity agent when it cannot be reached. It takes part in the SDK's refresh lifecycle, as those do.
type refreshing struct {
	first aws.Credentials
	calls int
}

func (r *refreshing) UsesRefreshLifecycle() bool { return true }

func (r *refreshing) Retrieve(context.Context) (aws.Credentials, error) {
	r.calls++
	if r.calls > 1 {
		return aws.Credentials{}, errors.New("source not reached")
	}
	return r.first, nil
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&b, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &b
}

// The SDK's cache returns expired credentials without an error when their refresh fails. No token is signed with them.
func TestTokenRefusesExpiredCredentials(t *testing.T) {
	logged := captureLog(t)
	expires := time.Now().Add(2 * time.Second)
	src := &refreshing{first: aws.Credentials{AccessKeyID: "AKIDEXAMPLEEXAMPLE", SecretAccessKey: "example-secret-key-not-real", CanExpire: true, Expires: expires}}
	a := &AWSRDS{Credentials: aws.NewCredentialsCache(src)}
	mint := func() (string, error) {
		return a.Token(context.Background(), "db.example.invalid:5432", "region-a", "u")
	}
	if tok, err := mint(); err != nil || tok == "" {
		t.Fatalf("with fresh credentials: token %v, err %v", tok != "", err)
	}
	time.Sleep(time.Until(expires) + 10*time.Millisecond)
	for i := 1; i <= 2; i++ { // the second time the SDK waits before it asks the source again
		tok, err := mint()
		if tok != "" {
			t.Fatalf("try %d: a token was signed with expired credentials", i)
		}
		if err == nil || !strings.Contains(err.Error(), "expired at "+expires.UTC().Format(time.RFC3339)) {
			t.Fatalf("try %d: err = %v", i, err)
		}
		if strings.Contains(err.Error(), "AKIDEXAMPLE") {
			t.Errorf("try %d: the error names the access key: %v", i, err)
		}
	}
	if src.calls != 2 {
		t.Errorf("the source was called %d times, want 2", src.calls)
	}
	if n := strings.Count(logged.String(), "source not reached"); n != 1 {
		t.Errorf("the reason was logged %d times, want once: %s", n, logged)
	}
	if strings.Contains(logged.String(), "AKIDEXAMPLE") || strings.Contains(logged.String(), "not-real") {
		t.Errorf("the log has a credential: %s", logged)
	}
}

// Credentials that are still valid go on being used when an early refresh fails.
func TestTokenUsesValidCredentialsWhenTheRefreshFails(t *testing.T) {
	logged := captureLog(t)
	src := &refreshing{first: aws.Credentials{AccessKeyID: "AKIDEXAMPLEEXAMPLE", SecretAccessKey: "example-secret-key-not-real", CanExpire: true, Expires: time.Now().Add(30 * time.Second)}}
	a := &AWSRDS{Credentials: aws.NewCredentialsCache(src)}
	for i := 1; i <= 3; i++ {
		if tok, err := a.Token(context.Background(), "db.example.invalid:5432", "region-a", "u"); err != nil || tok == "" {
			t.Fatalf("try %d: token %v, err %v", i, tok != "", err)
		}
	}
	if src.calls != 2 || !strings.Contains(logged.String(), "source not reached") {
		t.Fatalf("no failed refresh happened (%d calls), so this shows nothing: %s", src.calls, logged)
	}
}

// refusingSTS gives credentials once and then refuses the role, as STS does when its trust policy no longer names the pod.
type refusingSTS struct{ calls int }

func (r *refusingSTS) AssumeRoleWithWebIdentity(context.Context, *sts.AssumeRoleWithWebIdentityInput, ...func(*sts.Options)) (*sts.AssumeRoleWithWebIdentityOutput, error) {
	r.calls++
	if r.calls > 1 {
		return nil, &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized to assume the role"}
	}
	return &sts.AssumeRoleWithWebIdentityOutput{Credentials: &types.Credentials{
		AccessKeyId: aws.String("AKIDEXAMPLEEXAMPLE"), SecretAccessKey: aws.String("example-secret-key-not-real"),
		SessionToken: aws.String("example-session-not-real"), Expiration: aws.Time(time.Now().Add(4 * time.Minute)),
	}}, nil
}

type identityToken struct{}

func (identityToken) GetIdentityToken() ([]byte, error) { return []byte("example-token-not-real"), nil }

// A refusal is not a source that cannot be reached: the SDK returns it at once, although the credentials it has are valid.
func TestTokenReportsARefusedRefreshWhileTheCredentialsAreValid(t *testing.T) {
	src := &refusingSTS{}
	a := &AWSRDS{Credentials: aws.NewCredentialsCache(
		stscreds.NewWebIdentityRoleProvider(src, "arn:aws:iam::111122223333:role/example", identityToken{}))}
	mint := func() (string, error) {
		return a.Token(context.Background(), "db.example.invalid:5432", "region-a", "u")
	}
	if tok, err := mint(); err != nil || tok == "" {
		t.Fatalf("with fresh credentials: token %v, err %v", tok != "", err)
	}
	tok, err := mint()
	if src.calls != 2 {
		t.Fatalf("no refresh happened (%d calls), so this shows nothing", src.calls)
	}
	if tok != "" || err == nil || !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("token %v, err = %v", tok != "", err)
	}
	if strings.Contains(err.Error(), "expired at") {
		t.Errorf("the error says that the credentials expired, and they are valid: %v", err)
	}
}

// With no credentials yet, a source that cannot be reached is an error with the reason.
// `clearance doctor gate` (internal/applypath/awsiam) always starts like this: its cache is new in each run.
func TestTokenReportsTheReasonWhenThereAreNoCredentialsYet(t *testing.T) {
	a := &AWSRDS{Credentials: aws.NewCredentialsCache(&refreshing{calls: 1})}
	tok, err := a.Token(context.Background(), "db.example.invalid:5432", "region-a", "u")
	if tok != "" || err == nil || !strings.Contains(err.Error(), "source not reached") {
		t.Fatalf("token %v, err = %v", tok != "", err)
	}
}
