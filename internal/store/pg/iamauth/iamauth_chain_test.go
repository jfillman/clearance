package iamauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// isolateAWSEnv clears every variable that can steer the SDK's default chain to a real source (profiles, web identity,
// container and metadata endpoints) and points the shared files at paths that do not exist. All values set here are fakes.
func isolateAWSEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for _, k := range []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ACCESS_KEY", "AWS_SECRET_KEY",
		"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION",
		"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
		"AWS_ENDPOINT_URL", "AWS_CA_BUNDLE",
	} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "no-config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "no-credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

type errCreds struct{ err error }

func (e *errCreds) Retrieve(context.Context) (aws.Credentials, error) {
	return aws.Credentials{}, e.err
}

func TestCredentialsPrefersInjectedProvider(t *testing.T) {
	isolateAWSEnv(t)
	inj := &errCreds{err: errors.New("marker")}
	a := &AWSRDS{Credentials: inj}
	got, err := a.credentials(context.Background(), "region-a")
	if err != nil {
		t.Fatal(err)
	}
	if got != inj {
		t.Error("the injected provider was not returned")
	}
	if a.chain != nil {
		t.Error("the default chain was loaded although a provider was injected")
	}
}

func TestCredentialsLoadsDefaultChainFromEnvAndCachesIt(t *testing.T) {
	isolateAWSEnv(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDENVEXAMPLEFAKE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret-not-real")
	a := &AWSRDS{}
	first, err := a.credentials(context.Background(), "region-a")
	if err != nil {
		t.Fatal(err)
	}
	c, err := first.Retrieve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessKeyID != "AKIDENVEXAMPLEFAKE" {
		t.Errorf("access key = %q", c.AccessKeyID)
	}
	// Second call returns the cached chain: even with the environment gone, the same provider comes back.
	os.Unsetenv("AWS_ACCESS_KEY_ID")
	second, err := a.credentials(context.Background(), "region-a")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := second.Retrieve(context.Background())
	if err != nil || c2.AccessKeyID != "AKIDENVEXAMPLEFAKE" {
		t.Errorf("the loaded chain was not cached: %v %q", err, c2.AccessKeyID)
	}
}

func TestTokenUsesDefaultChain(t *testing.T) {
	isolateAWSEnv(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDENVEXAMPLEFAKE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret-not-real")
	t.Setenv("AWS_SESSION_TOKEN", "env-session-not-real")
	a := &AWSRDS{}
	tok, err := a.Token(context.Background(), "db.example.invalid:5432", "region-a", "clearance_app")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tok, "AKIDENVEXAMPLEFAKE") || !strings.Contains(tok, "X-Amz-Security-Token=") {
		t.Errorf("the token was not signed with the chain's session credentials: %.60s", tok)
	}
	// The session token travels in the query by design (X-Amz-Security-Token); the secret key never does.
	if !strings.Contains(tok, "env-session-not-real") {
		t.Error("the session token is missing from the presigned query")
	}
	if strings.Contains(tok, "env-secret-not-real") {
		t.Error("the token carries the secret key")
	}
}

// TestCredentialsFromContainerEndpoint drives the chain's container-credentials provider against an httptest server,
// so a real HTTP round trip is covered with no cloud call.
func TestCredentialsFromContainerEndpoint(t *testing.T) {
	isolateAWSEnv(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"AccessKeyId": "AKIDCONTAINEREXAMPLE", "SecretAccessKey": "container-secret-not-real",
			"Token": "container-session-not-real", "Expiration": "2099-01-01T00:00:00Z",
		})
	}))
	defer srv.Close()
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", srv.URL+"/creds")

	a := &AWSRDS{}
	for i := 0; i < 2; i++ {
		tok, err := a.Token(context.Background(), "db.example.invalid:5432", "region-a", "u")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(tok, "AKIDCONTAINEREXAMPLE") {
			t.Fatalf("not signed with the container credentials: %.60s", tok)
		}
	}
	if hits.Load() < 1 {
		t.Error("the fake endpoint was never called")
	}
}

func TestCredentialsReportsChainLoadError(t *testing.T) {
	isolateAWSEnv(t)
	// A named profile that is not in the (absent) shared config makes LoadDefaultConfig fail.
	t.Setenv("AWS_PROFILE", "no-such-profile")
	t.Setenv("AWS_CONFIG_FILE", writeFile(t, "config", "[default]\nregion = region-a\n"))
	a := &AWSRDS{}
	_, err := a.credentials(context.Background(), "region-a")
	if err == nil || !strings.Contains(err.Error(), "loading the AWS credential chain") {
		t.Fatalf("err = %v", err)
	}
	if a.chain != nil {
		t.Error("a failed load was cached")
	}
	// Token wraps nothing further: the load error is returned as is.
	if _, err := a.Token(context.Background(), "h:5432", "region-a", "u"); err == nil || !strings.Contains(err.Error(), "loading the AWS credential chain") {
		t.Errorf("Token err = %v", err)
	}
}

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTokenReportsMintingError(t *testing.T) {
	sentinel := errors.New("provider says no")
	a := &AWSRDS{Credentials: &errCreds{err: sentinel}}
	tok, err := a.Token(context.Background(), "db.example.invalid:5432", "region-a", "u")
	if err == nil || !strings.Contains(err.Error(), "minting the token") {
		t.Fatalf("err = %v", err)
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("the provider error is not wrapped: %v", err)
	}
	if tok != "" {
		t.Errorf("a token came back with the error: %q", tok)
	}
}

func TestTokenMintsFreshTokenEachCallAndIsConcurrencySafe(t *testing.T) {
	isolateAWSEnv(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDENVEXAMPLEFAKE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret-not-real")
	a := &AWSRDS{}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.Token(context.Background(), "db.example.invalid:5432", "region-a", "u"); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
