package iamauth

import (
	"context"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

// fakeCreds are static and invented; nothing here reaches AWS (the presigner signs locally).
func fakeCreds() aws.CredentialsProvider {
	return credentials.NewStaticCredentialsProvider("AKIDEXAMPLEEXAMPLE", "example-secret-key-not-real", "")
}

func TestAWSRDSTokenHasTheSDKShape(t *testing.T) {
	src := &AWSRDS{Credentials: fakeCreds()}
	tok, err := src.Token(context.Background(), "db.example.invalid:5432", "region-a", "clearance_app")
	if err != nil {
		t.Fatal(err)
	}
	// BuildAuthToken's own shape: the endpoint first, no scheme, the connect action, the user, a SigV4 query.
	if !strings.HasPrefix(tok, "db.example.invalid:5432?") {
		t.Fatalf("the token does not start with the endpoint: %.40s", tok)
	}
	q, err := url.ParseQuery(strings.TrimPrefix(tok, "db.example.invalid:5432?"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"Action": "connect", "DBUser": "clearance_app", "X-Amz-Algorithm": "AWS4-HMAC-SHA256"}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	for _, k := range []string{"X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-SignedHeaders", "X-Amz-Signature"} {
		if q.Get(k) == "" {
			t.Errorf("the token has no %s", k)
		}
	}
	if !strings.Contains(q.Get("X-Amz-Credential"), "/region-a/rds-db/aws4_request") {
		t.Errorf("credential scope = %q", q.Get("X-Amz-Credential"))
	}
	if strings.Contains(tok, "example-secret-key-not-real") {
		t.Error("the token carries the secret key")
	}
}

func TestAWSRDSRefusesMissingInputs(t *testing.T) {
	src := &AWSRDS{Credentials: fakeCreds()}
	for _, c := range [][3]string{{"", "region-a", "u"}, {"h:5432", "", "u"}, {"h:5432", "region-a", ""}} {
		if _, err := src.Token(context.Background(), c[0], c[1], c[2]); err == nil {
			t.Errorf("%v: no error", c)
		}
	}
}

func TestNewSelectsByName(t *testing.T) {
	for _, n := range []string{"", ProviderAWSRDS} {
		s, err := New(n)
		if err != nil {
			t.Fatalf("%q: %v", n, err)
		}
		if _, ok := s.(*AWSRDS); !ok {
			t.Errorf("%q: %T", n, s)
		}
	}
	if _, err := New("other"); err == nil || !strings.Contains(err.Error(), "unknown provider") {
		t.Errorf("unknown provider: %v", err)
	}
}

func TestRegionFromHost(t *testing.T) {
	for host, want := range map[string]string{
		"db.example.eu-west-9.rds.amazonaws.com":             "eu-west-9",
		"db.cluster-example.us-gov-west-1.rds.amazonaws.com": "us-gov-west-1",
		"db.example.cn-north-1.rds.amazonaws.com.cn":         "cn-north-1",
		"db.example.invalid":                                 "",
		"10.0.0.5":                                           "",
		"eu-west-9.rds.amazonaws.com":                        "",
	} {
		if got := RegionFromHost(host); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
}

// TestOnlyIamauthImportsTheAWSSDK is the isolation rule (the plan, section 4.5): nothing else in the module imports the
// AWS SDK, so a core that never sets database.auth=iam links no SDK code path of its own.
func TestOnlyIamauthImportsTheAWSSDK(t *testing.T) {
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skip("not in the module tree")
	}
	self := filepath.Join(root, "internal", "store", "pg", "iamauth")
	// SDK-10 (D-11 a): clearance doctor gate's IAM trust reader is the one other package that may.
	doctorIAM := filepath.Join(root, "internal", "applypath", "awsiam")
	var seen int
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" || (strings.HasPrefix(n, ".") && p != root) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), `"github.com/aws/`) && filepath.Dir(p) != self && filepath.Dir(p) != doctorIAM {
			t.Errorf("%s imports the AWS SDK; only internal/store/pg/iamauth and internal/applypath/awsiam may", p)
		}
		seen++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 50 {
		t.Fatalf("walked %d Go files: the check is vacuous", seen)
	}
}
