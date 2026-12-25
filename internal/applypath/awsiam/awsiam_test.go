package awsiam

import (
	"context"
	"net/url"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/jfillman/clearance/internal/applypath"
)

type fakeIAM struct {
	docs  map[string]string
	asked []string
}

func (f *fakeIAM) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	f.asked = append(f.asked, *in.RoleName)
	return &iam.GetRoleOutput{Role: &types.Role{AssumeRolePolicyDocument: aws.String(url.QueryEscape(f.docs[*in.RoleName]))}}, nil
}

const prodOnly = `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
 "Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:example-org/deploy:environment:prod"}}}]}`

const anyBranch = `{"Statement":[{"Sid":"AnyRef","Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
 "Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:example-org/deploy:*"}}}]}`

// Done when 3 (D-11 a): a role whose trust does not name the environment shows failed, against a fixture policy; one
// that names only it shows verified.
func TestApplyPathRoleTrustAgainstFixturePolicies(t *testing.T) {
	f := &fakeIAM{docs: map[string]string{"deploy-prod": prodOnly, "deploy-any": anyBranch}}
	r := &Reader{API: f}
	ctx := context.Background()
	ok := applypath.RoleTrustCheck(ctx, r, "arn:aws:iam::111122223333:role/ci/deploy-prod", "example-org/deploy", "prod")
	if ok.Status != applypath.Verified {
		t.Fatalf("%+v", ok)
	}
	bad := applypath.RoleTrustCheck(ctx, r, "arn:aws:iam::111122223333:role/deploy-any", "example-org/deploy", "prod")
	if bad.Status != applypath.Failed || bad.Detail == "" {
		t.Fatalf("%+v", bad)
	}
	if f.asked[0] != "deploy-prod" || f.asked[1] != "deploy-any" {
		t.Fatalf("asked %v", f.asked)
	}
	if c := applypath.RoleTrustCheck(ctx, nil, "arn:aws:iam::111122223333:role/deploy-prod", "example-org/deploy", "prod"); c.Status != applypath.Claimed {
		t.Fatalf("no reader: %+v", c)
	}
	if _, err := RoleName("deploy-prod"); err == nil {
		t.Fatal("a bare name is not an ARN")
	}
}
