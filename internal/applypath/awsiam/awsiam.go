// Package awsiam reads an IAM role's trust policy for `clearance doctor gate`'s role-trust check (SDK-10, D-11 a):
// iam GetRole, with the default AWS credential chain or through a read-only role it assumes. It is one of the two
// packages in the module that import the AWS SDK (internal/store/pg/iamauth is the other), and only the doctor
// reaches it. It reads; it never writes, and it never caches a credential.
package awsiam

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// GetRoleAPI is the one IAM call the reader makes.
type GetRoleAPI interface {
	GetRole(ctx context.Context, in *iam.GetRoleInput, opts ...func(*iam.Options)) (*iam.GetRoleOutput, error)
}

// Reader reads trust policies.
type Reader struct{ API GetRoleAPI }

// New is a Reader on the default credential chain; with readRole, the reader assumes that role first (a read-only
// role that may only iam:GetRole).
func New(ctx context.Context, readRole string) (*Reader, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	if readRole != "" {
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), readRole,
			func(o *stscreds.AssumeRoleOptions) { o.RoleSessionName = "clearance-doctor-gate" }))
	}
	return &Reader{API: iam.NewFromConfig(cfg)}, nil
}

// RoleName is the role's name from its ARN (arn:aws:iam::<account>:role/<path>/<name>): the last path segment.
func RoleName(roleARN string) (string, error) {
	_, res, ok := strings.Cut(roleARN, ":role/")
	if !ok || !strings.HasPrefix(roleARN, "arn:") || res == "" {
		return "", fmt.Errorf("%q is not an IAM role ARN (arn:aws:iam::<account>:role/<name>)", roleARN)
	}
	return res[strings.LastIndex(res, "/")+1:], nil
}

// TrustPolicy is the role's AssumeRolePolicyDocument as IAM returns it (URL-encoded JSON).
func (r *Reader) TrustPolicy(ctx context.Context, roleARN string) (string, error) {
	name, err := RoleName(roleARN)
	if err != nil {
		return "", err
	}
	out, err := r.API.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if err != nil {
		return "", err
	}
	if out.Role == nil || out.Role.AssumeRolePolicyDocument == nil {
		return "", errors.New("GetRole returned no trust policy")
	}
	return *out.Role.AssumeRolePolicyDocument, nil
}
