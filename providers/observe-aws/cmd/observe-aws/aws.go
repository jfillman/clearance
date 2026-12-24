package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/jfillman/clearance/internal/providers/observe-aws/collector"
	"github.com/jfillman/clearance/internal/providers/observe-aws/detect"
	"github.com/jfillman/clearance/internal/providers/observe-aws/feeds"
)

// roleConfig is a role the collector assumes with its own identity. The external id is an identifier, not a secret, but
// logs and records have no use for it: no error here quotes it.
type roleConfig struct {
	RoleARN    string `json:"roleARN"`
	ExternalID string `json:"externalId"`
}

func (r roleConfig) set() bool { return r != roleConfig{} }

var (
	iamRole       = regexp.MustCompile(`^arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):role/[A-Za-z0-9_+=,.@/-]+$`)
	externalChars = regexp.MustCompile(`^[A-Za-z0-9_+=,.@:/-]+$`)
)

// check refuses a role that could not work, naming the setting. account, when set, is the account the role must be in.
func (r roleConfig) check(name, account string) error {
	if !r.set() {
		return nil
	}
	if r.RoleARN == "" {
		return fmt.Errorf("%s.externalId is set without %s.roleARN", name, name)
	}
	if r.ExternalID == "" {
		return fmt.Errorf("%s.externalId is required with %s.roleARN", name, name)
	}
	if n := len(r.ExternalID); n < 2 || n > 1224 || !externalChars.MatchString(r.ExternalID) {
		return fmt.Errorf("%s.externalId must be 2 to 1224 characters of A-Z a-z 0-9 _+=,.@:/-", name)
	}
	m := iamRole.FindStringSubmatch(r.RoleARN)
	if m == nil {
		return fmt.Errorf("%s.roleARN is not an IAM role ARN (arn:aws:iam::<account>:role/<name>): %q", name, r.RoleARN)
	}
	// The endpoints end in .amazonaws.com (not China's .com.cn), and a trail's buckets are matched as arn:aws:s3 (not
	// GovCloud's arn:aws-us-gov): a role elsewhere would be accepted and never read right.
	if m[1] != "aws" {
		return fmt.Errorf("%s.roleARN is in the AWS partition %s, which the collector does not support: only aws, the commercial Regions, is", name, m[1])
	}
	if account != "" && m[2] != account {
		return fmt.Errorf("%s.roleARN is in account %s, not in account %s, the one observed", name, m[2], account)
	}
	if r.ExternalID == m[2] {
		return fmt.Errorf("%s.externalId is the account's own id, which anyone can guess: use a random value", name)
	}
	return nil
}

// awsClients are the collector's AWS clients. account reads the observed account (the queue, Config, EventBridge, its own
// trails) in region; regions are the same for each of ruleRegions; detector is the detector stages'; trail reads the
// logging account (nil: the S3 trail is not read).
type awsClients struct {
	account, detector, trail *detect.AWS
	regions                  []*detect.AWS
}

// newAWSClients checks the roles and builds the clients over one credential source for each role. hc and now are for tests
// (nil: the real ones). It makes no call.
func newAWSClients(fc *fileConfig, hc *http.Client, now func() time.Time) (*awsClients, error) {
	envTrailRole, tokenPath := os.Getenv("OBSERVE_TRAIL_ROLE_ARN"), os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE")
	if err := fc.Reader.check("reader", fc.Account); err != nil {
		return nil, err
	}
	if err := fc.TrailReader.check("trailReader", ""); err != nil {
		return nil, err
	}
	if fc.TrailReader.set() && envTrailRole != "" {
		return nil, errors.New("trailReader and OBSERVE_TRAIL_ROLE_ARN (aws.trailRoleARN) are both set: they are two ways to read the logging account, keep one")
	}
	if fc.TrailReader.set() && fc.TrailBucket == "" {
		return nil, errors.New("trailReader is set without trailBucket (trail.bucket): there is no S3 trail to read with it")
	}
	client := func(region string, creds detect.CredSource) *detect.AWS {
		return &detect.AWS{Region: region, Creds: creds, HTTP: hc, Now: now}
	}
	own := detect.Shared(detect.EnvCreds, fc.Region, now)
	assume := func(r roleConfig) detect.CredSource {
		return detect.Shared(detect.AssumeRoleCreds(own, r.RoleARN, r.ExternalID), fc.Region, now)
	}
	account, detector := own, detect.CredSource(detect.EnvCreds)
	if fc.TrailReader.set() {
		detector = own
	}
	if fc.Reader.set() {
		account = assume(fc.Reader)
		detector = account
	}
	c := &awsClients{account: client(fc.Region, account), detector: client(fc.Region, detector)}
	for i, r := range fc.RuleRegions {
		if !slices.Contains(fc.RuleRegions[:i], r) {
			c.regions = append(c.regions, client(r, account))
		}
	}
	if fc.TrailBucket != "" {
		region := orS(fc.TrailRegion, fc.Region)
		switch {
		case fc.TrailReader.set():
			c.trail = client(region, assume(fc.TrailReader))
		case envTrailRole == "" || tokenPath == "":
			return nil, errors.New("the S3 trail is configured: set OBSERVE_TRAIL_ROLE_ARN (the logging account's read role) and AWS_WEB_IDENTITY_TOKEN_FILE, or trailReader")
		default:
			c.trail = client(region, detect.WebIdentityCreds(envTrailRole, tokenPath))
		}
	}
	return c, nil
}

// control is what the health checks read.
func (c *awsClients) control(fc *fileConfig) collector.Control {
	lab := &feeds.API{AWS: c.account}
	ctl := collector.Control{Recorders: lab.Recorders, Rules: lab.Rules}
	for _, r := range c.regions {
		api := &feeds.API{AWS: r}
		ctl.Regions = append(ctl.Regions, collector.RegionControl{Region: r.Region, Recorders: api.Recorders, Rules: api.Rules})
	}
	if fc.Reader.set() {
		ctl.Role, ctl.RoleARN = c.account.Authenticate, fc.Reader.RoleARN
	}
	if len(fc.DataBuckets) > 0 {
		// The account's own trails (the data events of the state bucket), read with the observed-account role.
		ctl.DataTrails = func(ctx context.Context) ([]collector.TrailState, error) { return lab.TrailsIn(ctx, fc.Account) }
	}
	if c.trail != nil {
		ctl.Trails = (&feeds.API{AWS: c.trail}).Trails
	}
	return ctl
}

func healthConfig(fc *fileConfig) collector.HealthConfig {
	return collector.HealthConfig{Account: fc.Account, Trail: fc.TrailName, DataTrail: fc.DataTrail, DataBuckets: fc.DataBuckets, Rules: fc.Rules,
		MustCoverRegions: fc.Regions}
}
