package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/observe"
	"github.com/jfillman/clearance/internal/providers/observe-aws/collector"
	"github.com/jfillman/clearance/internal/providers/observe-aws/detect"
	"github.com/jfillman/clearance/internal/providers/observe-aws/feeds"
)

const (
	ownRole    = "arn:aws:iam::999988887777:role/observe-own"
	readerRole = "arn:aws:iam::111122223333:role/observe-reader"
	trailRole  = "arn:aws:iam::444455556666:role/observe-trail"
	extID      = "7f1c0f1e-ext-id-of-the-reader"
	trailExtID = "b2d94c55-ext-id-of-the-trail"
	stsMessage = "User is not authorized to perform sts:AssumeRole with " + extID + " and " + trailExtID
	queueURL   = "https://sqs.us-east-1.amazonaws.com/111122223333/observe-aws"
)

// call is one request the fake AWS received.
type call struct {
	host, action, key, body, line string
	badSig                        bool
}

// fakeAWS stands in for the network: STS, SQS, CloudTrail, Config and EventBridge. No packet leaves the machine.
type fakeAWS struct {
	t     *testing.T
	now   time.Time
	calls []call
	mint  int
	keys  map[string]detect.Creds // the sessions STS gave out
	who   map[string]string       // access key -> the role it was minted for
	// sts, when set, answers an STS action itself (nil, nil: the normal answer).
	sts func(r *http.Request, form url.Values) (*http.Response, error)
	// read, when set, answers a read itself.
	read func(host, action, body string) *http.Response
}

func newFake(t *testing.T) *fakeAWS {
	t.Helper()
	f := &fakeAWS{t: t, now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), keys: map[string]detect.Creds{}, who: map[string]string{}}
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": "",
		"AWS_ROLE_ARN": ownRole, "AWS_WEB_IDENTITY_TOKEN_FILE": tok, "OBSERVE_TRAIL_ROLE_ARN": ""} {
		t.Setenv(k, v)
	}
	return f
}

func (f *fakeAWS) clock() time.Time { return f.now }

func (f *fakeAWS) client() *http.Client { return &http.Client{Transport: f, Timeout: 5 * time.Second} }

func answer(r *http.Request, status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}
}

func stsRefusal(code string) string {
	return "<ErrorResponse><Error><Type>Sender</Type><Code>" + code + "</Code><Message>" + stsMessage + "</Message></Error></ErrorResponse>"
}

func (f *fakeAWS) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	c := call{host: r.URL.Host, body: string(body)}
	auth := r.Header.Get("Authorization")
	if _, rest, ok := strings.Cut(auth, "Credential="); ok {
		var scope string
		c.key, scope, _ = strings.Cut(rest, "/")
		parts := strings.Split(scope, "/") // day/region/service/...
		again := r.Clone(context.Background())
		again.Header.Del("Authorization")
		at, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
		detect.Sign(again, body, f.keys[c.key], parts[2], parts[1], at)
		c.badSig = f.keys[c.key].SecretKey == "" || again.Header.Get("Authorization") != auth ||
			r.Header.Get("X-Amz-Security-Token") != f.keys[c.key].Token
	}
	c.line = fmt.Sprintf("%s %s %v %s", r.Method, r.URL, r.Header, body)
	if strings.HasPrefix(c.host, "sts.") {
		form, _ := url.ParseQuery(string(body))
		c.action = form.Get("Action")
		f.calls = append(f.calls, c)
		if f.sts != nil {
			if resp, err := f.sts(r, form); resp != nil || err != nil {
				return resp, err
			}
		}
		f.mint++
		cr := detect.Creds{AccessKey: fmt.Sprintf("ASIA%d", f.mint), SecretKey: fmt.Sprintf("SK%d", f.mint), Token: fmt.Sprintf("ST%d", f.mint)}
		f.keys[cr.AccessKey], f.who[cr.AccessKey] = cr, form.Get("RoleArn")
		return answer(r, 200, fmt.Sprintf(`<%[1]sResponse><%[1]sResult><Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey>`+
			`<SessionToken>%s</SessionToken><Expiration>%s</Expiration></Credentials></%[1]sResult></%[1]sResponse>`,
			c.action, cr.AccessKey, cr.SecretKey, cr.Token, f.now.Add(15*time.Minute).Format(time.RFC3339))), nil
	}
	_, c.action, _ = strings.Cut(r.Header.Get("X-Amz-Target"), ".")
	if i := strings.LastIndex(c.action, "."); i >= 0 {
		c.action = c.action[i+1:]
	}
	if c.action == "" {
		c.action = r.Method + " " + r.URL.Path
	}
	f.calls = append(f.calls, c)
	if f.read != nil {
		if resp := f.read(c.host, c.action, c.body); resp != nil {
			resp.Request = r
			return resp, nil
		}
	}
	switch c.action {
	case "DescribeConfigurationRecorderStatus":
		return answer(r, 200, `{"ConfigurationRecordersStatus":[{"name":"default","recording":true,"lastStatus":"SUCCESS"}]}`), nil
	case "DescribeRule":
		return answer(r, 200, `{"State":"ENABLED"}`), nil
	case "DescribeTrails":
		return answer(r, 200, `{"trailList":[{"Name":"organization","TrailARN":"arn:aws:cloudtrail:us-east-1:111122223333:trail/organization","IsMultiRegionTrail":true,"LogFileValidationEnabled":true}]}`), nil
	case "GetTrailStatus":
		return answer(r, 200, `{"IsLogging":true}`), nil
	case "GetEventSelectors":
		return answer(r, 200, `{"EventSelectors":[{"ReadWriteType":"All","IncludeManagementEvents":true,"DataResources":[{"Type":"AWS::S3::Object","Values":["arn:aws:s3:::tf-state/"]}]}]}`), nil
	}
	if strings.Contains(c.host, ".s3.") {
		return answer(r, 200, `<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>`), nil
	}
	return answer(r, 200, `{}`), nil
}

// stsCalls and reads split what was received.
func (f *fakeAWS) stsCalls() (out []call) {
	for _, c := range f.calls {
		if strings.HasPrefix(c.host, "sts.") {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeAWS) reads() (out []call) {
	for _, c := range f.calls {
		if !strings.HasPrefix(c.host, "sts.") {
			out = append(out, c)
		}
	}
	return out
}

func actions(cs []call) (out []string) {
	for _, c := range cs {
		out = append(out, c.action)
	}
	return out
}

func config() *fileConfig {
	return &fileConfig{Account: "111122223333", Region: "us-east-1", QueueURL: queueURL, Rules: []string{"observe-aws-cloudtrail", "observe-aws-config"},
		DataBuckets: []string{"tf-state"}}
}

func withReader() *fileConfig {
	fc := config()
	fc.Reader = roleConfig{RoleARN: readerRole, ExternalID: extID}
	return fc
}

type fakeCore struct{ got []*client.RecordRequest }

func (c *fakeCore) Record(_ context.Context, r *client.RecordRequest) (*client.RecordRef, error) {
	c.got = append(c.got, r)
	return &client.RecordRef{}, nil
}

// awsRig is the collector's AWS side as run() wires it, over the fake.
type awsRig struct {
	f    *fakeAWS
	src  *awsClients
	h    *collector.Health
	core *fakeCore
}

func newRig(t *testing.T, f *fakeAWS, fc *fileConfig) *awsRig {
	t.Helper()
	src, err := newAWSClients(fc, f.client(), f.clock)
	if err != nil {
		t.Fatal(err)
	}
	g := &awsRig{f: f, src: src, core: &fakeCore{}}
	g.h = &collector.Health{Cfg: healthConfig(fc), Ctl: src.control(fc), Core: g.core, Now: f.clock}
	g.h.Start()
	return g
}

// post posts a health record and returns its state, its checks by name, and the record as JSON.
func (g *awsRig) post(t *testing.T) (string, map[string]map[string]any, string) {
	t.Helper()
	st, err := g.h.Post(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	last := g.core.got[len(g.core.got)-1]
	raw, err := json.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]map[string]any{}
	for _, c := range last.Record.Health["checks"].([]any) {
		m := c.(map[string]any)
		checks[m["name"].(string)] = m
	}
	return st, checks, string(raw)
}

// readEverything makes every kind of read the collector makes with the account's credentials, and returns the errors.
func (g *awsRig) readEverything() (errs []error) {
	ctx := context.Background()
	api := &feeds.API{AWS: g.src.account}
	q := &feeds.SQS{API: api, QueueURL: queueURL}
	_, err := q.Receive(ctx)
	errs = append(errs, err, q.Delete(ctx, "h"))
	_, err = api.Recorders(ctx)
	errs = append(errs, err)
	_, err = api.Rules(ctx, []string{"observe-aws-config"})
	errs = append(errs, err)
	_, err = api.TrailsIn(ctx, "111122223333")
	errs = append(errs, err)
	_, err = g.src.detector.ListVersions(ctx, "tf-state", "k")
	errs = append(errs, err)
	_, err = g.src.detector.StatePuts(ctx, "tf-state", "k", g.f.now, g.f.now)
	return append(errs, err)
}

func noSecrets(t *testing.T, where, s string) {
	t.Helper()
	for _, bad := range []string{extID, trailExtID, "not authorized"} {
		if strings.Contains(s, bad) {
			t.Errorf("%s holds %q: %s", where, bad, s)
		}
	}
}

// The rule this package exists for: when the reader role cannot be assumed, nothing is read under the collector's own
// identity, and the account reads as blind on the first health record.
func TestAFailedAssumeNeverFallsBackToTheOwnIdentity(t *testing.T) {
	only := func(action string, resp func(*http.Request) (*http.Response, error)) func(*http.Request, url.Values) (*http.Response, error) {
		return func(r *http.Request, form url.Values) (*http.Response, error) {
			if form.Get("Action") != action {
				return nil, nil
			}
			return resp(r)
		}
	}
	refuse := func(code string) func(*http.Request) (*http.Response, error) {
		return func(r *http.Request) (*http.Response, error) { return answer(r, 403, stsRefusal(code)), nil }
	}
	hang := func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded } // what a client timeout gives
	for name, tc := range map[string]struct {
		sts    func(*http.Request, url.Values) (*http.Response, error)
		detail string
	}{
		"refused": {only("AssumeRole", refuse("AccessDenied")), "the reader role " + readerRole + " was refused: AccessDenied"},
		"refused without a code": {only("AssumeRole", func(r *http.Request) (*http.Response, error) { return answer(r, 403, stsMessage), nil }),
			"the reader role " + readerRole + " was refused: HTTP 403"},
		"a code that is not a code": {only("AssumeRole", refuse("bad code: "+extID)), "the reader role " + readerRole + " was refused: HTTP 403"},
		"timeout":                   {only("AssumeRole", hang), "STS could not be reached to assume the reader role " + readerRole},
		"no credentials in the answer": {only("AssumeRole", func(r *http.Request) (*http.Response, error) { return answer(r, 200, "<X/>"), nil }),
			"the reader role " + readerRole + " could not be assumed: STS's answer holds no usable credentials"},
		"own identity refused": {only("AssumeRoleWithWebIdentity", refuse("ExpiredTokenException")),
			"the collector's own identity could not be taken: ExpiredTokenException"},
		"own identity timeout": {only("AssumeRoleWithWebIdentity", hang), "STS could not be reached to take the collector's own identity"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			f.sts = tc.sts
			fc := withReader()
			fc.RuleRegions = []string{"us-east-1", "eu-west-1"}
			g := newRig(t, f, fc)
			for i, err := range g.readEverything() {
				if err == nil {
					t.Errorf("read %d did not fail", i)
					continue
				}
				noSecrets(t, "an error", err.Error())
			}
			st, checks, raw := g.post(t)
			if n := f.reads(); len(n) != 0 {
				t.Fatalf("AWS was read without the reader's session: %v", actions(n))
			}
			if c := checks["role-assumed"]; st != observe.Blind || c["ok"] != false || c["detail"] != tc.detail {
				t.Fatalf("state %s, role-assumed %v, want blind and %q", st, c, tc.detail)
			}
			for _, n := range []string{"rules-enabled", "recorder-running"} {
				if c := checks[n]; c["ok"] != false || c["detail"] != "not read: the role could not be assumed" {
					t.Errorf("%s: %v", n, c)
				}
			}
			noSecrets(t, "the health record", raw)
			// The next assume that works clears it.
			f.sts = nil
			if st, checks, _ := g.post(t); st != observe.Healthy || checks["role-assumed"]["ok"] != true {
				t.Fatalf("after a working assume: %s %v", st, checks)
			}
			for _, c := range f.reads() {
				if f.who[c.key] != readerRole {
					t.Errorf("%s was signed by %q", c.action, f.who[c.key])
				}
			}
		})
	}
}

// A refresh that fails is a failure too: the old session is not used on, and the own identity is not used instead.
func TestAFailedRefreshReadsNothing(t *testing.T) {
	f := newFake(t)
	g := newRig(t, f, withReader())
	if err := errors.Join(g.readEverything()...); err != nil {
		t.Fatal(err)
	}
	before := len(f.reads())
	f.sts = func(r *http.Request, form url.Values) (*http.Response, error) {
		if form.Get("Action") == "AssumeRole" {
			return answer(r, 403, stsRefusal("AccessDenied")), nil
		}
		return nil, nil
	}
	f.now = f.now.Add(13*time.Minute + time.Second)
	for i, err := range g.readEverything() {
		if err == nil {
			t.Errorf("read %d did not fail", i)
		}
	}
	st, checks, _ := g.post(t)
	if len(f.reads()) != before || st != observe.Blind || checks["role-assumed"]["ok"] != false {
		t.Fatalf("%d reads after the refusal, state %s, %v", len(f.reads())-before, st, checks["role-assumed"])
	}
}

func TestTheChainSignsWithEachSessionInTurn(t *testing.T) {
	f := newFake(t)
	fc := withReader()
	fc.TrailBucket, fc.TrailRegion = "trail-bucket", "eu-central-1"
	fc.TrailReader = roleConfig{RoleARN: trailRole, ExternalID: trailExtID}
	g := newRig(t, f, fc)
	if err := errors.Join(g.readEverything()...); err != nil {
		t.Fatal(err)
	}
	if st, checks, raw := g.post(t); st != observe.Healthy || checks["role-assumed"]["detail"] != "the reader role "+readerRole+" is assumed" {
		t.Fatalf("%s %v", st, checks)
	} else {
		noSecrets(t, "the health record", raw)
	}
	sts := f.stsCalls()
	if got := actions(sts); !slices.Equal(got, []string{"AssumeRoleWithWebIdentity", "AssumeRole", "AssumeRole"}) {
		t.Fatalf("STS calls %v", got)
	}
	for i, want := range []struct{ role, ext string }{{readerRole, extID}, {trailRole, trailExtID}} {
		c := sts[i+1]
		form, _ := url.ParseQuery(c.body)
		if f.who[c.key] != ownRole || c.badSig || c.host != "sts.us-east-1.amazonaws.com" {
			t.Errorf("AssumeRole %s: signed by %q (bad signature %t) at %s", want.role, f.who[c.key], c.badSig, c.host)
		}
		if !reflect.DeepEqual(form, url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {want.role}, "ExternalId": {want.ext},
			"RoleSessionName": {"observe-aws"}, "DurationSeconds": {"900"}}) {
			t.Errorf("form %v", form)
		}
	}
	seen := map[string]bool{}
	for _, c := range f.reads() {
		want := readerRole
		if strings.Contains(c.host, "eu-central-1") {
			want = trailRole
		}
		seen[f.who[c.key]] = true
		if f.who[c.key] != want || c.badSig {
			t.Errorf("%s at %s was signed by %q (bad signature %t), want %s", c.action, c.host, f.who[c.key], c.badSig, want)
		}
		noSecrets(t, "a read", c.line)
	}
	if !seen[readerRole] || !seen[trailRole] {
		t.Fatalf("roles that read: %v", seen)
	}
}

// today is run()'s wiring before the reader roles existed, kept here to compare the calls.
func today(fc *fileConfig, hc *http.Client, now func() time.Time) *awsClients {
	return &awsClients{
		account:  &detect.AWS{Region: fc.Region, Creds: detect.EnvCreds, HTTP: hc, Now: now},
		detector: &detect.AWS{Region: fc.Region, Creds: detect.EnvCreds, HTTP: hc, Now: now},
		trail:    &detect.AWS{Region: fc.TrailRegion, Creds: detect.WebIdentityCreds(trailRole, os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE")), HTTP: hc, Now: now},
	}
}

func TestWithoutAReaderTheCallsAndTheRecordAreTodays(t *testing.T) {
	run := func(build func(*fileConfig, *fakeAWS) *awsClients) (lines []string, record string) {
		f := newFake(t)
		t.Setenv("OBSERVE_TRAIL_ROLE_ARN", trailRole)
		fc := config()
		fc.TrailBucket, fc.TrailRegion = "trail-bucket", "eu-central-1"
		src := build(fc, f)
		g := &awsRig{f: f, src: src, core: &fakeCore{}}
		ctl := src.control(fc)
		if ctl.Role != nil || len(ctl.Regions) != 0 {
			t.Fatal("a check of the new kind is configured without a reader")
		}
		if ctl.Recorders == nil || ctl.Rules == nil {
			t.Fatal("today's checks are missing")
		}
		g.h = &collector.Health{Cfg: healthConfig(fc), Ctl: ctl, Core: g.core, Now: f.clock}
		g.h.Start()
		for range 3 { // two refreshes
			if err := errors.Join(g.readEverything()...); err != nil {
				t.Fatal(err)
			}
			_, checks, raw := g.post(t)
			if checks["role-assumed"] != nil {
				t.Fatal("role-assumed is reported without a reader")
			}
			record += raw
			f.now = f.now.Add(14 * time.Minute)
		}
		for _, c := range f.calls {
			lines = append(lines, c.line)
		}
		return lines, record
	}
	want, wantRec := run(func(fc *fileConfig, f *fakeAWS) *awsClients { return today(fc, f.client(), f.clock) })
	got, gotRec := run(func(fc *fileConfig, f *fakeAWS) *awsClients {
		s, err := newAWSClients(fc, f.client(), f.clock)
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
	if len(want) < 30 || !slices.Equal(got, want) {
		t.Fatalf("the calls differ from today's (%d, %d):\n got %s\nwant %s", len(got), len(want), strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if gotRec != wantRec {
		t.Fatalf("the health record differs from today's:\n got %s\nwant %s", gotRec, wantRec)
	}
	if strings.Contains(strings.Join(got, "\n"), "Action=AssumeRole&") {
		t.Fatal("sts:AssumeRole was called without a reader")
	}
}

func TestOneAssumePerRoleAndBothSessionsRenewed(t *testing.T) {
	f := newFake(t)
	fc := withReader()
	fc.RuleRegions = []string{"us-east-1", "eu-west-1", "ap-south-1", "eu-west-1"}
	g := newRig(t, f, fc)
	pass := func() {
		t.Helper()
		if err := errors.Join(g.readEverything()...); err != nil {
			t.Fatal(err)
		}
		g.h.Drained()
		if st, checks, _ := g.post(t); st != observe.Healthy {
			t.Fatal(st, checks)
		}
	}
	both := []string{"AssumeRoleWithWebIdentity", "AssumeRole"}
	pass()
	if got := actions(f.stsCalls()); !slices.Equal(got, both) {
		t.Fatalf("three regions and the detector made %v", got)
	}
	hosts := map[string]int{}
	for _, c := range f.reads() {
		if c.action == "DescribeRule" && f.who[c.key] == readerRole {
			hosts[c.host]++
		}
	}
	// readEverything asks us-east-1 for one rule more.
	if !reflect.DeepEqual(hosts, map[string]int{"events.us-east-1.amazonaws.com": 3, "events.eu-west-1.amazonaws.com": 2, "events.ap-south-1.amazonaws.com": 2}) {
		t.Fatalf("rules read at %v", hosts)
	}
	f.now = f.now.Add(13*time.Minute - time.Second) // not yet two minutes before the expiry
	pass()
	if got := f.stsCalls(); len(got) != 2 {
		t.Fatalf("refreshed early: %v", actions(got))
	}
	before := len(f.reads())
	f.now = f.now.Add(time.Second)
	pass()
	got := f.stsCalls()
	if !slices.Equal(actions(got), append(both, both...)) {
		t.Fatalf("STS calls over one refresh: %v", actions(got))
	}
	if got[3].key == got[1].key || got[3].badSig {
		t.Fatal("the second AssumeRole was not signed with the renewed own session")
	}
	// The fake numbers its sessions: 1 own, 2 reader, 3 own renewed, 4 reader renewed.
	reads := f.reads()
	if len(reads) != before+before/2 {
		t.Fatalf("%d reads before the renewal and %d after, want each pass to read the same", before, len(reads)-before)
	}
	for i, c := range reads {
		want := "ASIA2"
		if i >= before {
			want = "ASIA4"
		}
		if c.key != want || c.badSig || f.who[c.key] != readerRole {
			t.Errorf("read %d (%s at %s) was signed with %s of %q (bad signature %t), want %s", i, c.action, c.host, c.key, f.who[c.key], c.badSig, want)
		}
	}
}

func TestRuleRegionsWithoutAReaderShareTheOwnIdentity(t *testing.T) {
	f := newFake(t)
	fc := config()
	fc.RuleRegions = []string{"us-east-1", "eu-west-1"}
	g := newRig(t, f, fc)
	if st, checks, _ := g.post(t); st != observe.Healthy || checks["role-assumed"] != nil {
		t.Fatal(st, checks)
	}
	if got := f.stsCalls(); len(got) != 1 || got[0].host != "sts.us-east-1.amazonaws.com" {
		t.Fatalf("STS calls %v", got)
	}
}

func TestRulesAndRecordersInASecondRegion(t *testing.T) {
	for name, tc := range map[string]struct {
		read          func(host, action, body string) *http.Response
		check, detail string
	}{
		"a rule disabled": {func(host, action, body string) *http.Response {
			if action == "DescribeRule" && strings.Contains(host, "eu-west-1") && strings.Contains(body, "observe-aws-config") {
				return answer(nil, 200, `{"State":"DISABLED"}`)
			}
			return nil
		}, "rules-enabled", "eu-west-1: observe-aws-config is DISABLED"},
		"a recorder stopped": {func(host, action, _ string) *http.Response {
			if action == "DescribeConfigurationRecorderStatus" && strings.Contains(host, "eu-west-1") {
				return answer(nil, 200, `{"ConfigurationRecordersStatus":[{"name":"default","recording":false}]}`)
			}
			return nil
		}, "recorder-running", "eu-west-1: recorder default is not recording"},
		"rules unreadable": {func(host, action, _ string) *http.Response {
			if action == "DescribeRule" && strings.Contains(host, "eu-west-1") {
				return answer(nil, 403, `{"__type":"AccessDeniedException"}`)
			}
			return nil
		}, "rules-enabled", "eu-west-1: the rules could not be read: "},
		"recorder unreadable": {func(host, action, _ string) *http.Response {
			if action == "DescribeConfigurationRecorderStatus" && strings.Contains(host, "eu-west-1") {
				return answer(nil, 403, `{"__type":"AccessDeniedException"}`)
			}
			return nil
		}, "recorder-running", "eu-west-1: the Config recorder could not be read: "},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			f.read = tc.read
			fc := withReader()
			fc.RuleRegions = []string{"eu-west-1", "us-east-1"} // the failing one first: the other is still read
			st, checks, _ := newRig(t, f, fc).post(t)
			d, _ := checks[tc.check]["detail"].(string)
			if st != observe.Degraded || checks[tc.check]["ok"] != false || !strings.HasPrefix(d, tc.detail) || strings.Contains(d, "us-east-1:") {
				t.Fatalf("%s %v, want %q", st, checks[tc.check], tc.detail)
			}
			read := map[string]bool{}
			for _, c := range f.reads() {
				read[c.host] = true
			}
			for _, h := range []string{"events.us-east-1.amazonaws.com", "config.us-east-1.amazonaws.com", "events.eu-west-1.amazonaws.com", "config.eu-west-1.amazonaws.com"} {
				if !read[h] {
					t.Errorf("%s was not read", h)
				}
			}
		})
	}
}

func TestReaderSettingsRefusedAtStart(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*fileConfig)
		want string
	}{
		"role without external id":  {func(c *fileConfig) { c.Reader.ExternalID = "" }, "reader.externalId is required"},
		"external id without role":  {func(c *fileConfig) { c.Reader.RoleARN = "" }, "reader.externalId is set without reader.roleARN"},
		"external id too short":     {func(c *fileConfig) { c.Reader.ExternalID = "x" }, "reader.externalId must be"},
		"external id too long":      {func(c *fileConfig) { c.Reader.ExternalID = strings.Repeat("x", 1225) }, "reader.externalId must be"},
		"external id bad character": {func(c *fileConfig) { c.Reader.ExternalID = extID + " " }, "reader.externalId must be"},
		"external id newline":       {func(c *fileConfig) { c.Reader.ExternalID = extID + "\n" }, "reader.externalId must be"},
		"not a role":                {func(c *fileConfig) { c.Reader.RoleARN = "arn:aws:iam::111122223333:user/x" }, "reader.roleARN is not an IAM role ARN"},
		"another account":           {func(c *fileConfig) { c.Reader.RoleARN = trailRole }, "reader.roleARN is in account 444455556666, not in account 111122223333"},
		"trail: no external id":     {func(c *fileConfig) { c.TrailReader.RoleARN = trailRole }, "trailReader.externalId is required"},
		"trail: no role":            {func(c *fileConfig) { c.TrailReader.ExternalID = trailExtID }, "trailReader.externalId is set without trailReader.roleARN"},
		"trail: not a role": {func(c *fileConfig) { c.TrailReader = roleConfig{RoleARN: "x", ExternalID: trailExtID} },
			"trailReader.roleARN is not an IAM role ARN"},
		"China": {func(c *fileConfig) { c.Reader.RoleARN = "arn:aws-cn:iam::111122223333:role/r" },
			"reader.roleARN is in the AWS partition aws-cn, which the collector does not support"},
		"GovCloud": {func(c *fileConfig) { c.Reader.RoleARN = "arn:aws-us-gov:iam::111122223333:role/r" },
			"reader.roleARN is in the AWS partition aws-us-gov, which the collector does not support"},
		"trail: China": {func(c *fileConfig) {
			c.TrailReader = roleConfig{RoleARN: "arn:aws-cn:iam::444455556666:role/t", ExternalID: trailExtID}
		}, "trailReader.roleARN is in the AWS partition aws-cn"},
		"external id is the account": {func(c *fileConfig) { c.Reader.ExternalID = "111122223333" }, "reader.externalId is the account's own id"},
		"trail: external id is the account": {func(c *fileConfig) {
			c.TrailBucket, c.TrailReader = "trail-bucket", roleConfig{RoleARN: trailRole, ExternalID: "444455556666"}
		}, "trailReader.externalId is the account's own id"},
		"trail: no bucket": {func(c *fileConfig) { c.TrailReader = roleConfig{RoleARN: trailRole, ExternalID: trailExtID} },
			"trailReader is set without trailBucket"},
		"both trail roles": {func(c *fileConfig) {
			c.TrailReader = roleConfig{RoleARN: trailRole, ExternalID: trailExtID}
			os.Setenv("OBSERVE_TRAIL_ROLE_ARN", trailRole)
		}, "trailReader and OBSERVE_TRAIL_ROLE_ARN (aws.trailRoleARN) are both set"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			fc := withReader()
			tc.edit(fc)
			_, err := newAWSClients(fc, f.client(), f.clock)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			noSecrets(t, "the refusal", err.Error())
		})
	}
	// The longest and the shortest id, every allowed character, and a role with a path.
	f := newFake(t)
	for _, id := range []string{"ab", strings.Repeat("x", 1224), "A9_+=,.@:/-"} {
		fc := withReader()
		fc.Reader = roleConfig{RoleARN: "arn:aws:iam::111122223333:role/path/observe+reader", ExternalID: id}
		if _, err := newAWSClients(fc, f.client(), f.clock); err != nil {
			t.Error(err)
		}
	}
}

// run() refuses too: the check is not only in the function the tests call.
func TestRunRefusesAReaderInAnotherAccount(t *testing.T) {
	newFake(t)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"account":"111122223333","region":"us-east-1","queueURL":"q","reader":{"roleARN":"`+trailRole+`","externalId":"`+extID+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	args := os.Args
	defer func() { os.Args = args }()
	os.Args = []string{"observe-aws", "--config=" + cfg, "--api-url=http://127.0.0.1:1", "--core-url=http://127.0.0.1:1", "--token-file=/nonexistent"}
	if err := run(); err == nil || !strings.Contains(err.Error(), "reader.roleARN is in account") {
		t.Fatalf("got %v", err)
	}
}
