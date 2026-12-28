package detect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
)

// rtFunc lets a test stand in for the network: the code under test dials https://sts.<region>.amazonaws.com and the
// fake answers it, so no packet leaves the machine.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func stsClient(t *testing.T, status int, body string, seen *http.Request, seenBody *string) *http.Client {
	t.Helper()
	return &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		if seen != nil {
			*seen = *r
		}
		if seenBody != nil {
			bb, _ := io.ReadAll(r.Body)
			*seenBody = string(bb)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
	})}
}

func TestEnvCredsPrefersKeysAndRefusesNothing(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sekret")
	t.Setenv("AWS_SESSION_TOKEN", "tok")
	t.Setenv("AWS_ROLE_ARN", "")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "")
	c, err := EnvCreds(context.Background(), nil, "us-east-1")
	if err != nil || c.AccessKey != "AKEXAMPLE" || c.SecretKey != "sekret" || c.Token != "tok" || !c.Expires.IsZero() {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestEnvCredsRefusesWhenNothingIsSet(t *testing.T) {
	// Half a key pair is not a key pair: it must not be used, and with no role either the run must refuse.
	for name, env := range map[string]map[string]string{
		"nothing":       {},
		"key only":      {"AWS_ACCESS_KEY_ID": "AK"},
		"secret only":   {"AWS_SECRET_ACCESS_KEY": "s"},
		"role no token": {"AWS_ROLE_ARN": "arn:aws:iam::1:role/r"},
		"token no role": {"AWS_WEB_IDENTITY_TOKEN_FILE": "/x"},
	} {
		for _, k := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"} {
			t.Setenv(k, env[k])
		}
		if c, err := EnvCreds(context.Background(), nil, "us-east-1"); err == nil || c != (Creds{}) || !strings.Contains(err.Error(), "no AWS credentials") {
			t.Errorf("%s: %+v %v", name, c, err)
		}
	}
}

func TestEnvCredsFallsBackToTheWebIdentityToken(t *testing.T) {
	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("  jwt-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/observe")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", tokFile)
	var seen http.Request
	var body string
	hc := stsClient(t, 200, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
	  <AccessKeyId>ASIAX</AccessKeyId><SecretAccessKey>SK</SecretAccessKey><SessionToken>ST</SessionToken>
	  <Expiration>2026-11-07T13:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, &seen, &body)
	c, err := EnvCreds(context.Background(), hc, "eu-west-2")
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessKey != "ASIAX" || c.SecretKey != "SK" || c.Token != "ST" || !c.Expires.Equal(time.Date(2026, 11, 7, 13, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v", c)
	}
	if seen.URL.Host != "sts.eu-west-2.amazonaws.com" || seen.Method != "POST" {
		t.Errorf("sts was asked at %s %s", seen.Method, seen.URL)
	}
	form, _ := url.ParseQuery(body)
	if form.Get("Action") != "AssumeRoleWithWebIdentity" || form.Get("RoleArn") != "arn:aws:iam::123456789012:role/observe" ||
		form.Get("WebIdentityToken") != "jwt-value" { // trimmed
		t.Errorf("form %v", form)
	}
}

func TestWebIdentityCredsErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := WebIdentityCreds("r", filepath.Join(t.TempDir(), "missing"))(ctx, nil, "us-east-1"); err == nil || !strings.Contains(err.Error(), "web identity token") {
		t.Errorf("a missing token file: %v", err)
	}
	tokFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokFile, []byte("jwt"), 0o600)
	// a non-200 answer carries a clipped body and never yields credentials
	long := strings.Repeat("E", 1000)
	c, err := WebIdentityCreds("r", tokFile)(ctx, stsClient(t, 403, long, nil, nil), "us-east-1")
	if err == nil || c != (Creds{}) || !strings.Contains(err.Error(), "403") || len(err.Error()) > 400 {
		t.Errorf("a 403: %+v %v (%d bytes)", c, err, len(fmt.Sprint(err)))
	}
	// a transport failure is an error
	bad := &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("dial refused") })}
	if _, err := WebIdentityCreds("r", tokFile)(ctx, bad, "us-east-1"); err == nil || !strings.Contains(err.Error(), "dial refused") {
		t.Errorf("a dial failure: %v", err)
	}
	// a 200 with no credentials, or with garbage, is refused
	if _, err := WebIdentityCreds("r", tokFile)(ctx, stsClient(t, 200, `<R><AssumeRoleWithWebIdentityResult/></R>`, nil, nil), "us-east-1"); err == nil {
		t.Error("an answer without credentials was accepted")
	}
	if _, err := WebIdentityCreds("r", tokFile)(ctx, stsClient(t, 200, `not xml <`, nil, nil), "us-east-1"); err == nil {
		t.Error("an unparseable answer was accepted")
	}
}

func TestDoAWSSizeCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", maxAWSBody+10)))
	}))
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL, nil)
	if _, _, err := doAWS(srv.Client(), req); err == nil || !strings.Contains(err.Error(), "size cap") {
		t.Errorf("an oversize answer was read: %v", err)
	}
	a := &AWS{Region: "us-east-1", S3Endpoint: srv.URL, HTTP: srv.Client(), Now: func() time.Time { return t0 },
		Creds: func(context.Context, *http.Client, string) (Creds, error) {
			return Creds{AccessKey: "AK", SecretKey: "SK"}, nil
		}}
	if _, err := a.ListVersions(context.Background(), "b", "k"); err == nil || !strings.Contains(err.Error(), "size cap") {
		t.Errorf("ListVersions read an oversize answer: %v", err)
	}
}

func TestStatusErrorAndDo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			w.Header().Set("X-Amz-Meta-Signature", "abc")
			w.Write([]byte("body"))
			return
		}
		http.Error(w, strings.Repeat("D", 1000), 403)
	}))
	defer srv.Close()
	var minted atomic.Int32
	a := &AWS{Region: "us-east-1", HTTP: srv.Client(), Now: func() time.Time { return t0 },
		Creds: func(context.Context, *http.Client, string) (Creds, error) {
			minted.Add(1)
			return Creds{AccessKey: "AK", SecretKey: "SK"}, nil
		}}
	req, _ := http.NewRequest("GET", srv.URL+"/ok", nil)
	b, h, err := a.Do(context.Background(), "s3", req, nil)
	if err != nil || string(b) != "body" || h.Get("X-Amz-Meta-Signature") != "abc" {
		t.Fatalf("%q %v %v", b, h, err)
	}
	req, _ = http.NewRequest("GET", srv.URL+"/denied", nil)
	_, _, err = a.Do(context.Background(), "s3", req, nil)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 403 || se.Service != "s3" || se.Method != "GET" || len(se.Body) > 300 {
		t.Fatalf("%v", err)
	}
	if !strings.HasPrefix(err.Error(), "s3 GET: 403 ") {
		t.Errorf("%q", err.Error())
	}
	if minted.Load() != 1 {
		t.Errorf("credentials minted %d times for 2 calls, want once", minted.Load())
	}
}

func TestCredentialSourceFailureStopsTheCall(t *testing.T) {
	var hit atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Add(1) }))
	defer srv.Close()
	a := &AWS{Region: "us-east-1", S3Endpoint: srv.URL, TrailEndpoint: srv.URL, HTTP: srv.Client(),
		Creds: func(context.Context, *http.Client, string) (Creds, error) { return Creds{}, errors.New("no creds") }}
	if _, err := a.ListVersions(context.Background(), "b", "k"); err == nil || !strings.Contains(err.Error(), "no creds") {
		t.Errorf("%v", err)
	}
	if _, err := a.StatePuts(context.Background(), "b", "k", t0, t0); err == nil {
		t.Error("StatePuts called AWS without credentials")
	}
	if hit.Load() != 0 {
		t.Errorf("%d unsigned requests were sent", hit.Load())
	}
}

func TestListVersionsPagesAndRefusesBadAnswers(t *testing.T) {
	var markers []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		markers = append(markers, q.Get("key-marker")+"|"+q.Get("version-id-marker"))
		switch q.Get("key-marker") {
		case "":
			w.Write([]byte(`<R><IsTruncated>true</IsTruncated><NextKeyMarker>k</NextKeyMarker><NextVersionIdMarker>v2</NextVersionIdMarker>
			<Version><Key>k</Key><VersionId>v2</VersionId><LastModified>2026-11-07T11:30:00Z</LastModified></Version></R>`))
		default:
			w.Write([]byte(`<R><IsTruncated>false</IsTruncated>
			<Version><Key>k</Key><VersionId>v1</VersionId><LastModified>2026-11-07T10:00:00Z</LastModified></Version></R>`))
		}
	}))
	defer srv.Close()
	creds := func(context.Context, *http.Client, string) (Creds, error) {
		return Creds{AccessKey: "AK", SecretKey: "SK"}, nil
	}
	a := &AWS{Region: "us-east-1", S3Endpoint: srv.URL + "/", HTTP: srv.Client(), Creds: creds, Now: func() time.Time { return t0 }}
	vs, err := a.ListVersions(context.Background(), "b", "k")
	if err != nil || len(vs) != 2 || vs[0].ID != "v2" || vs[1].ID != "v1" {
		t.Fatalf("%+v %v", vs, err)
	}
	if len(markers) != 2 || markers[0] != "|" || markers[1] != "k|v2" {
		t.Errorf("paging markers %v", markers)
	}

	for name, body := range map[string]string{
		"bad time": `<R><Version><Key>k</Key><VersionId>v</VersionId><LastModified>yesterday</LastModified></Version></R>`,
		"not xml":  `{"nope"`,
	} {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
		a := &AWS{Region: "us-east-1", S3Endpoint: bad.URL, HTTP: bad.Client(), Creds: creds, Now: func() time.Time { return t0 }}
		if vs, err := a.ListVersions(context.Background(), "b", "k"); err == nil || vs != nil {
			t.Errorf("%s: %+v %v", name, vs, err)
		}
		bad.Close()
	}
}

func TestListVersionsNeverEndingTruncationStops(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.Write([]byte(`<R><IsTruncated>true</IsTruncated><NextKeyMarker>k</NextKeyMarker><NextVersionIdMarker>v</NextVersionIdMarker></R>`))
	}))
	defer srv.Close()
	a := &AWS{Region: "us-east-1", S3Endpoint: srv.URL, HTTP: srv.Client(), Now: func() time.Time { return t0 },
		Creds: func(context.Context, *http.Client, string) (Creds, error) {
			return Creds{AccessKey: "AK", SecretKey: "SK"}, nil
		}}
	if _, err := a.ListVersions(context.Background(), "b", "k"); err == nil || !strings.Contains(err.Error(), "over 50 pages") || n.Load() != 50 {
		t.Errorf("%v after %d pages", err, n.Load())
	}
}

func TestStatePutsPrincipalFallbackPagingAndErrors(t *testing.T) {
	creds := func(context.Context, *http.Client, string) (Creds, error) {
		return Creds{AccessKey: "AK", SecretKey: "SK"}, nil
	}
	var tokens []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		tok, _ := in["NextToken"].(string)
		tokens = append(tokens, tok)
		if tok == "" {
			// no ARN: the principal is "<type>:<id>"; a garbled CloudTrailEvent is skipped, not fatal
			fmt.Fprint(w, `{"NextToken":"p2","Events":[
			 {"EventTime":1794052800,"CloudTrailEvent":"{\"userIdentity\":{\"type\":\"AWSService\",\"principalId\":\"abc\"},\"requestParameters\":{\"bucketName\":\"b\",\"key\":\"k\"}}"},
			 {"EventTime":1794052800,"CloudTrailEvent":"not json"}]}`)
			return
		}
		fmt.Fprint(w, `{"Events":[{"EventTime":1794052900,"CloudTrailEvent":"{\"userIdentity\":{\"arn\":\"arn:x\"},\"requestParameters\":{\"bucketName\":\"b\",\"key\":\"k\"}}"},
		 {"EventTime":1794052900,"CloudTrailEvent":"{\"userIdentity\":{\"arn\":\"arn:other-bucket\"},\"requestParameters\":{\"bucketName\":\"zzz\",\"key\":\"k\"}}"}]}`)
	}))
	defer srv.Close()
	a := &AWS{Region: "us-east-1", TrailEndpoint: srv.URL, HTTP: srv.Client(), Creds: creds, Now: func() time.Time { return t0 }}
	ps, err := a.StatePuts(context.Background(), "b", "k", t0.Add(-time.Hour), t0)
	if err != nil || len(ps) != 2 || ps[0].Principal != "AWSService:abc" || ps[1].Principal != "arn:x" {
		t.Fatalf("%+v %v", ps, err)
	}
	if len(tokens) != 2 || tokens[0] != "" || tokens[1] != "p2" {
		t.Errorf("tokens %v", tokens)
	}

	for name, h := range map[string]http.HandlerFunc{
		"403":      func(w http.ResponseWriter, r *http.Request) { http.Error(w, "denied", 403) },
		"not json": func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) },
		"forever":  func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"NextToken":"again","Events":[]}`)) },
	} {
		s := httptest.NewServer(h)
		a := &AWS{Region: "us-east-1", TrailEndpoint: s.URL, HTTP: s.Client(), Creds: creds, Now: func() time.Time { return t0 }}
		if ps, err := a.StatePuts(context.Background(), "b", "k", t0, t0); err == nil || ps != nil {
			t.Errorf("%s: %+v %v", name, ps, err)
		}
		s.Close()
	}
}

func TestDefaultEndpointsAndClient(t *testing.T) {
	a := &AWS{Region: "ap-south-1"}
	hc := a.client()
	if hc.Timeout != 30*time.Second {
		t.Errorf("default timeout %v", hc.Timeout)
	}
	// a redirect is never followed: a signed request must not be replayed at another host
	if err := hc.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("redirects are followed: %v", err)
	}
	custom := &http.Client{}
	if (&AWS{HTTP: custom}).client() != custom {
		t.Error("the configured client is ignored")
	}
	var hosts []string
	rec := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		hosts = append(hosts, r.URL.Host)
		return nil, errors.New("offline")
	})}
	a = &AWS{Region: "ap-south-1", HTTP: rec, Creds: func(context.Context, *http.Client, string) (Creds, error) {
		return Creds{AccessKey: "A", SecretKey: "S"}, nil
	}}
	_, _ = a.ListVersions(context.Background(), "my-bucket", "k")
	_, _ = a.StatePuts(context.Background(), "my-bucket", "k", t0, t0)
	if len(hosts) != 2 || hosts[0] != "my-bucket.s3.ap-south-1.amazonaws.com" || hosts[1] != "cloudtrail.ap-south-1.amazonaws.com" {
		t.Errorf("default endpoints %v", hosts)
	}
	if got := a.now(); time.Since(got) > time.Minute {
		t.Errorf("default clock %v", got)
	}
}

func TestSignAddsTokenAndHashesTheBody(t *testing.T) {
	req, _ := http.NewRequest("POST", "https://cloudtrail.us-east-1.amazonaws.com/", nil)
	Sign(req, []byte(`{}`), Creds{AccessKey: "AK", SecretKey: "SK", Token: "TOK"}, "cloudtrail", "us-east-1", t0)
	if req.Header.Get("X-Amz-Security-Token") != "TOK" || req.Header.Get("X-Amz-Date") != "20261107T120000Z" {
		t.Errorf("%v", req.Header)
	}
	if req.Header.Get("X-Amz-Content-Sha256") != "" {
		t.Error("only S3 carries the payload hash header")
	}
	auth := req.Header.Get("Authorization")
	if !strings.Contains(auth, "Credential=AK/20261107/us-east-1/cloudtrail/aws4_request") || !strings.Contains(auth, "x-amz-security-token") {
		t.Errorf("%s", auth)
	}
	// a different body gives a different signature
	req2, _ := http.NewRequest("POST", "https://cloudtrail.us-east-1.amazonaws.com/", nil)
	Sign(req2, []byte(`{"a":1}`), Creds{AccessKey: "AK", SecretKey: "SK", Token: "TOK"}, "cloudtrail", "us-east-1", t0)
	if req2.Header.Get("Authorization") == auth {
		t.Error("the signature does not cover the body")
	}
}

// ---- Terraform.Plan, against a stand-in binary -----------------------------------------------------------------

func fakeTerraform(t *testing.T, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in")
	}
	p := filepath.Join(t.TempDir(), "terraform")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTerraformPlanExitCodes(t *testing.T) {
	ctx := context.Background()
	w := Workspace{Name: "prod", Dir: t.TempDir()}

	// exit 0: no diff, no addresses
	exit, addrs, err := Terraform{Bin: fakeTerraform(t, "exit 0\n")}.Plan(ctx, w)
	if exit != 0 || addrs != nil || err != nil {
		t.Errorf("no diff: %d %v %v", exit, addrs, err)
	}

	// exit 1: the plan could not run: an error naming the tail of the output, never a drift
	long := strings.Repeat("noise ", 200)
	exit, addrs, err = Terraform{Bin: fakeTerraform(t, "echo '"+long+"final-cause'; exit 1\n")}.Plan(ctx, w)
	if exit != 1 || addrs != nil || err == nil || !strings.Contains(err.Error(), "final-cause") || len(err.Error()) > 500 {
		t.Errorf("failed plan: %d %v %v", exit, addrs, err)
	}

	// exit 2 then `show -json`: the changed addresses, with no-op and read left out. The plan runs in ws.Dir with
	// the workspace named in TF_WORKSPACE and never takes the state lock.
	script := `case "$1" in
plan)
  case "$*" in *-lock=false*) ;; *) echo "plan took the lock" >&2; exit 1;; esac
  [ "$TF_WORKSPACE" = "prod" ] || { echo "workspace $TF_WORKSPACE" >&2; exit 1; }
  [ "$TF_IN_AUTOMATION" = "1" ] || exit 1
  exit 2;;
show) echo '{"resource_changes":[{"address":"a.one","change":{"actions":["update"]}},{"address":"a.noop","change":{"actions":["no-op"]}},{"address":"a.read","change":{"actions":["read"]}},{"address":"a.swap","change":{"actions":["delete","create"]}}]}';;
esac
`
	exit, addrs, err = Terraform{Bin: fakeTerraform(t, script)}.Plan(ctx, w)
	if exit != 2 || err != nil || strings.Join(addrs, ",") != "a.one,a.swap" {
		t.Errorf("drift: %d %v %v", exit, addrs, err)
	}

	// exit 2 but `show` fails or prints garbage: still exit 2, with an error and no addresses (never "no drift")
	exit, addrs, err = Terraform{Bin: fakeTerraform(t, "case \"$1\" in plan) exit 2;; show) exit 1;; esac\n")}.Plan(ctx, w)
	if exit != 2 || addrs != nil || err == nil || !strings.Contains(err.Error(), "terraform show") {
		t.Errorf("show failed: %d %v %v", exit, addrs, err)
	}
	exit, addrs, err = Terraform{Bin: fakeTerraform(t, "case \"$1\" in plan) exit 2;; show) echo 'not json';; esac\n")}.Plan(ctx, w)
	if exit != 2 || addrs != nil || err == nil || !strings.Contains(err.Error(), "show -json") {
		t.Errorf("garbage plan json: %d %v %v", exit, addrs, err)
	}

	// a binary that is not there
	exit, _, err = Terraform{Bin: filepath.Join(t.TempDir(), "absent")}.Plan(ctx, w)
	if exit != 1 || err == nil {
		t.Errorf("missing binary: %d %v", exit, err)
	}
}

func TestAddressesOfIsNeverEmptyOnBadJSON(t *testing.T) {
	for _, in := range []string{``, `{`, `[]`, `"x"`} {
		if a, err := AddressesOf([]byte(in)); err == nil || a != nil {
			t.Errorf("%q: %v %v", in, a, err)
		}
	}
	if a, err := AddressesOf([]byte(`{}`)); err != nil || len(a) != 0 {
		t.Errorf("no changes: %v %v", a, err)
	}
	// an empty action list is not no-op: it is reported
	a, err := AddressesOf([]byte(`{"resource_changes":[{"address":"x","change":{"actions":[]}},{"address":"y","change":{"actions":["no-op","read"]}}]}`))
	if err != nil || strings.Join(a, ",") != "x,y" {
		t.Errorf("%v %v", a, err)
	}
}

// ---- HTTPEvidence -----------------------------------------------------------------------------------------------

type tokFn func(context.Context) (string, error)

func (f tokFn) Token(ctx context.Context) (string, error) { return f(ctx) }

func evidenceServer(t *testing.T, pages map[string]string, auth *[]string, queries *[]url.Values) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*auth = append(*auth, r.Header.Get("Authorization"))
		*queries = append(*queries, r.URL.Query())
		body, ok := pages[r.URL.Path+"?after="+r.URL.Query().Get("after")]
		if !ok {
			http.Error(w, "no page "+r.URL.String(), 404)
			return
		}
		w.Write([]byte(body))
	}))
}

func TestHTTPEvidenceOutcomesAndApplies(t *testing.T) {
	var auth []string
	var qs []url.Values
	srv := evidenceServer(t, map[string]string{
		"/v1/evidence?after=": `{"next":7,"items":[
		  {"outcome":{"started_at":"2026-11-07T10:00:00Z","finished_at":"2026-11-07T10:05:00Z","applied":true,"digests":{"sha256":"sha256:aa"}},"destination":{"environment":"prod"},"change":{"id":"chg-1"}}]}`,
		"/v1/evidence?after=7": `{"items":[
		  {"outcome":{"started_at":"2026-11-07T11:00:00Z","finished_at":"2026-11-07T11:05:00Z","applied":false},"destination":{"environment":"prod"},"change":{"id":"chg-2"}},
		  {"outcome":{"started_at":"2026-11-07T11:10:00Z","finished_at":"2026-11-07T11:15:00Z","applied":true},"change":{"id":"chg-3","env":"stage"}},
		  {"outcome":{"applied":true},"destination":{"environment":"prod"},"change":{"id":"chg-4"}},
		  {"outcome":{"started_at":"2026-11-07T12:00:00Z","finished_at":"2026-11-07T12:05:00Z","applied":true},"destination":{"environment":"prod"},"change":{}},
		  {"outcome":{"started_at":"bad","finished_at":"2026-11-07T12:05:00Z","applied":true},"destination":{"environment":"prod"},"change":{"id":"chg-5"}}]}`,
	}, &auth, &qs)
	defer srv.Close()
	n := 0
	e := &HTTPEvidence{Base: srv.URL + "/", HTTP: srv.Client(), Token: tokFn(func(context.Context) (string, error) {
		n++
		return fmt.Sprintf("tok%d", n), nil
	})}
	since := time.Date(2026, 11, 7, 9, 0, 0, 0, time.FixedZone("x", 3600)) // 08:00Z: sent in UTC

	outs, err := e.Outcomes(context.Background(), since)
	if err != nil {
		t.Fatal(err)
	}
	// windowless outcomes explain no state write and are dropped; applied=false still has a window
	var got []string
	for _, o := range outs {
		got = append(got, fmt.Sprintf("%s %s-%s", o.Env, o.Started.Format("15:04"), o.Finished.Format("15:04")))
	}
	if strings.Join(got, "|") != "prod 10:00-10:05|prod 11:00-11:05| 11:10-11:15|prod 12:00-12:05" {
		t.Errorf("outcomes %q", got)
	}
	if qs[0].Get("tool") != "deploy.outcome" || qs[0].Get("since") != "2026-11-07T08:00:00Z" || qs[0].Get("limit") != "200" || qs[1].Get("after") != "7" {
		t.Errorf("queries %v", qs)
	}
	// the token is read fresh for each request
	if len(auth) != 2 || auth[0] != "Bearer tok1" || auth[1] != "Bearer tok2" {
		t.Errorf("auth %v", auth)
	}

	ap, err := e.Applies(context.Background(), since)
	if err != nil {
		t.Fatal(err)
	}
	// kept: applied, with a window and a change id. Env falls back to change.env.
	if len(ap) != 2 || ap[0].Change != "chg-1" || ap[0].Env != "prod" || ap[0].Digest != "sha256:aa" ||
		ap[1].Change != "chg-3" || ap[1].Env != "stage" || ap[1].Digest != "" {
		t.Errorf("applies %+v", ap)
	}
}

func TestHTTPEvidenceReportedKeepsOnlyTheDetectorsKinds(t *testing.T) {
	var auth []string
	var qs []url.Values
	srv := evidenceServer(t, map[string]string{"/v1/exceptions?after=": `{"items":[
	  {"exception":{"kind":"drift","observed":"sha256:f"},"destination":{"workspace":{"backend":"s3","key":"k","name":"default"}}},
	  {"exception":{"kind":"untraced-apply","state":{"version":"v9"}},"destination":{"workspace":{"backend":"s3","key":"k","name":"default"}}},
	  {"exception":{"kind":"something-else"},"destination":{"workspace":{"key":"k"}}}]}`}, &auth, &qs)
	defer srv.Close()
	e := &HTTPEvidence{Base: srv.URL, Token: tokFn(func(context.Context) (string, error) { return "t", nil })}
	rs, err := e.Reported(context.Background(), t0)
	if err != nil || len(rs) != 2 || rs[0] != (Reported{Kind: "drift", Backend: "s3", Key: "k", Name: "default", Fingerprint: "sha256:f"}) ||
		rs[1] != (Reported{Kind: "untraced-apply", Backend: "s3", Key: "k", Name: "default", Version: "v9"}) {
		t.Fatalf("%+v %v", rs, err)
	}
	if qs[0].Get("tool") != "deploy.exception" {
		t.Errorf("%v", qs[0])
	}
}

func TestHTTPEvidenceFailuresAreErrorsNeverEmptyAnswers(t *testing.T) {
	ctx := context.Background()
	okTok := tokFn(func(context.Context) (string, error) { return "t", nil })
	mk := func(h http.HandlerFunc) *HTTPEvidence {
		s := httptest.NewServer(h)
		t.Cleanup(s.Close)
		return &HTTPEvidence{Base: s.URL, Token: okTok}
	}
	for name, e := range map[string]*HTTPEvidence{
		"403":      mk(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "forbidden", 403) }),
		"not json": mk(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) }),
		"oversize": mk(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(strings.Repeat(" ", maxEvidence+5))) }),
		"redirect": mk(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", 302) }),
		"forever":  mk(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"items":[],"next":1}`)) }),
		"token":    {Base: "http://127.0.0.1:1", Token: tokFn(func(context.Context) (string, error) { return "", errors.New("no token") })},
		"refused":  {Base: "http://127.0.0.1:1", Token: okTok},
		"bad url":  {Base: "http://[::1", Token: okTok},
	} {
		if o, err := e.Outcomes(ctx, t0); err == nil || o != nil {
			t.Errorf("%s Outcomes: %v %v", name, o, err)
		}
		if r, err := e.Reported(ctx, t0); err == nil || r != nil {
			t.Errorf("%s Reported: %v %v", name, r, err)
		}
		if a, err := e.Applies(ctx, t0); err == nil || a != nil {
			t.Errorf("%s Applies: %v %v", name, a, err)
		}
	}
}

func TestHTTPEvidenceStopsAfterTwentyPages(t *testing.T) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.Write([]byte(`{"items":[],"next":1}`))
	}))
	defer s.Close()
	e := &HTTPEvidence{Base: s.URL, Token: tokFn(func(context.Context) (string, error) { return "t", nil })}
	if _, err := e.Outcomes(context.Background(), t0); err == nil || !strings.Contains(err.Error(), "over 20 pages") || n.Load() != 20 {
		t.Errorf("%v after %d pages", err, n.Load())
	}
}

func TestStrAndLookupWalkNestedMaps(t *testing.T) {
	m := map[string]any{"a": map[string]any{"b": "x", "n": 3.0}, "s": "top"}
	if str(m, "a", "b") != "x" || str(m, "s") != "top" || str(m, "a", "n") != "" || str(m, "a", "missing", "b") != "" || str(m, "s", "b") != "" {
		t.Error("str")
	}
	if lookup(m, "a", "n") != 3.0 || lookup(m, "zz", "n") != nil {
		t.Error("lookup")
	}
}

// ---- the detector's remaining branches -------------------------------------------------------------------------

func TestWorkspaceBackendDefaultsToS3(t *testing.T) {
	if (Workspace{}).backend() != "s3" || (Workspace{Backend: "gcs"}).backend() != "gcs" {
		t.Error("backend")
	}
}

func TestDetectorDefaultsClockAndLogger(t *testing.T) {
	d := &Detector{}
	if time.Since(d.now()) > time.Minute || d.log() == nil {
		t.Error("defaults")
	}
}

func TestDriftErrorPathsAndOutputsOnlyDiff(t *testing.T) {
	ctx := context.Background()
	// an unreadable list of what is reported means nothing is planned or posted
	d, c := detector(fakePlan{exit: 2, addrs: []string{"a"}}, nil, nil, fakeEv{})
	d.Ev = erroringEv{}
	if err := d.Drift(ctx); err == nil || !strings.Contains(err.Error(), "already reported") || len(c.reqs) != 0 {
		t.Errorf("%v %d", err, len(c.reqs))
	}
	// a plan that failed to run, or exited with something other than 0/2, is an error and files nothing
	for name, p := range map[string]fakePlan{"failed": {err: errors.New("boom")}, "exit 3": {exit: 3}} {
		d, c := detector(p, nil, nil, fakeEv{})
		if err := d.Drift(ctx); err == nil || len(c.reqs) != 0 {
			t.Errorf("%s: %v %d", name, err, len(c.reqs))
		}
	}
	// exit 2 with no addresses (outputs only) is still reported, named as such
	d, c = detector(fakePlan{exit: 2}, nil, nil, fakeEv{})
	if err := d.Drift(ctx); err != nil || len(c.reqs) != 1 {
		t.Fatalf("%v %d", err, len(c.reqs))
	}
	addrs, _ := c.reqs[0].Record.Exception["addresses"].([]string)
	if len(addrs) != 1 || addrs[0] != "(outputs or data only)" {
		t.Errorf("%v", addrs)
	}
	// a huge diff is capped in the record but the fingerprint covers all of it
	many := make([]string, 4100)
	for i := range many {
		many[i] = fmt.Sprintf("r.%d", i)
	}
	d, c = detector(fakePlan{exit: 2, addrs: many}, nil, nil, fakeEv{})
	if err := d.Drift(ctx); err != nil || len(c.reqs) != 1 {
		t.Fatalf("%v", err)
	}
	if got := c.reqs[0].Record.Exception["addresses"].([]string); len(got) != 4000 {
		t.Errorf("%d addresses recorded", len(got))
	}
	if c.reqs[0].Record.Exception["observed"] != Fingerprint(many) {
		t.Error("the fingerprint is not of the whole diff")
	}
	// a posting failure is an error that names the workspace
	d, _ = detector(fakePlan{exit: 2, addrs: []string{"a"}}, nil, nil, fakeEv{})
	d.Core = failingCore{}
	if err := d.Drift(ctx); err == nil || !strings.Contains(err.Error(), ws.Key) {
		t.Errorf("%v", err)
	}
}

type erroringEv struct{}

func (erroringEv) Outcomes(context.Context, time.Time) ([]Outcome, error) {
	return nil, errors.New("evidence down")
}
func (erroringEv) Reported(context.Context, time.Time) ([]Reported, error) {
	return nil, errors.New("evidence down")
}

type reportedErrEv struct{ fakeEv }

func (reportedErrEv) Reported(context.Context, time.Time) ([]Reported, error) {
	return nil, errors.New("reported down")
}

type failingCore struct{}

func (failingCore) Record(context.Context, *client.RecordRequest) (*client.RecordRef, error) {
	return nil, errors.New("core said no")
}

type errState struct{}

func (errState) ListVersions(context.Context, string, string) ([]StateVersion, error) {
	return nil, errors.New("s3 down")
}

type errTrail struct{ asked int }

func (e *errTrail) StatePuts(context.Context, string, string, time.Time, time.Time) ([]PutEvent, error) {
	e.asked++
	return nil, errors.New("trail down")
}

func TestUntracedRefusalsAndErrorPaths(t *testing.T) {
	ctx := context.Background()
	stale := fakeState{{ID: "v1", Modified: t0.Add(-30 * time.Minute)}}

	// a blind outcome list or a blind reported list reports nothing
	d, c := detector(fakePlan{}, stale, &fakeTrail{}, fakeEv{err: errors.New("down")})
	if err := d.Untraced(ctx); err == nil || !strings.Contains(err.Error(), "deploy.outcome") || len(c.reqs) != 0 {
		t.Errorf("%v %d", err, len(c.reqs))
	}
	d, c = detector(fakePlan{}, stale, &fakeTrail{}, fakeEv{})
	d.Ev = reportedErrEv{}
	if err := d.Untraced(ctx); err == nil || !strings.Contains(err.Error(), "already reported") || len(c.reqs) != 0 {
		t.Errorf("%v %d", err, len(c.reqs))
	}

	// a non-S3 backend is refused, not silently skipped; the other workspaces still run
	d, c = detector(fakePlan{}, stale, &fakeTrail{}, fakeEv{})
	gcs := Workspace{Name: "g", Key: "g/state", Bucket: "gb", Env: "prod", Backend: "gcs"}
	d.Cfg.Workspaces = []Workspace{gcs, ws}
	err := d.Untraced(ctx)
	if err == nil || !strings.Contains(err.Error(), "S3 backends only") || len(c.reqs) != 1 {
		t.Errorf("%v %d", err, len(c.reqs))
	}

	// a state listing that fails is an error naming the key
	d, c = detector(fakePlan{}, errState{}, &fakeTrail{}, fakeEv{})
	if err := d.Untraced(ctx); err == nil || !strings.Contains(err.Error(), "versions of "+ws.Key) || len(c.reqs) != 0 {
		t.Errorf("%v", err)
	}

	// CloudTrail down: the exception is still filed, principal unknown, and the trail is asked once for two versions
	tr := &errTrail{}
	two := fakeState{{ID: "v1", Modified: t0.Add(-30 * time.Minute)}, {ID: "v2", Modified: t0.Add(-40 * time.Minute)}}
	d, c = detector(fakePlan{}, two, nil, fakeEv{})
	d.Trail = tr
	if err := d.Untraced(ctx); err != nil || len(c.reqs) != 2 || tr.asked != 1 {
		t.Fatalf("%v reqs=%d asked=%d", err, len(c.reqs), tr.asked)
	}
	if got := c.reqs[0].Record.Exception["actor"]; got != "unknown" {
		t.Errorf("actor %v", got)
	}

	// a posting failure is an error and does not stop the next version
	d, _ = detector(fakePlan{}, two, &fakeTrail{}, fakeEv{})
	d.Core = failingCore{}
	if err := d.Untraced(ctx); err == nil || strings.Count(err.Error(), "core said no") != 2 {
		t.Errorf("%v", err)
	}
}

func TestUntracedWindowSettleSlackAndDedup(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		mod  time.Time
		outs []Outcome
		done []Reported
		want int
	}{
		"older than the window (2h)":         {t0.Add(-2*time.Hour - time.Second), nil, nil, 0},
		"exactly at the window start":        {t0.Add(-2 * time.Hour), nil, nil, 1},
		"younger than settle (10m)":          {t0.Add(-9 * time.Minute), nil, nil, 0},
		"exactly at settle":                  {t0.Add(-10 * time.Minute), nil, nil, 1},
		"inside an apply window":             {t0.Add(-30 * time.Minute), []Outcome{{"prod", t0.Add(-35 * time.Minute), t0.Add(-25 * time.Minute)}}, nil, 0},
		"within slack after the window":      {t0.Add(-30 * time.Minute), []Outcome{{"prod", t0.Add(-50 * time.Minute), t0.Add(-35 * time.Minute)}}, nil, 0},
		"outside slack":                      {t0.Add(-30 * time.Minute), []Outcome{{"prod", t0.Add(-50 * time.Minute), t0.Add(-35*time.Minute - time.Second)}}, nil, 1},
		"another environment does not cover": {t0.Add(-30 * time.Minute), []Outcome{{"stage", t0.Add(-35 * time.Minute), t0.Add(-25 * time.Minute)}}, nil, 1},
		"already reported":                   {t0.Add(-30 * time.Minute), nil, []Reported{{Kind: "untraced-apply", Backend: "s3", Key: ws.Key, Name: ws.Name, Version: "v1"}}, 0},
		"reported for another workspace":     {t0.Add(-30 * time.Minute), nil, []Reported{{Kind: "untraced-apply", Backend: "s3", Key: ws.Key, Name: "other", Version: "v1"}}, 1},
		"drift report is not a version one":  {t0.Add(-30 * time.Minute), nil, []Reported{{Kind: "drift", Backend: "s3", Key: ws.Key, Name: ws.Name, Version: "v1"}}, 1},
	}
	for name, c := range cases {
		d, core := detector(fakePlan{}, fakeState{{ID: "v1", Modified: c.mod}}, &fakeTrail{}, fakeEv{outs: c.outs, reported: c.done})
		if err := d.Untraced(ctx); err != nil || len(core.reqs) != c.want {
			t.Errorf("%s: err=%v reports=%d want %d", name, err, len(core.reqs), c.want)
		}
	}
}

func TestNearestPicksTheClosestWithinSlack(t *testing.T) {
	at := t0
	puts := []PutEvent{{at.Add(-4 * time.Minute), "far"}, {at.Add(90 * time.Second), "near"}, {at.Add(10 * time.Minute), "outside"}}
	if got := nearest(puts, at, 5*time.Minute); got != "near" {
		t.Errorf("%q", got)
	}
	if got := nearest(puts[2:], at, 5*time.Minute); got != "" {
		t.Errorf("%q", got)
	}
	if got := nearest(nil, at, time.Minute); got != "" {
		t.Errorf("%q", got)
	}
}

func TestJoinErrsAndFingerprintOrderInsensitive(t *testing.T) {
	if joinErrs(nil) != nil || joinErrs([]string{"a", "b"}).Error() != "a; b" {
		t.Error("joinErrs")
	}
	in := []string{"b", "a"}
	if Fingerprint(in) != Fingerprint([]string{"a", "b"}) || in[0] != "b" {
		t.Error("fingerprint depends on order or sorts the caller's slice")
	}
	if Fingerprint([]string{"a"}) == Fingerprint([]string{"a", "b"}) {
		t.Error("collision")
	}
}

// A report from a sender that may not speak for its cluster is in the evidence and explains nothing: with it alone a state write stays
// unexplained, with the real outcome it is explained. Nor does such a report stand in for one the detector filed.
func TestAReportThatDoesNotCountExplainsNoStateWrite(t *testing.T) {
	const why = `"unattached":"not the sender's cluster: recorded, not acted on",`
	v := StateVersion{"v1", t0.Add(-time.Hour)}
	outcome := func(unattached string) string {
		return fmt.Sprintf(`{%s"outcome":{"started_at":%q,"finished_at":%q,"applied":true},"destination":{"environment":"prod"},"change":{"id":"chg-1"}}`,
			unattached, v.Modified.Add(-3*time.Minute).Format(time.RFC3339), v.Modified.Add(time.Minute).Format(time.RFC3339))
	}
	filed := func(unattached string) string {
		return fmt.Sprintf(`{%s"exception":{"kind":"untraced-apply","state":{"version":"v1"}},"destination":{"workspace":{"backend":"s3","key":%q,"name":"default"}}}`,
			unattached, ws.Key)
	}
	for name, c := range map[string]struct {
		outcomes, reported []string
		posts, applies     int
	}{
		"the ignored outcome alone":          {[]string{outcome(why)}, nil, 1, 0},
		"the real outcome":                   {[]string{outcome("")}, nil, 0, 1},
		"both":                               {[]string{outcome(why), outcome("")}, nil, 0, 1},
		"unattached for another reason":      {[]string{outcome(`"unattached":"no such change: the outcome is recorded, not attached",`)}, nil, 0, 1},
		"an ignored report of the same kind": {nil, []string{filed(why + `"provider":{"name":"argocd-agent"},`)}, 1, 0},
		"the detector's own report":          {nil, []string{filed("")}, 0, 0},
		"the detector's own, ignored":        {nil, []string{filed(why + `"provider":{"name":"observe-aws"},`)}, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var auth []string
			var qs []url.Values
			srv := evidenceServer(t, map[string]string{"/v1/evidence?after=": `{"items":[` + strings.Join(c.outcomes, ",") + `]}`,
				"/v1/exceptions?after=": `{"items":[` + strings.Join(c.reported, ",") + `]}`}, &auth, &qs)
			defer srv.Close()
			e := &HTTPEvidence{Base: srv.URL, HTTP: srv.Client(), Token: tokFn(func(context.Context) (string, error) { return "t", nil })}
			d, core := detector(nil, fakeState{v}, &fakeTrail{}, fakeEv{})
			d.Ev = e
			if err := d.Untraced(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(core.reqs) != c.posts {
				t.Errorf("%d reports, want %d", len(core.reqs), c.posts)
			}
			if as, err := e.Applies(context.Background(), t0.Add(-24*time.Hour)); err != nil || len(as) != c.applies {
				t.Errorf("%d applies, want %d (%v)", len(as), c.applies, err)
			}
		})
	}
}

// The detector's own provider has a protection entry, so the core marks its workspace reports as not counted. A second run still knows
// them, and files nothing new, for a drift and for an untraced apply.
func TestTheDetectorKnowsItsOwnReportsThatDoNotCount(t *testing.T) {
	var items []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/exceptions" {
			_, _ = w.Write([]byte(`{"items":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[` + strings.Join(items, ",") + `]}`))
	}))
	defer srv.Close()
	d, core := detector(fakePlan{exit: 2, addrs: []string{"aws_s3_bucket.logs"}}, fakeState{StateVersion{"v1", t0.Add(-time.Hour)}}, &fakeTrail{}, fakeEv{})
	d.Ev = &HTTPEvidence{Base: srv.URL, HTTP: srv.Client(), Token: tokFn(func(context.Context) (string, error) { return "t", nil })}
	run := func() {
		t.Helper()
		if err := d.Drift(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := d.Untraced(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	run()
	if len(core.reqs) != 2 {
		t.Fatalf("%d reports in the first run, want the drift and the untraced apply", len(core.reqs))
	}
	for _, r := range core.reqs { // as the core records them
		b, err := json.Marshal(map[string]any{"tool": r.Kind, "destination": r.Record.Destination, "exception": r.Record.Exception,
			"provider": map[string]any{"name": ProviderName}, "unattached": "not the sender's cluster: the report names no cluster"})
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, string(b))
	}
	run()
	if len(core.reqs) != 2 {
		t.Errorf("the second run filed %d reports again", len(core.reqs)-2)
	}
}
