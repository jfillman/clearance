package detect

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// AssumeRoleCreds is a CredSource that assumes roleARN with sts:AssumeRole, signed with the identity base gives, and
// externalID as the role's trust policy asks (sts:ExternalId). Each call mints a session; Shared keeps one. It gives the
// role's session or an *AssumeError, and never base's own credentials: a role that cannot be assumed reads nothing.
func AssumeRoleCreds(base CredSource, roleARN, externalID string) CredSource {
	return func(ctx context.Context, hc *http.Client, region string) (Creds, error) {
		own, err := base(ctx, hc, region)
		if err != nil {
			return Creds{}, assumeError(err, "")
		}
		// 900 s is the shortest session STS gives, and under the hour a chained role is capped at.
		q := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {roleARN}, "ExternalId": {externalID},
			"RoleSessionName": {"observe-aws"}, "DurationSeconds": {"900"}}
		req, err := stsRequest(ctx, region, q)
		if err != nil {
			return Creds{}, assumeError(err, roleARN)
		}
		Sign(req, []byte(q.Encode()), own, "sts", region, time.Now())
		body, status, err := doAWS(hc, req)
		if err != nil {
			return Creds{}, assumeError(&stsUnreachable{err}, roleARN)
		}
		if status != 200 {
			return Creds{}, assumeError(&stsRefusal{Action: "AssumeRole", Status: status, Body: body}, roleARN)
		}
		c, err := parseSTS(body)
		if err != nil || c.Expires.IsZero() { // without an expiry the session would never be renewed
			return Creds{}, assumeError(errUnusableAnswer, roleARN)
		}
		return c, nil
	}
}

// Shared keeps src's credentials in memory for every client that is given it, so a refresh is one STS call for the role
// and not one for each client. STS is called in region, whichever region a client reads. The credentials are replaced
// credsRefreshBefore before they expire; a refresh that fails is an error, not a reason to use the old ones. now may be nil.
func Shared(src CredSource, region string, now func() time.Time) CredSource {
	if now == nil {
		now = time.Now
	}
	var (
		mu  sync.Mutex
		got *Creds
	)
	return func(ctx context.Context, hc *http.Client, _ string) (Creds, error) {
		mu.Lock()
		defer mu.Unlock()
		if got != nil && got.fresh(now()) {
			return *got, nil
		}
		c, err := src(ctx, hc, region)
		if err != nil {
			return Creds{}, err
		}
		got = &c
		return c, nil
	}
}

// AssumeError says why a role was not assumed. It reaches logs and health records, so it holds the step, the role and
// STS's error code only: never STS's message, which is not under our control, and never the external id.
type AssumeError struct{ text string }

func (e *AssumeError) Error() string { return e.text }

var errUnusableAnswer = errors.New("STS's answer holds no usable credentials")

// assumeError describes err without wrapping it, so nothing else of it can be printed. role is empty when the failed
// step is taking the collector's own identity.
func assumeError(err error, role string) error {
	var refused *stsRefusal
	var unreachable *stsUnreachable
	own := role == ""
	switch {
	case errors.As(err, &refused) && own:
		return &AssumeError{"the collector's own identity could not be taken: " + refused.code()}
	case errors.As(err, &refused):
		return &AssumeError{"the reader role " + role + " was refused: " + refused.code()}
	case errors.As(err, &unreachable) && own:
		return &AssumeError{"STS could not be reached to take the collector's own identity"}
	case errors.As(err, &unreachable):
		return &AssumeError{"STS could not be reached to assume the reader role " + role}
	case own:
		return &AssumeError{"the collector's own identity could not be taken: no usable AWS credentials or web identity token"}
	default:
		return &AssumeError{"the reader role " + role + " could not be assumed: " + errUnusableAnswer.Error()}
	}
}

// stsUnreachable is a call STS did not answer (a dial failure, a timeout, a cut answer).
type stsUnreachable struct{ err error }

func (e *stsUnreachable) Error() string { return e.err.Error() }
func (e *stsUnreachable) Unwrap() error { return e.err }

// stsRefusal is a non-200 answer from STS.
type stsRefusal struct {
	Action string
	Status int
	Body   []byte
}

func (e *stsRefusal) Error() string {
	return fmt.Sprintf("sts %s: %d %s", e.Action, e.Status, clip(e.Body))
}

var stsCode = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.]{0,63}$`)

// code is STS's error code, or the HTTP status when the answer holds nothing that looks like one.
func (e *stsRefusal) code() string {
	var out struct {
		Code string `xml:"Error>Code"`
	}
	if xml.Unmarshal(e.Body, &out) == nil {
		if c := strings.TrimSpace(out.Code); stsCode.MatchString(c) {
			return c
		}
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}
