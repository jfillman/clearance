// Command clearance-wait is the PreSync hook the Argo CD plugin injects while a change is held for people
// (G-ARGO-5). It polls the core's generic wait route (GET /v1/clearances/{id}/wait) until the change is decided:
//
//	exit 0  cleared: the sync goes on
//	exit 1  denied, expired, superseded or otherwise not clearable (or the core refused the call): the sync fails
//	exit 2  timed out still holding, or the core is in chain-suspect and can record no decision: the sync fails; a new sync waits again
//	exit 3  a usage error
//
// Its last line is also the container's termination message, so Argo CD's UI and history read
// "clearance awaiting approval: ..." for the PreSync hook. It is not a control: `argocd app sync --strategy apply`
// skips hooks, and the admission policy (a ClearanceGrant per protected namespace) still refuses objects that no
// grant covers.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
	"github.com/jfillman/clearance/internal/statusurl"
	"github.com/jfillman/clearance/internal/tlsutil"
	"github.com/jfillman/clearance/internal/token/trust"
)

// Exit codes.
const (
	ExitCleared = 0
	ExitFailed  = 1
	ExitTimeout = 2
	ExitUsage   = 3
)

// Core is the part of the Clearance client the wait uses.
type Core interface {
	Clearance(ctx context.Context, id string) (*client.ClearanceAnswer, error)
	Wait(ctx context.Context, id, known string, timeout time.Duration) (*client.WaitAnswer, error)
}

// Options are one wait's settings.
type Options struct {
	ChangeID string
	Timeout  time.Duration // the whole wait
	Poll     time.Duration // one long poll (1 to 60 s)
	Backoff  time.Duration // between attempts while the core is unreachable
	Now      func() time.Time
	Sleep    func(context.Context, time.Duration)
	Out      io.Writer
	// Readyz reads the core's GET /readyz and returns the HTTP status and the body. Nil: the wait never looks (it is
	// how the wait behaved before it could tell chain-suspect). An error changes nothing.
	Readyz func(context.Context) (int, []byte, error)
	// Err is where the chain-suspect line goes (stderr); nil: nowhere.
	Err io.Writer
	// GrantedTimeout is how long a change that is cleared but not yet granted (the agent has not reported an active grant that
	// lists it) is waited for, from the first time it was seen cleared; past it the wait exits 0 with a warning (the admission
	// policy is still the control). Zero: DefaultGrantedTimeout; negative: do not wait for the grant. A core that does not
	// answer `granted` (an older one) is not waited for.
	GrantedTimeout time.Duration
	// AfterHook: this is the second wait Job (docs/gate/second-wait-job.md). In a full sync the hook has waited for the grant before it,
	// so a change that is cleared the first time it is read is waited for afterHookGrant at most, and not GrantedTimeout once more.
	// One that is seen held first is waited for as the hook does it: a sync that runs no hooks has only this Job.
	AfterHook bool
	// GrantedPoll is the time between two reads of a cleared change that is not yet granted (zero: 2 s).
	GrantedPoll time.Duration
	// Verify checks a cleared answer's clearance token (trust.go); nil: the answer's word is taken. A change it refuses is
	// not cleared, whatever the answer says.
	Verify func(context.Context, *client.ClearanceAnswer) error
}

// DefaultGrantedTimeout bounds the wait for the agent's grant (the agent's pass is 30 s, or 5 s while a change waits).
const DefaultGrantedTimeout = 2 * time.Minute

// afterHookGrant bounds that wait when the change was cleared before the second Job first read it. In a sync without hooks the clear can
// have come just before that, and the agent then writes the grant on its next pass. That can be a whole --grant-interval away, 30 s by
// default: the agent goes faster only after a pass in which the core told it that a change waits. The rest is for the pass itself.
const afterHookGrant = 40 * time.Second

// suspectCheckEvery is the least time between two reads of /readyz.
const suspectCheckEvery = 30 * time.Second

// chainSuspect reports whether the core answered 503 with state chain-suspect (the body the core writes), and its seq and reason.
func chainSuspect(ctx context.Context, o Options) (seq int64, reason string, ok bool) {
	status, body, err := o.Readyz(ctx)
	if err != nil || status != http.StatusServiceUnavailable {
		return 0, "", false
	}
	var s struct {
		State  string `json:"state"`
		Seq    int64  `json:"seq"`
		Reason string `json:"reason"`
	}
	if json.Unmarshal(body, &s) != nil || s.State != "chain-suspect" {
		return 0, "", false
	}
	reason = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s.Reason)
	if len(reason) > 300 {
		reason = reason[:300]
	}
	return s.Seq, reason, true
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// checked is core with every cleared answer's token verified: a cleared answer whose token does not verify is an error,
// so nothing in Wait can act on one.
type checked struct {
	Core
	verify func(context.Context, *client.ClearanceAnswer) error
}

// errUntrusted is a cleared answer that is not believed.
var errUntrusted = errors.New("the change's clearance token is not one this Job trusts")

func (c checked) check(ctx context.Context, a *client.ClearanceAnswer) error {
	if a.State != "cleared" {
		return nil
	}
	err := c.verify(ctx, a)
	if err != nil && !errors.Is(err, client.ErrCoreUnavailable) {
		return fmt.Errorf("%w: %w", errUntrusted, err)
	}
	return err
}

func (c checked) Clearance(ctx context.Context, id string) (*client.ClearanceAnswer, error) {
	a, err := c.Core.Clearance(ctx, id)
	if err == nil {
		err = c.check(ctx, a)
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (c checked) Wait(ctx context.Context, id, known string, timeout time.Duration) (*client.WaitAnswer, error) {
	a, err := c.Core.Wait(ctx, id, known, timeout)
	if err == nil {
		err = c.check(ctx, &a.ClearanceAnswer)
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

// Wait blocks until the change is cleared, or it cannot be, and returns the exit code and the message.
func Wait(ctx context.Context, core Core, o Options) (int, string) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = sleep
	}
	if o.Verify != nil {
		core = checked{core, o.Verify}
	}
	deadline := o.Now().Add(o.Timeout)
	logf := func(format string, a ...any) {
		if o.Out != nil {
			fmt.Fprintf(o.Out, format+"\n", a...)
		}
	}
	state := ""
	var clearedAt time.Time // when the change was first seen cleared and not granted (CF-38)
	grantedTimeout, grantedPoll := o.GrantedTimeout, o.GrantedPoll
	if grantedTimeout == 0 {
		grantedTimeout = DefaultGrantedTimeout
	}
	if grantedPoll <= 0 {
		grantedPoll = 2 * time.Second
	}
	var lastCheck time.Time
	// suspect reads /readyz at most once every 30 s; true: the core is in chain-suspect, and the line is written.
	suspect := func() (string, bool) {
		if o.Readyz == nil {
			return "", false
		}
		if now := o.Now(); !lastCheck.IsZero() && now.Sub(lastCheck) < suspectCheckEvery {
			return "", false
		}
		lastCheck = o.Now()
		seq, reason, ok := chainSuspect(ctx, o)
		if !ok {
			return "", false
		}
		line := fmt.Sprintf("clearance-wait: the core is in chain-suspect (first bad record seq %d: %s); no decision can be recorded until an operator clears it. See docs/upgrade.md, chain-suspect recovery.", seq, reason)
		if o.Err != nil {
			fmt.Fprintln(o.Err, line)
		}
		now := fmt.Sprintf("is still %q", state)
		if state == "" {
			now = "is still waiting for its first answer"
		}
		return fmt.Sprintf("clearance awaiting approval: change %s %s and the core is in chain-suspect (first bad record seq %d); nothing was applied", o.ChangeID, now, seq), true
	}
	for {
		if msg, ok := suspect(); ok {
			return ExitTimeout, msg
		}
		remaining := deadline.Sub(o.Now())
		if remaining <= 0 && !clearedAt.IsZero() {
			// Cleared, and only the agent's grant is awaited: the overall bound ends the wait as the grant bound does. The
			// change is read once more first, so one revoked in the last poll interval is not let through as cleared.
			ans, err := core.Clearance(ctx, o.ChangeID)
			switch {
			case errors.Is(err, errUntrusted):
				return ExitFailed, fmt.Sprintf("clearance refused: change %s: %v; nothing was applied", o.ChangeID, err)
			case err != nil:
				return ExitTimeout, fmt.Sprintf("clearance awaiting approval: change %s could not be read again before --timeout ended (%v); nothing was applied", o.ChangeID, err)
			case ans.State == "cleared" && ans.Granted != nil && *ans.Granted:
				return ExitCleared, fmt.Sprintf("clearance cleared: change %s", ans.ID)
			case ans.State == "cleared":
				return ExitCleared, fmt.Sprintf("clearance cleared: change %s; WARNING: no active grant listed it before --timeout ended, so the sync may be refused by the admission policy until the agent writes it", ans.ID)
			case ans.State == "holding":
				return ExitTimeout, fmt.Sprintf("clearance awaiting approval: change %s is %q again after %s; nothing was applied", ans.ID, ans.State, o.Timeout)
			default:
				return ExitFailed, fmt.Sprintf("clearance %s: change %s will not clear (%s); nothing was applied", ans.State, ans.ID, ans.State)
			}
		}
		if remaining <= 0 {
			return ExitTimeout, fmt.Sprintf("clearance awaiting approval: change %s is still %q after %s; nothing was applied", o.ChangeID, state, o.Timeout)
		}
		var ans *client.ClearanceAnswer
		var err error
		if state == "" || !clearedAt.IsZero() {
			ans, err = core.Clearance(ctx, o.ChangeID)
		} else {
			var w *client.WaitAnswer
			poll := min(o.Poll, remaining)
			if poll < time.Second {
				poll = time.Second
			}
			w, err = core.Wait(ctx, o.ChangeID, state, poll.Truncate(time.Second))
			if w != nil {
				ans = &w.ClearanceAnswer
			}
		}
		switch {
		case err == nil:
		case errors.Is(err, client.ErrCoreUnavailable) || errors.Is(err, context.DeadlineExceeded):
			logf("the core is unreachable (%v); retrying", err)
			o.Sleep(ctx, o.Backoff)
			if ctx.Err() != nil {
				return ExitFailed, "clearance awaiting approval: interrupted"
			}
			continue
		case errors.Is(err, errUntrusted):
			return ExitFailed, fmt.Sprintf("clearance refused: change %s: %v; nothing was applied", o.ChangeID, err)
		case errors.Is(err, client.ErrToken):
			return ExitFailed, fmt.Sprintf("clearance awaiting approval: no token to call the core with (the projected clearance token): %v", err)
		case errors.Is(err, client.ErrBadResponse):
			return ExitFailed, fmt.Sprintf("clearance awaiting approval: the core's answer for %s was unreadable: %v", o.ChangeID, err)
		default:
			var api *client.APIError
			if errors.As(err, &api) {
				return ExitFailed, fmt.Sprintf("clearance awaiting approval: the core refused the wait for %s: %v", o.ChangeID, err)
			}
			return ExitFailed, fmt.Sprintf("clearance awaiting approval: the wait for %s failed: %v", o.ChangeID, err)
		}
		first := state == ""
		if ans.State != state {
			logf("change %s (%s/%s, tier %d) is %s", ans.ID, ans.App, ans.Env, ans.Tier, ans.State)
		}
		state = ans.State
		switch state {
		case "cleared":
			by := ""
			if ans.ClearedBy != nil {
				by = " by " + *ans.ClearedBy
			}
			if ans.Granted != nil && !*ans.Granted && grantedTimeout > 0 {
				// Cleared, but no active grant lists the change yet: Argo CD's sync would be refused by the admission policy
				// until the agent writes it. Wait for the agent's report, to a bound.
				if clearedAt.IsZero() {
					clearedAt = o.Now()
					if first && o.AfterHook {
						grantedTimeout = min(grantedTimeout, afterHookGrant)
					}
					logf("change %s is cleared%s; waiting for the agent's grant (at most %s)", ans.ID, by, grantedTimeout)
				}
				if waited := o.Now().Sub(clearedAt); waited >= grantedTimeout {
					return ExitCleared, fmt.Sprintf("clearance cleared: change %s%s; WARNING: no active grant listed it after %s, so the sync may be refused by the admission policy until the agent writes it", ans.ID, by, waited.Truncate(time.Second))
				}
				o.Sleep(ctx, grantedPoll)
				if ctx.Err() != nil {
					return ExitFailed, "clearance awaiting approval: interrupted"
				}
				continue
			}
			return ExitCleared, fmt.Sprintf("clearance cleared: change %s%s", ans.ID, by)
		case "holding":
		default:
			return ExitFailed, fmt.Sprintf("clearance %s: change %s will not clear (%s); nothing was applied", state, ans.ID, state)
		}
	}
}

func main() {
	fs := flag.NewFlagSet("clearance-wait", flag.ContinueOnError)
	id := fs.String("change", os.Getenv("CLEARANCE_CHANGE_ID"), "the change to wait for (CLEARANCE_CHANGE_ID)")
	timeout := fs.Duration("timeout", 24*time.Hour, "give up after this long (exit 2)")
	poll := fs.Duration("poll", 30*time.Second, "one long poll, 1s to 60s")
	url := fs.String("url", os.Getenv("CLEARANCE_URL"), "the core (CLEARANCE_URL)")
	statusURL := fs.String("status-url", os.Getenv("CLEARANCE_STATUS_URL"), "where to read /readyz from, when the core's own Service drops a not-ready core: the core's -status Service (CLEARANCE_STATUS_URL); empty: --url")
	tokenFile := fs.String("token-file", orDefault(os.Getenv("CLEARANCE_TOKEN_FILE"), "/var/run/secrets/tokens/clearance"), "the projected service-account token, audience clearance")
	caFile := fs.String("ca-file", orDefault(os.Getenv("CLEARANCE_CA_FILE"), defaultCA()), "extra root certificates (PEM) for an https core: a private in-cluster CA (CLEARANCE_CA_FILE; default /etc/clearance-ca/ca.crt when that file is mounted)")
	grantedTimeout := fs.Duration("granted-timeout", orDefaultDur(os.Getenv("CLEARANCE_GRANTED_TIMEOUT"), DefaultGrantedTimeout), "how long a cleared change is waited for until the agent's active grant lists it (CLEARANCE_GRANTED_TIMEOUT); past it the wait exits 0 with a warning; the second wait Job waits 40s at most when the change was cleared before its first read; negative: do not wait for the grant")
	var want trust.Want
	fs.StringVar(&want.Root, "tree", "", "the tree the change's token must be for; with a trusted key, --app, --env, --cluster and --repo too")
	fs.StringVar(&want.App, "app", "", "the app the token must be for")
	fs.StringVar(&want.Env, "env", "", "the environment the token must be for")
	fs.StringVar(&want.Cluster, "cluster", "", "the cluster the token must be for")
	fs.StringVar(&want.Repo, "repo", "", "the repository, owner/name, the token must be for")
	issuer := fs.String("issuer", os.Getenv(trust.EnvIssuer), "the issuer the token must name ("+trust.EnvIssuer+"; default "+trust.DefaultIssuer+")")
	prints := fs.String("trusted-key-thumbprints", os.Getenv(trust.EnvThumbprints), "the RFC 7638 thumbprints of the keys a cleared change's token may be signed by, comma separated ("+trust.EnvThumbprints+"); empty: a cleared answer is believed without a token")
	termLog := fs.String("termination-log", "/dev/termination-log", "where the last line is written for Kubernetes")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(ExitUsage)
	}
	if *id == "" || *url == "" || *timeout <= 0 || *poll < time.Second || *poll > client.MaxWait {
		fmt.Fprintln(os.Stderr, "clearance-wait: --change and --url are required; --timeout is positive; --poll is 1s to 60s")
		os.Exit(ExitUsage)
	}
	want.ID = *id
	tr, err := trust.FromEnv(func(name string) string {
		return map[string]string{trust.EnvThumbprints: *prints, trust.EnvIssuer: *issuer}[name]
	})
	if err == nil && tr.Pin != nil && (want.Root == "" || want.App == "" || want.Env == "" || want.Cluster == "" || want.Repo == "") {
		err = errors.New("--trusted-key-thumbprints needs --tree, --app, --env, --cluster and --repo")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "clearance-wait:", err)
		os.Exit(ExitUsage)
	}
	readyBase, err := readyzBase(*url, *statusURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "clearance-wait:", err)
		os.Exit(ExitUsage)
	}
	c, err := client.New(client.Options{BaseURL: *url, Token: client.FileToken(*tokenFile), Timeout: 10 * time.Second, Retries: 1,
		UserAgent: "clearance-argocd-wait", CAFile: *caFile})
	if err != nil {
		fmt.Fprintln(os.Stderr, "clearance-wait:", err)
		os.Exit(ExitUsage)
	}
	var verify func(context.Context, *client.ClearanceAnswer) error
	if tr.Pin != nil {
		verify = verifier(tr, want, c.Keys, time.Now)
	}
	code, msg := Wait(context.Background(), c, Options{Verify: verify, ChangeID: *id, Timeout: *timeout, Poll: *poll, Backoff: 5 * time.Second, Out: os.Stdout,
		Readyz: readyzReader(readyBase, *caFile), Err: os.Stderr, GrantedTimeout: *grantedTimeout,
		AfterHook: os.Getenv(waitname.ChangeEnv) != ""})
	fmt.Println(msg)
	if code != ExitCleared {
		_ = os.WriteFile(*termLog, []byte(msg), 0o644)
	}
	os.Exit(code)
}

// readyzBase is where /readyz is read: --status-url when set (validated), otherwise --url, as before. Every other request
// goes to --url.
func readyzBase(url, statusURL string) (string, error) {
	if statusURL == "" {
		return url, nil
	}
	if err := checkStatusURL(statusURL); err != nil {
		return "", err
	}
	return statusURL, nil
}

// checkStatusURL validates --status-url as the plugin validates CLEARANCE_STATUS_URL: the one shared check (internal/statusurl).
func checkStatusURL(s string) error {
	if err := statusurl.Check(s); err != nil {
		return fmt.Errorf("--status-url %w", err)
	}
	return nil
}

// defaultCA is where the CMP's wait Job mounts the CA (cmp/job.go) when a CA ConfigMap is configured; "" when nothing is there.
func defaultCA() string {
	const p = "/etc/clearance-ca/ca.crt"
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

func orDefaultDur(v string, d time.Duration) time.Duration {
	if v == "" {
		return d
	}
	if x, err := time.ParseDuration(v); err == nil {
		return x
	}
	return d
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// readyzReader reads GET {url}/readyz with the same roots as the client: no proxy, no redirect, a short deadline, a small body.
// It sends no token (the probe takes none).
func readyzReader(base, caFile string) func(context.Context) (int, []byte, error) {
	tc, err := tlsutil.ClientConfig(caFile)
	if err != nil {
		return nil
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = tc
	hc := &http.Client{Transport: tr, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	u := strings.TrimRight(base, "/") + "/readyz"
	return func(ctx context.Context) (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("User-Agent", "clearance-argocd-wait")
		resp, err := hc.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return resp.StatusCode, b, err
	}
}
