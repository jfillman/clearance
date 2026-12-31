package server_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/core"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/vocab"
)

// CLEARANCE_FRESH_AUTH_TOKEN_TIME: whether the time a person's token was made counts as their sign-in. For each setting,
// limit and kind of token: the answer, the log, and sign_in_source in the record.

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logged bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &logged
}

const tokenTimeSetting = "CLEARANCE_FRESH_AUTH_TOKEN_TIME"

func TestATokensOwnTimeAsTheSignIn(t *testing.T) {
	const limit = 10 * time.Minute
	forwarded := map[string]string{vocab.Get().OnBehalfOfHeader: "user:erin", gate.HeaderAuthTime: strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10)}
	named := map[string]string{vocab.Get().OnBehalfOfHeader: "user:erin"}
	for _, setting := range []string{"", gate.FreshTokenTimeAccept, gate.FreshTokenTimeRefuse} {
		refuse := setting != gate.FreshTokenTimeAccept
		for _, c := range []struct {
			name, token string
			headers     map[string]string
			fresh       gate.Freshness
			want        int
			notSent     bool
			source      string
		}{
			{"auth_time", "user:erin#1m", nil, gate.Freshness{Tier2: limit}, 200, false, "auth_time"},
			{"old auth_time", "user:erin#20m", nil, gate.Freshness{Tier2: limit}, 401, false, ""},
			{"iat", "user:erin#iat:1m", nil, gate.Freshness{Tier2: limit}, map[bool]int{false: 200, true: 401}[refuse], refuse, "iat"},
			{"old iat", "user:erin#iat:20m", nil, gate.Freshness{Tier2: limit}, 401, refuse, ""},
			{"neither", "user:erin#none", nil, gate.Freshness{Tier2: limit}, 401, true, ""},
			{"dev", "user:erin", nil, gate.Freshness{Tier2: limit}, 200, false, "dev"},
			{"no limit", "user:erin#iat:20h", nil, gate.Freshness{}, 200, false, ""},
			{"no limit for this tier", "user:erin#iat:20h", nil, gate.Freshness{Tier3Breakglass: limit}, 200, false, ""},
			{"exempt delegate", tower, forwarded, gate.Freshness{Tier2: limit}, 200, false, ""},
			{"delegate", tower, forwarded, gate.Freshness{Tier2: limit, Delegates: gate.FreshDelegatesRequire}, 200, false, "delegate"},
			{"delegate without the time", tower, named, gate.Freshness{Tier2: limit, Delegates: gate.FreshDelegatesRequire}, 401, false, ""},
		} {
			t.Run(fmt.Sprintf("%q/%s", setting, c.name), func(t *testing.T) {
				logged := captureLog(t)
				cfg := config(t, "")
				cfg.Auth = ageAuth()
				cfg.Gate.Fresh = c.fresh
				cfg.Gate.Fresh.TokenTime = setting
				f := newFixture(t, cfg)
				id := f.do("POST", "/v1/clearances", ci, registration(headSHA)).want(t, 200, "").body["id"].(string)
				r := f.doH("POST", "/v1/clearances/"+id+"/clear", c.token, nil, c.headers).want(t, c.want, "")
				if c.want != 200 {
					if r.body["rule"] != gate.RuleAuthNotFresh || (r.body["sign_in_time"] == gate.SignInTimeNotSent) != c.notSent || c.notSent && r.body["age"] != nil {
						t.Error(r.body)
					}
					if hint, _ := r.body["hint"].(string); strings.Contains(hint, "Sign in again") == c.notSent {
						t.Errorf("hint %q", hint)
					}
					if countTool(f, "deploy.clear") != 0 {
						t.Error("a refused clear is recorded")
					}
				} else {
					rec := lastRecord(f, "deploy.clear")
					if got, _ := rec["sign_in_source"].(string); got != c.source || hasField(rec["verified"], "sign_in_source") != (c.source != "") || hasField(rec["claimed"], "sign_in_source") {
						t.Errorf("sign_in_source %q, verified %v", got, rec["verified"])
					}
				}
				if strings.Contains(logged.String(), tokenTimeSetting) {
					t.Errorf("a write logs a warning: %s", logged)
				}
			})
		}
	}
}

func TestATokensOwnTimeAndBreakglass(t *testing.T) {
	stores(t, func(t *testing.T, cfg core.Config) {
		cfg.Auth = ageAuth()
		cfg.Gate.Fresh = gate.Freshness{Tier3Breakglass: 15 * time.Minute, TokenTime: gate.FreshTokenTimeAccept}
		f := newFixture(t, cfg)
		glass := map[string]any{"reason": "prod is down", "ttl": "45m", "cluster": "hangar-prod", "env": "prod"}
		id := f.do("POST", "/v1/breakglass", "user:admin#iat:1m", glass).want(t, 200, "").body["id"].(string)
		f.do("POST", "/v1/breakglass", "user:admin#iat:1m", glass).want(t, 409, "") // passed the limit
		f.do("POST", "/v1/breakglass/"+id+"/close", "user:admin#1m", nil).want(t, 200, "")
		for tool, want := range map[string]string{"breakglass.open": "iat", "breakglass.close": "auth_time"} {
			if rec := lastRecord(f, tool); rec["sign_in_source"] != want || !hasField(rec["verified"], "sign_in_source") {
				t.Errorf("%s: %v", tool, rec)
			}
		}
		// tier 3; what a caller says about it itself changes nothing on a clear, and is refused on a record
		reg := f.do("POST", "/v1/clearances", ci, secretChange(strings.Repeat("e", 40))).want(t, 200, "")
		path := "/v1/clearances/" + reg.body["id"].(string) + "/clear"
		f.do("POST", path, "user:erin#1m", map[string]any{"reason": "ok", "sign_in_source": "dev"}).want(t, 200, "")
		if rec := lastRecord(f, "deploy.clear"); rec["sign_in_source"] != "auth_time" {
			t.Error(rec)
		}
		oob := outOfBand()
		oob["record"].(map[string]any)["sign_in_source"] = "auth_time"
		f.do("POST", "/v1/records", argo, oob).want(t, 400, "")
	})
}

// Unset is as refuse: break-glass neither opens nor closes on the token's own time, and the refusal is not recorded.
func TestBreakglassWithoutASignInTime(t *testing.T) {
	for _, setting := range []string{"", gate.FreshTokenTimeRefuse} {
		cfg := config(t, "")
		cfg.Auth = ageAuth()
		cfg.Gate.Fresh = gate.Freshness{Tier3Breakglass: 15 * time.Minute, TokenTime: setting}
		f := newFixture(t, cfg)
		glass := map[string]any{"reason": "prod is down", "ttl": "45m", "cluster": "hangar-prod", "env": "prod"}
		refused := func(path string, body any) {
			t.Helper()
			if r := f.do("POST", path, "user:admin#iat:1m", body).want(t, 401, ""); r.body["sign_in_time"] != gate.SignInTimeNotSent {
				t.Errorf("%q: %v", setting, r.body)
			}
		}
		refused("/v1/breakglass", glass)
		if countTool(f, "breakglass.open") != 0 {
			t.Errorf("%q: a refused opening is recorded", setting)
		}
		id := f.do("POST", "/v1/breakglass", "user:admin#1m", glass).want(t, 200, "").body["id"].(string)
		refused("/v1/breakglass/"+id+"/close", nil)
		if countTool(f, "breakglass.close") != 0 {
			t.Errorf("%q: a refused closing is recorded", setting)
		}
	}
}
