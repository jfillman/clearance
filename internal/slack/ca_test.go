package slack

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func caFileOf(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func tlsServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func caService(t *testing.T, clearance, slackSrv *httptest.Server, caFile string) *Service {
	t.Helper()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("sa-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{APIURL: clearance.URL, CoreURL: clearance.URL, SATokenFile: tok, CAFile: caFile, OnBehalfOfHeader: "X-On-Behalf", BotToken: "xoxb-x",
		SlackAPIBase: slackSrv.URL + "/api", MinPostInterval: time.Millisecond, ReplayWindow: time.Minute}
	svc, err := Build(cfg, NewMemStore(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// CLEARANCE_CA_FILE is for the calls to the core and the api only: with it, those succeed against a private CA and fail
// without it, and a call to a Slack endpoint never uses it (it keeps the system roots, which do not know the test CA).
func TestCAFileIsUsedForTheClearanceClientOnly(t *testing.T) {
	clearance := tlsServer(t, `{"principal":"u","person":"u","admin":false,"groups":[]}`)
	slackSrv := tlsServer(t, `{"ok":true,"channel":{"id":"D1"}}`)
	ctx := context.Background()

	bare := caService(t, clearance, slackSrv, "")
	if _, err := bare.Clear.Person(ctx, "u"); err == nil {
		t.Error("without the CA file a private CA was trusted by the clearance client")
	}

	withCA := caService(t, clearance, slackSrv, caFileOf(t, clearance))
	if _, err := withCA.Clear.Person(ctx, "u"); err != nil {
		t.Errorf("with the CA file, the call to the api: %v", err)
	}
	if _, err := withCA.Notifier.StreamClear.HTTP.Get(clearance.URL); err != nil {
		t.Errorf("with the CA file, the stream client: %v", err)
	}
	if _, err := withCA.Slack.OpenDM(ctx, "U1"); err == nil {
		t.Error("a call to a Slack endpoint used the custom CA")
	}

	// Even with the Slack server's own certificate in the CA file, the call to Slack is refused: that client never reads the file.
	slackCA := caService(t, clearance, slackSrv, caFileOf(t, slackSrv))
	if _, err := slackCA.Slack.OpenDM(ctx, "U1"); err == nil {
		t.Error("a call to a Slack endpoint trusted the CA file's certificate")
	}
}

func TestCAFileIsReadFromTheEnvironment(t *testing.T) {
	env := goodEnv(t)
	env["CLEARANCE_CA_FILE"] = "/etc/clearance-ca/ca.crt"
	c, err := ConfigFromEnv(envOf(env))
	if err != nil || c.CAFile != "/etc/clearance-ca/ca.crt" {
		t.Fatalf("%q %v", c.CAFile, err)
	}
}

// CLEARANCE_OIDC_CA_FILE is for the calls to the people IdP: with it discovery, the token endpoint and the keys are read from a
// server of a private CA; Slack's own endpoints, the core and the api never trust it, and their CA is not trusted for the IdP.
func TestIdPCAFileIsUsedForTheIdPOnly(t *testing.T) {
	var idp *httptest.Server
	idp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"issuer":"` + idp.URL + `","authorization_endpoint":"` + idp.URL + `/a","token_endpoint":"` + idp.URL + `/t","keys":[]}`))
	}))
	t.Cleanup(idp.Close)
	ca, ctx := caFileOf(t, idp), context.Background()
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	service := func(set func(*Config)) *Service {
		cfg := Config{APIURL: idp.URL, CoreURL: idp.URL, IdPIssuer: idp.URL, SlackBase: idp.URL, SlackAPIBase: idp.URL + "/api", BotToken: "xoxb-x",
			OnBehalfOfHeader: "X-On-Behalf", SATokenFile: tok, MinPostInterval: time.Millisecond, ReplayWindow: time.Minute}
		set(&cfg)
		svc, err := Build(cfg, NewMemStore(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	if _, err := service(func(c *Config) { c.CAFile = ca }).Link.discover(ctx); err == nil {
		t.Error("the CA of the core and the api was trusted for the IdP")
	}
	svc := service(func(c *Config) { c.IdPCAFile = ca })
	d, err := svc.Link.discover(ctx)
	if err != nil {
		t.Fatalf("with the IdP's CA: %v", err)
	}
	var out struct{ OK bool }
	if err := postForm(ctx, svc.Link.IdPHTTP, d.TokenURL, nil, &out); err != nil || !out.OK {
		t.Errorf("the token endpoint: %v", err)
	}
	if svc.Link.idpAuth.KeySet().Client != svc.Link.IdPHTTP || svc.Link.slackAuth.KeySet().Client != svc.Link.HTTP {
		t.Error("a key set is read with the other's client")
	}
	if err := postForm(ctx, svc.Link.HTTP, d.TokenURL, nil, &out); err == nil {
		t.Error("the IdP's CA was trusted for Sign in with Slack")
	}
	if _, err := svc.Slack.OpenDM(ctx, "U1"); err == nil {
		t.Error("the IdP's CA was trusted for Slack's API")
	}
	if _, err := svc.Clear.Person(ctx, "u"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("the call to the core and the api was not refused for its certificate: %v", err)
	}
}

func TestIdPCAFileIsReadFromTheEnvironment(t *testing.T) {
	env := goodEnv(t)
	env["CLEARANCE_OIDC_CA_FILE"] = filepath.Join(t.TempDir(), "none")
	c, err := ConfigFromEnv(envOf(env))
	if err != nil || c.IdPCAFile != env["CLEARANCE_OIDC_CA_FILE"] {
		t.Fatalf("%q %v", c.IdPCAFile, err)
	}
	if _, err := Build(c, NewMemStore(), nil); err == nil {
		t.Error("a missing CA file was accepted")
	}
}
