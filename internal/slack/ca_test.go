package slack

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
