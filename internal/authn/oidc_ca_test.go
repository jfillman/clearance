package authn

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CLEARANCE_OIDC_CA_FILE is for the people's issuer only: with it that issuer's keys are read from a server of a private CA,
// without it they are not, and another issuer on the same server is not trusted with it either.
func TestOIDCCAFileIsUsedForThePeoplesIssuerOnly(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"keys":[]}`) }))
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	fetch := func(caFile string) (people, foreign error) {
		t.Helper()
		m := map[string]string{"CLEARANCE_OIDC_ISSUER": srv.URL, "CLEARANCE_OIDC_AUDIENCE": "a", "CLEARANCE_OIDC_ALLOWED_USERS": "*",
			"CLEARANCE_OIDC_CA_FILE":     caFile,
			"CLEARANCE_FOREIGN_CLUSTERS": `[{"cluster":"x","issuer":"` + srv.URL + `/x","serviceAccounts":["*/*"]}]`}
		a, err := FromEnv(func(k string) string { return m[k] })
		if err != nil {
			t.Fatal(err)
		}
		get := func(iss string) error {
			j := a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator).ByIssuer[iss].(KeySetHolder).KeySet()
			_, err := j.get(context.Background(), j.URL)
			return err
		}
		return get(srv.URL), get(srv.URL + "/x")
	}
	if people, foreign := fetch(""); people == nil || foreign == nil {
		t.Errorf("without the file a private CA was trusted: people %v, foreign %v", people, foreign)
	}
	if people, foreign := fetch(ca); people != nil || foreign == nil {
		t.Errorf("with the file: people %v, want no error; foreign %v, want an error", people, foreign)
	}
}

func TestOIDCCAFileThatCannotBeUsedRefusesToStart(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	people := map[string]string{"CLEARANCE_OIDC_ISSUER": "https://idp.example", "CLEARANCE_OIDC_AUDIENCE": "a", "CLEARANCE_OIDC_ALLOWED_USERS": "*"}
	for name, tc := range map[string]struct {
		file string
		env  map[string]string
	}{
		"no certificate in it": {bad, people},
		"missing":              {filepath.Join(t.TempDir(), "none"), people},
		"no issuer":            {bad, nil},
	} {
		_, err := FromEnv(func(k string) string {
			if k == "CLEARANCE_OIDC_CA_FILE" {
				return tc.file
			}
			return tc.env[k]
		})
		if err == nil || !strings.HasPrefix(err.Error(), "CLEARANCE_OIDC_CA_FILE") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
