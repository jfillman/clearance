package core

import (
	"context"
	"strings"
	"testing"
)

// The previous release's environment boots with no new refusal and no new setting: password mode, as always.
func TestDBAuthDefaultsToPassword(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://u:pw@db.example.invalid/d"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBAuth.IAM() || cfg.DBAuth.Mode != "password" {
		t.Fatalf("DBAuth = %+v", cfg.DBAuth)
	}
}

func TestDBAuthIAMFromEnv(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://u@db.example.invalid/d?sslmode=verify-full",
		"CLEARANCE_DB_AUTH": "iam", "CLEARANCE_DB_IAM_REGION": "region-a", "CLEARANCE_DB_SSL_ROOT_CERT_FILE": "/etc/db/ca.pem"}))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DBAuth.IAM() || cfg.DBAuth.Region != "region-a" || cfg.DBAuth.RootCertFile != "/etc/db/ca.pem" {
		t.Fatalf("DBAuth = %+v", cfg.DBAuth)
	}
	for _, bad := range []map[string]string{
		{"CLEARANCE_DB_AUTH": "token"},
		{"CLEARANCE_DB_AUTH": "iam", "CLEARANCE_DB_IAM_PROVIDER": "nope"},
		{"CLEARANCE_DB_IAM_REGION": "region-a"}, // a setting that would be ignored
	} {
		bad["CLEARANCE_DSN"] = "postgres://x"
		if _, err := FromEnv(env(bad)); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
}

// An unsafe DSN under iam stops the core at start, before any connection.
func TestCoreRefusesAnUnsafeDSNUnderIAM(t *testing.T) {
	cfg, err := FromEnv(env(map[string]string{"CLEARANCE_DSN": "postgres://u:pw@db.example.invalid/d?sslmode=verify-full",
		"CLEARANCE_DB_AUTH": "iam", "CLEARANCE_DB_IAM_REGION": "region-a", "CLEARANCE_DB_SSL_ROOT_CERT_FILE": "/etc/db/ca.pem"}))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Auth = DevAuthenticator()
	if _, err := Build(context.Background(), cfg, nil, nil); err == nil || !strings.Contains(err.Error(), "database.auth=iam") {
		t.Fatalf("the core started with a password in an iam DSN, or refused for another reason: %v", err)
	}
}
