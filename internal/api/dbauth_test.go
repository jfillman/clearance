package api

import "testing"

func dbEnv(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestAPIDBAuthFromEnv(t *testing.T) {
	cfg, err := FromEnv(dbEnv(map[string]string{"CLEARANCE_API_DSN": "postgres://reader:pw@db.example.invalid/d"}))
	if err != nil || cfg.DBAuth.IAM() {
		t.Fatalf("default: %+v %v", cfg.DBAuth, err)
	}
	cfg, err = FromEnv(dbEnv(map[string]string{"CLEARANCE_API_DSN": "postgres://reader@db.example.invalid/d?sslmode=verify-full",
		"CLEARANCE_DB_AUTH": "iam", "CLEARANCE_DB_IAM_REGION": "region-a", "CLEARANCE_DB_SSL_ROOT_CERT_FILE": "/etc/db/ca.pem"}))
	if err != nil || !cfg.DBAuth.IAM() {
		t.Fatalf("iam: %+v %v", cfg.DBAuth, err)
	}
	if _, err := FromEnv(dbEnv(map[string]string{"CLEARANCE_API_DSN": "postgres://x", "CLEARANCE_DB_AUTH": "token"})); err == nil {
		t.Fatal("a bad CLEARANCE_DB_AUTH was accepted")
	}
}
