package pg

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg/dbauth"
	"github.com/jfillman/clearance/internal/store/storetest"
)

// countingSource is a fake TokenSource: it counts calls and never reaches a cloud.
type countingSource struct{ n atomic.Int64 }

func (c *countingSource) Token(context.Context, string, string, string) (string, error) {
	return "fake-token-" + string(rune('a'+c.n.Add(1))), nil
}

func testCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func iamOptions(src dbauth.Config) Options { return Options{Auth: src} }

func TestPoolConfigPasswordModeIsUnchanged(t *testing.T) {
	cfg, hook, err := poolConfig("postgres://u:pw@db.example.invalid:5432/d?sslmode=disable", Options{}.withDefaults(), false)
	if err != nil {
		t.Fatal(err)
	}
	if hook != nil || cfg.BeforeConnect != nil {
		t.Fatal("password mode set a BeforeConnect hook")
	}
	if cfg.ConnConfig.Password != "pw" {
		t.Fatal("password mode dropped the DSN's password")
	}
	if cfg.MaxConnLifetime != time.Hour {
		t.Fatalf("MaxConnLifetime = %v, want pgxpool's default of an hour", cfg.MaxConnLifetime)
	}
}

func TestPoolConfigIAMSetsTheHookAndCapsLifetime(t *testing.T) {
	ca := testCA(t)
	src := &countingSource{}
	opt := iamOptions(dbauth.Config{Mode: dbauth.ModeIAM, Region: "region-a", RootCertFile: ca, Source: src}).withDefaults()
	for _, readOnly := range []bool{false, true} {
		cfg, hook, err := poolConfig("postgres://u@db.example.invalid:5432/d?sslmode=verify-full&pool_max_conn_lifetime_jitter=10m", opt, readOnly)
		if err != nil {
			t.Fatal(err)
		}
		if hook == nil || cfg.BeforeConnect == nil {
			t.Fatal("iam mode set no BeforeConnect hook")
		}
		if cfg.MaxConnLifetime+cfg.MaxConnLifetimeJitter > 10*time.Minute {
			t.Fatalf("MaxConnLifetime %v + jitter %v, want at most 10m", cfg.MaxConnLifetime, cfg.MaxConnLifetimeJitter)
		}
		if got := cfg.ConnConfig.RuntimeParams["default_transaction_read_only"]; (got == "on") != readOnly {
			t.Fatalf("readOnly=%v but default_transaction_read_only=%q", readOnly, got)
		}
		if cfg.ConnConfig.Password != "" || cfg.ConnConfig.TLSConfig == nil || cfg.ConnConfig.TLSConfig.InsecureSkipVerify {
			t.Fatal("iam mode left a password or unverified TLS")
		}
	}
	if src.n.Load() != 0 {
		t.Fatal("building the config minted a token")
	}
}

func TestOpenRefusesAnUnsafeDSNBeforeConnecting(t *testing.T) {
	ca := testCA(t)
	src := &countingSource{}
	opt := iamOptions(dbauth.Config{Mode: dbauth.ModeIAM, Region: "region-a", RootCertFile: ca, Source: src})
	for name, dsn := range map[string]string{
		"password":  "postgres://u:pw@db.example.invalid:5432/d?sslmode=verify-full",
		"sslmode":   "postgres://u@db.example.invalid:5432/d?sslmode=require",
		"two hosts": "postgres://u@a.example.invalid:5432,b.example.invalid:5432/d?sslmode=verify-full",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if _, err := Open(ctx, dsn, opt); err == nil || !strings.Contains(err.Error(), "database.auth=iam") {
			t.Errorf("%s: Open: %v", name, err)
		}
		if _, err := OpenReader(ctx, dsn, opt); err == nil || !strings.Contains(err.Error(), "database.auth=iam") {
			t.Errorf("%s: OpenReader: %v", name, err)
		}
		cancel()
	}
	if src.n.Load() != 0 {
		t.Fatal("a token was minted for a refused DSN")
	}
}

// TestLockReconnectMintsAFreshToken is section 4.2: the writer's lock connection is made through the hook, so its
// reconnect after a drop uses a token minted then, and a failed mint is a failed reconnect (ErrWriterLost), not a fallback.
// It needs the scratch Postgres (CLEARANCE_TEST_DSN) and a password DSN: the hook stands in for the provider and
// supplies the real password, which is all the test needs from a token.
func TestLockReconnectMintsAFreshToken(t *testing.T) {
	dsn := newDB(t)
	s := open(t, dsn)
	appendN(t, s, 2)
	pw := s.cfg.Password
	var calls atomic.Int64
	var failNext atomic.Bool
	s.mu.Lock()
	s.hook = func(_ context.Context, cc *pgx.ConnConfig) error {
		calls.Add(1)
		if failNext.Load() {
			return errors.New("no credentials")
		}
		cc.Password = pw
		return nil
	}
	pid := s.conn.PgConn().PID()
	s.mu.Unlock()

	kill := func(pid uint32) {
		t.Helper()
		c, err := pgx.Connect(bg, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(bg)
		if _, err := c.Exec(bg, "SELECT pg_terminate_backend($1)", pid); err != nil {
			t.Fatal(err)
		}
	}
	write := func() error {
		return s.Atomic(bg, func(tx store.Tx) error {
			_, err := tx.Append(bg, store.Event{"tool": "after"}, storetest.Writer)
			return err
		})
	}

	// A failed mint fails the reconnect and the write; nothing falls back to the DSN's password.
	kill(pid)
	failNext.Store(true)
	var lost error
	for i := 0; i < 3 && lost == nil; i++ {
		if err := write(); errors.Is(err, ErrWriterLost) {
			lost = err
		}
	}
	if lost == nil || !strings.Contains(lost.Error(), "no credentials") {
		t.Fatalf("a failed mint was not a failed reconnect: %v", lost)
	}
	if calls.Load() == 0 {
		t.Fatal("the reconnect did not ask for a token")
	}

	// With credentials back, the retake mints again and the writer goes on.
	failNext.Store(false)
	before := calls.Load()
	var err error
	for i := 0; i < 3; i++ {
		if err = write(); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("the writer did not recover: %v", err)
	}
	if calls.Load() <= before {
		t.Fatal("the retake did not mint a new token")
	}
	if s.conn.PgConn().PID() == pid {
		t.Fatal("the writer connection was not replaced")
	}
	if _, err := Open(bg, dsn, Options{}); !errors.Is(err, store.ErrWriterLocked) {
		t.Fatalf("the lock was not retaken: %v", err)
	}
}
