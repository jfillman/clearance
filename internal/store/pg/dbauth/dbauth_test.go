package dbauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// fakeSource counts its calls and mints a different token each time. It is the whole of the "cloud" in these tests.
type fakeSource struct {
	n    atomic.Int64
	last atomic.Value // the endpoint, region, user of the last call
	err  error
}

func (f *fakeSource) Token(_ context.Context, endpoint, region, user string) (string, error) {
	f.last.Store([3]string{endpoint, region, user})
	if f.err != nil {
		return "", f.err
	}
	return fmt.Sprintf("TOKEN-%d-SECRET", f.n.Add(1)), nil
}

func writeCA(t *testing.T) string {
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

// clean makes the process environment irrelevant: no libpq variable leaks into a case.
func clean(t *testing.T) {
	t.Helper()
	for _, k := range []string{"PGPASSWORD", "PGPASSFILE", "PGHOST", "PGSSLMODE", "PGSSLROOTCERT", "PGUSER", "PGPORT", "PGSERVICE", "PGSERVICEFILE"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	t.Setenv("HOME", t.TempDir()) // no ~/.pgpass
}

func iam(src *fakeSource, ca string) Config {
	return Config{Mode: ModeIAM, Region: "region-a", RootCertFile: ca, Source: src}
}

func prep(t *testing.T, c Config, dsn string) (Hook, *pgx.ConnConfig, error) {
	t.Helper()
	cc, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("test DSN does not parse: %v", err)
	}
	h, err := c.Prepare(dsn, cc)
	return h, cc, err
}

const good = "postgres://clearance_app@db.example.invalid:5432/clearance?sslmode=verify-full"

func TestPasswordModeChangesNothing(t *testing.T) {
	clean(t)
	for _, dsn := range []string{"postgres://u:pw@h:5432/d", "postgres://u@h/d?sslmode=disable", "host=/run/pg user=u password=x", "postgres://a,b/d"} {
		cc, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		before := cc.Copy()
		h, err := Config{}.Prepare(dsn, cc)
		if err != nil || h != nil {
			t.Fatalf("%s: hook %v err %v", dsn, h != nil, err)
		}
		if cc.Password != before.Password || cc.Host != before.Host || len(cc.Fallbacks) != len(before.Fallbacks) || (cc.TLSConfig == nil) != (before.TLSConfig == nil) {
			t.Fatalf("%s: password mode changed the connection config", dsn)
		}
	}
	// ... and an explicit "password" is the same as unset.
	if c, err := FromEnv(func(k string) string {
		if k == "CLEARANCE_DB_AUTH" {
			return "password"
		}
		return ""
	}); err != nil || c.IAM() {
		t.Fatalf("password: %+v %v", c, err)
	}
}

func TestFromEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, err := FromEnv(env(nil))
	if err != nil || c.Mode != ModePassword {
		t.Fatalf("unset: %+v %v", c, err)
	}
	c, err = FromEnv(env(map[string]string{"CLEARANCE_DB_AUTH": "iam", "CLEARANCE_DB_IAM_REGION": "region-a", "CLEARANCE_DB_SSL_ROOT_CERT_FILE": "/ca.pem"}))
	if err != nil || !c.IAM() || c.Region != "region-a" || c.RootCertFile != "/ca.pem" {
		t.Fatalf("iam: %+v %v", c, err)
	}
	for name, m := range map[string]map[string]string{
		"bad mode":            {"CLEARANCE_DB_AUTH": "token"},
		"unknown provider":    {"CLEARANCE_DB_AUTH": "iam", "CLEARANCE_DB_IAM_PROVIDER": "other"},
		"region w/o iam":      {"CLEARANCE_DB_IAM_REGION": "region-a"},
		"provider w/o iam":    {"CLEARANCE_DB_IAM_PROVIDER": "aws-rds"},
		"ca file w/o iam":     {"CLEARANCE_DB_SSL_ROOT_CERT_FILE": "/ca.pem"},
		"mode wrong w/ extra": {"CLEARANCE_DB_AUTH": "password", "CLEARANCE_DB_IAM_REGION": "region-a"},
	} {
		if _, err := FromEnv(env(m)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestIAMRefusals(t *testing.T) {
	ca := writeCA(t)
	withCA := good + "&sslrootcert=" + ca
	cases := []struct {
		name string
		cfg  func(*Config)
		env  map[string]string
		dsn  string
		want string
	}{
		{name: "password in the URL", dsn: "postgres://u:pw@h.example.invalid:5432/d?sslmode=verify-full&sslrootcert=" + ca, want: "carries a password"},
		{name: "password keyword", dsn: "host=h.example.invalid user=u password=pw dbname=d sslmode=verify-full sslrootcert=" + ca, want: "carries a password"},
		{name: "empty password still refused", dsn: "postgres://u:@h.example.invalid/d?sslmode=verify-full&sslrootcert=" + ca, want: "carries a password"},
		{name: "PGPASSWORD", env: map[string]string{"PGPASSWORD": "pw"}, dsn: withCA, want: "PGPASSWORD"},
		{name: "passfile in the DSN", dsn: withCA + "&passfile=/nope", want: "passfile"},
		{name: "PGPASSFILE", env: map[string]string{"PGPASSFILE": "/nope"}, dsn: withCA, want: "passfile"},
		{name: "unix socket", dsn: "host=/var/run/postgresql user=u dbname=d sslmode=verify-full sslrootcert=" + ca, want: "unix socket"},
		{name: "unix socket in the URL", dsn: "postgres://u@%2Fvar%2Frun%2Fpostgresql/d?sslmode=verify-full&sslrootcert=" + ca, want: "unix socket"},
		{name: "two hosts", dsn: "postgres://u@a.example.invalid:5432,b.example.invalid:5432/d?sslmode=verify-full&sslrootcert=" + ca, want: "more than one host"},
		{name: "two hosts, keyword", dsn: "host=a.example.invalid,b.example.invalid user=u sslmode=verify-full sslrootcert=" + ca, want: "more than one host"},
		{name: "no host (pgx defaults to a socket)", dsn: "user=u dbname=d sslmode=verify-full sslrootcert=" + ca, want: "unix socket"},
		{name: "sslmode unset", dsn: "postgres://u@h.example.invalid/d?sslrootcert=" + ca, want: "sslmode is unset"},
		{name: "sslmode disable", dsn: "postgres://u@h.example.invalid/d?sslmode=disable&sslrootcert=" + ca, want: "sslmode is disable"},
		{name: "sslmode prefer", dsn: "postgres://u@h.example.invalid/d?sslmode=prefer&sslrootcert=" + ca, want: "sslmode is prefer"},
		{name: "sslmode require", dsn: "postgres://u@h.example.invalid/d?sslmode=require&sslrootcert=" + ca, want: "sslmode is require"},
		{name: "sslmode verify-ca", dsn: "postgres://u@h.example.invalid/d?sslmode=verify-ca&sslrootcert=" + ca, want: "sslmode is verify-ca"},
		{name: "PGSSLMODE does not rescue a weak DSN", env: map[string]string{"PGSSLMODE": "require"}, dsn: "postgres://u@h.example.invalid/d?sslrootcert=" + ca, want: "sslmode is require"},
		{name: "no CA", dsn: good, want: "pinned CA file is required"},
		{name: "system CA", dsn: good + "&sslrootcert=system", want: "pinned CA file is required"},
		{name: "CA file missing", cfg: func(c *Config) { c.RootCertFile = filepath.Join(t.TempDir(), "absent.pem") }, dsn: good, want: "cannot be read"},
		{name: "CA file not PEM", cfg: func(c *Config) {
			p := filepath.Join(t.TempDir(), "x.pem")
			os.WriteFile(p, []byte("not a certificate"), 0o600)
			c.RootCertFile = p
		}, dsn: good, want: "no PEM certificate"},
		{name: "no user", dsn: "postgres://h.example.invalid/d?sslmode=verify-full&sslrootcert=" + ca, env: map[string]string{"USER": ""}, want: "no user"},
		{name: "no region", cfg: func(c *Config) { c.Region = "" }, dsn: withCA, want: "no region"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clean(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			src := &fakeSource{}
			c := iam(src, "")
			if tc.cfg != nil {
				tc.cfg(&c)
			}
			cc, err := pgx.ParseConfig(tc.dsn)
			if err != nil {
				t.Skipf("pgx itself refuses this DSN before ours does: %v", err)
			}
			if tc.name == "no user" {
				cc.User = ""
			}
			h, err := c.Prepare(tc.dsn, cc)
			if err == nil || h != nil {
				t.Fatalf("accepted (hook %v)", h != nil)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.HasPrefix(err.Error(), "database.auth=iam: ") {
				t.Fatalf("error %q does not say %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "pw") && tc.name != "PGPASSWORD" && strings.Contains(err.Error(), "@") {
				t.Fatalf("the error echoes the DSN: %q", err)
			}
			if src.n.Load() != 0 {
				t.Fatal("a token was minted for a refused DSN")
			}
		})
	}
}

func TestIAMAcceptsTheSafeFormsAndPinsTLS(t *testing.T) {
	clean(t)
	ca := writeCA(t)
	for name, dsn := range map[string]string{
		"url, sslrootcert in the DSN":  good + "&sslrootcert=" + ca,
		"keyword form":                 "host=db.example.invalid port=5432 user=clearance_app dbname=clearance sslmode=verify-full sslrootcert='" + ca + "'",
		"url, CA from the environment": good,
	} {
		t.Run(name, func(t *testing.T) {
			src := &fakeSource{}
			c := iam(src, "")
			if name == "url, CA from the environment" {
				c.RootCertFile = ca
			}
			h, cc, err := prep(t, c, dsn)
			if err != nil || h == nil {
				t.Fatalf("refused: %v", err)
			}
			tc := cc.TLSConfig
			if tc == nil || tc.InsecureSkipVerify {
				t.Fatalf("TLS is not verifying: %+v", tc)
			}
			if tc.ServerName != "db.example.invalid" {
				t.Errorf("ServerName = %q", tc.ServerName)
			}
			if tc.MinVersion != tls.VersionTLS12 {
				t.Errorf("MinVersion = %x", tc.MinVersion)
			}
			if tc.RootCAs == nil || len(tc.RootCAs.Subjects()) != 1 { //nolint:staticcheck // counting the pinned pool's roots
				t.Errorf("RootCAs is not exactly the pinned bundle")
			}
			if len(cc.Fallbacks) != 0 || cc.Password != "" {
				t.Errorf("fallbacks %d, password set %v", len(cc.Fallbacks), cc.Password != "")
			}
		})
	}
}

func TestRegionFromTheHostOrTheSetting(t *testing.T) {
	clean(t)
	ca := writeCA(t)
	rds := "postgres://u@db.example.eu-west-9.rds.amazonaws.com:5432/d?sslmode=verify-full&sslrootcert=" + ca
	src := &fakeSource{}
	h, cc, err := prep(t, Config{Mode: ModeIAM, Source: src}, rds)
	if err != nil {
		t.Fatal(err)
	}
	if err := h(context.Background(), cc); err != nil {
		t.Fatal(err)
	}
	if got := src.last.Load().([3]string); got != [3]string{"db.example.eu-west-9.rds.amazonaws.com:5432", "eu-west-9", "u"} {
		t.Errorf("from the host: %v", got)
	}
	// The setting wins over the host name.
	src = &fakeSource{}
	h, cc, err = prep(t, Config{Mode: ModeIAM, Region: "region-b", Source: src}, rds)
	if err != nil {
		t.Fatal(err)
	}
	h(context.Background(), cc)
	if got := src.last.Load().([3]string); got[1] != "region-b" {
		t.Errorf("from the setting: %v", got)
	}
	// A host with no region and no setting is refused (TestIAMRefusals: no region).
	if _, _, err := prep(t, Config{Mode: ModeIAM, Source: &fakeSource{}}, good+"&sslrootcert="+ca); err == nil {
		t.Error("a host with no region was accepted")
	}
}

func TestTheHookMintsAFreshTokenForEveryConnection(t *testing.T) {
	clean(t)
	ca := writeCA(t)
	src := &fakeSource{}
	h, cc, err := prep(t, iam(src, ca), good)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		c := cc.Copy()
		if err := h(context.Background(), c); err != nil {
			t.Fatal(err)
		}
		if c.Password == "" || seen[c.Password] {
			t.Fatalf("connection %d: token %q is empty or reused", i, c.Password)
		}
		seen[c.Password] = true
		if cc.Password != "" {
			t.Fatal("the shared config kept a token")
		}
	}
	if src.n.Load() != 5 {
		t.Fatalf("source called %d times for 5 connections", src.n.Load())
	}
	if got := src.last.Load().([3]string); got != [3]string{"db.example.invalid:5432", "region-a", "clearance_app"} {
		t.Errorf("call = %v", got)
	}
}

func TestAPoolMintsPerPhysicalConnection(t *testing.T) {
	clean(t)
	ca := writeCA(t)
	src := &fakeSource{}
	// A port nothing listens on: every dial fails, but BeforeConnect runs first, once per attempt.
	dsn := "postgres://clearance_app@127.0.0.1:1/clearance?sslmode=verify-full&sslrootcert=" + ca
	pcfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	h, err := iam(src, "").Prepare(dsn, pcfg.ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	pcfg.BeforeConnect = h
	pcfg.MaxConns = 1
	pcfg.MinConns = 0
	pool, err := pgxpool.NewWithConfig(context.Background(), pcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := pool.Ping(ctx); err == nil {
			t.Fatal("connected to a closed port")
		}
		cancel()
	}
	if n := src.n.Load(); n < 3 {
		t.Fatalf("the hook ran %d times for 3 connection attempts", n)
	}
}

func TestConnectMintsPerCallAndFailsClosed(t *testing.T) {
	clean(t)
	ca := writeCA(t)
	src := &fakeSource{}
	dsn := "postgres://clearance_app@127.0.0.1:1/clearance?sslmode=verify-full&sslrootcert=" + ca
	h, cc, err := prep(t, iam(src, ca), dsn)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if _, err := Connect(ctx, cc, h); err == nil {
			t.Fatal("connected to a closed port")
		}
		cancel()
	}
	if src.n.Load() != 3 {
		t.Fatalf("minted %d tokens for 3 connections", src.n.Load())
	}
	if cc.Password != "" {
		t.Fatal("Connect left a token in the shared config")
	}
	// A failed mint is a failed connection: no dial, no fallback to a password.
	bad := &fakeSource{err: errors.New("no credentials")}
	h, cc, err = prep(t, iam(bad, ca), dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Connect(context.Background(), cc, h); err == nil || !strings.Contains(err.Error(), "no credentials") {
		t.Fatalf("a failed mint connected or lost its reason: %v", err)
	}
	// A nil hook is password mode: pgx's own connect.
	if _, err := Connect(context.Background(), cc, nil); err == nil {
		t.Fatal("connected to a closed port")
	}
}

func TestNoTokenInLogsOrErrors(t *testing.T) {
	clean(t)
	ca := writeCA(t)
	src := &fakeSource{}
	dsn := "postgres://clearance_app@127.0.0.1:1/clearance?sslmode=verify-full&sslrootcert=" + ca
	h, cc, err := prep(t, iam(src, ca), dsn)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)

	var all []string
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, cerr := Connect(ctx, cc, h) // the dial fails after the token was set on the copy
	if cerr == nil {
		t.Fatal("connected")
	}
	all = append(all, cerr.Error(), fmt.Sprintf("%v %+v %#v", cerr, cerr, cerr))
	// The hook's own failure paths.
	_, bc, _ := prep(t, iam(&fakeSource{err: errors.New("denied")}, ca), dsn)
	herr := mustHook(t, iam(&fakeSource{err: errors.New("denied")}, ca), dsn)(ctx, bc)
	all = append(all, herr.Error())
	// The parsed config printed whole (a logger given it by mistake) shows no token: the shared config never held one.
	all = append(all, fmt.Sprintf("%+v", cc.Config.Password), logs.String())
	for _, s := range all {
		if strings.Contains(s, "TOKEN-") || strings.Contains(s, "SECRET") {
			t.Fatalf("a token reached an error or a log: %q", s)
		}
	}
	if src.n.Load() == 0 {
		t.Fatal("no token was minted: the check is vacuous")
	}
}

func mustHook(t *testing.T, c Config, dsn string) Hook {
	t.Helper()
	h, _, err := prep(t, c, dsn)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestAProviderThatReturnsNothingIsAnError(t *testing.T) {
	clean(t)
	ca := writeCA(t)
	h, cc, err := prep(t, Config{Mode: ModeIAM, Region: "region-a", RootCertFile: ca, Source: emptySource{}}, good)
	if err != nil {
		t.Fatal(err)
	}
	if err := h(context.Background(), cc.Copy()); err == nil {
		t.Fatal("an empty token was accepted")
	}
}

type emptySource struct{}

func (emptySource) Token(context.Context, string, string, string) (string, error) { return "", nil }

func TestKeywordParser(t *testing.T) {
	m, err := keywords(`host=h user='a b' password='it\'s' dbname=d`)
	if err != nil {
		t.Fatal(err)
	}
	if m["user"] != "a b" || m["password"] != "it's" || m["host"] != "h" || m["dbname"] != "d" {
		t.Fatalf("%v", m)
	}
	for _, bad := range []string{"novalue", "k='open", "=v"} {
		if _, err := keywords(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestDirectTLSKeepsItsALPNProtocol(t *testing.T) {
	clean(t)
	ca := writeCA(t)
	_, cc, err := prep(t, iam(&fakeSource{}, ca), good+"&sslnegotiation=direct")
	if err != nil {
		t.Fatal(err)
	}
	if len(cc.TLSConfig.NextProtos) != 1 || cc.TLSConfig.NextProtos[0] != "postgresql" {
		t.Fatalf("NextProtos = %v", cc.TLSConfig.NextProtos)
	}
	_, cc, err = prep(t, iam(&fakeSource{}, ca), good)
	if err != nil || len(cc.TLSConfig.NextProtos) != 0 {
		t.Fatalf("ordinary negotiation: %v %v", cc.TLSConfig.NextProtos, err)
	}
}

func TestAnInheritedPGHOSTTheDSNOverridesIsIgnored(t *testing.T) {
	clean(t)
	ca := writeCA(t)
	t.Setenv("PGHOST", "a.example.invalid,b.example.invalid")
	if _, _, err := prep(t, iam(&fakeSource{}, ca), good); err != nil {
		t.Fatalf("a DSN host was refused because of an overridden PGHOST: %v", err)
	}
}

func TestCapPoolBoundsLifetimeAndJitter(t *testing.T) {
	for _, c := range []struct{ life, jitter, wantLife, wantJitter time.Duration }{
		{time.Hour, 0, MaxConnLifetime, 0},
		{time.Hour, 10 * time.Minute, MaxConnLifetime, 0},
		{4 * time.Minute, 10 * time.Minute, 4 * time.Minute, 6 * time.Minute},
		{4 * time.Minute, time.Minute, 4 * time.Minute, time.Minute},
	} {
		cfg := &pgxpool.Config{MaxConnLifetime: c.life, MaxConnLifetimeJitter: c.jitter}
		CapPool(cfg)
		if cfg.MaxConnLifetime != c.wantLife || cfg.MaxConnLifetimeJitter != c.wantJitter {
			t.Errorf("%v+%v: got %v+%v, want %v+%v", c.life, c.jitter, cfg.MaxConnLifetime, cfg.MaxConnLifetimeJitter, c.wantLife, c.wantJitter)
		}
	}
}
