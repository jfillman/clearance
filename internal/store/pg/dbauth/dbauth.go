// Package dbauth is how a Postgres pool authenticates: a password in the DSN (the default, exactly as before) or, with
// database.auth=iam, a short-lived token minted for every new physical connection (docs/core.md, Database
// authentication).
//
// The IAM mode refuses, at start, every DSN in which a token could reach a server that was not verified or in which a
// password could stand in for one: a password in the URL, in PGPASSWORD or in a passfile; a unix socket; more than one
// host; any sslmode but verify-full; and a missing pinned CA. The CA file is the only trust root (the system pool is not
// consulted), the TLS server name is the DSN host, and the minimum version is TLS 1.2.
//
// The package holds no token: Prepare returns a BeforeConnect hook that asks a TokenSource each time it is called.
package dbauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jfillman/clearance/internal/store/pg/iamauth"
)

// Modes of database.auth.
const (
	ModePassword = "password"
	ModeIAM      = "iam"
)

// MaxConnLifetime is the longest a pooled connection lives in iam mode, so reads rotate onto fresh tokens and role changes
// (the writer's dedicated lock connection is not recycled: a token authenticates only the handshake).
const MaxConnLifetime = 10 * time.Minute

// Config is the authentication mode and its settings. The zero value is password mode.
type Config struct {
	Mode         string // "" or password; iam
	Provider     string // iam only: the TokenSource ("" is iamauth.DefaultProvider)
	Region       string // iam only: "" reads the region from the endpoint host name
	RootCertFile string // iam only: the pinned CA bundle (else sslrootcert in the DSN)

	// Source replaces the provider's TokenSource (tests: a fake that counts calls).
	Source iamauth.TokenSource
}

// IAM reports whether tokens are minted.
func (c Config) IAM() bool { return c.Mode == ModeIAM }

// FromEnv reads CLEARANCE_DB_AUTH, CLEARANCE_DB_IAM_PROVIDER, CLEARANCE_DB_IAM_REGION and CLEARANCE_DB_SSL_ROOT_CERT_FILE
// (get returns "" for unset). It checks the names; the DSN is checked by Prepare.
func FromEnv(get func(string) string) (Config, error) {
	c := Config{Mode: get("CLEARANCE_DB_AUTH"), Provider: get("CLEARANCE_DB_IAM_PROVIDER"),
		Region: get("CLEARANCE_DB_IAM_REGION"), RootCertFile: get("CLEARANCE_DB_SSL_ROOT_CERT_FILE")}
	switch c.Mode {
	case "":
		c.Mode = ModePassword
	case ModePassword, ModeIAM:
	default:
		return c, fmt.Errorf("CLEARANCE_DB_AUTH is %q: use %s or %s", c.Mode, ModePassword, ModeIAM)
	}
	if c.IAM() {
		if _, err := iamauth.New(c.Provider); err != nil {
			return c, fmt.Errorf("CLEARANCE_DB_IAM_PROVIDER: %w", err)
		}
		return c, nil
	}
	for _, kv := range [][2]string{{"CLEARANCE_DB_IAM_PROVIDER", c.Provider}, {"CLEARANCE_DB_IAM_REGION", c.Region},
		{"CLEARANCE_DB_SSL_ROOT_CERT_FILE", c.RootCertFile}} {
		if kv[1] != "" {
			return c, fmt.Errorf("%s is set but CLEARANCE_DB_AUTH is not %s: it would be ignored", kv[0], ModeIAM)
		}
	}
	return c, nil
}

// CapPool bounds a pool's connection lifetime, jitter included, to MaxConnLifetime: a shorter configured lifetime stays, and
// the jitter pgx adds on top is cut to what is left under the cap. Call it for an iam pool.
func CapPool(cfg *pgxpool.Config) {
	cfg.MaxConnLifetime = min(cfg.MaxConnLifetime, MaxConnLifetime)
	cfg.MaxConnLifetimeJitter = min(cfg.MaxConnLifetimeJitter, MaxConnLifetime-cfg.MaxConnLifetime)
}

// Hook is a pgxpool BeforeConnect: it runs before each new physical connection.
type Hook func(ctx context.Context, cc *pgx.ConnConfig) error

// getenv is os.Getenv; tests that need other values use t.Setenv.
var getenv = os.Getenv

// Prepare checks dsn and cc (its parsed form) against the mode. In password mode it does nothing and returns a nil hook.
// In iam mode it refuses every unsafe form (the messages name the setting, never the DSN), pins TLS on cc and returns the
// hook that sets cc.Password to a fresh token. Call the hook before every connection made from cc: pgxpool does it for a
// pool; a dedicated pgx.ConnectConfig does not, so Connect is for that.
func (c Config) Prepare(dsn string, cc *pgx.ConnConfig) (Hook, error) {
	if !c.IAM() {
		return nil, nil
	}
	refuse := func(format string, a ...any) (Hook, error) {
		return nil, fmt.Errorf("database.auth=iam: "+format, a...)
	}
	if strings.HasPrefix(cc.Host, "/") || strings.HasPrefix(cc.Host, "@") {
		return refuse("the DSN names a unix socket; a token is sent only over verified TLS to a named host")
	}
	p, err := parseDSN(dsn)
	if err != nil {
		return refuse("the DSN does not parse")
	}
	switch {
	case !p.host && getenv("PGHOST") == "":
		return refuse("the DSN names no host")
	case p.password:
		return refuse("the DSN carries a password; a token is minted for each connection, so the DSN must not hold one")
	case p.params["passfile"] != "" || getenv("PGPASSFILE") != "":
		return refuse("a passfile is set (passfile= or PGPASSFILE); no password may come from a file")
	case getenv("PGPASSWORD") != "":
		return refuse("PGPASSWORD is set; no password may come from the environment")
	case cc.Password != "":
		return refuse("a password was found for the connection (a service file or ~/.pgpass); none is allowed")
	}
	mode := p.params["sslmode"]
	if mode == "" {
		mode = getenv("PGSSLMODE")
	}
	if mode != "verify-full" {
		if mode == "" {
			mode = "unset (the default is prefer)"
		}
		return refuse("sslmode is %s; only verify-full is allowed, so a token reaches only a server whose certificate chain and name were verified", mode)
	}
	if len(cc.Fallbacks) > 0 || strings.Contains(p.hostParam(), ",") || (!p.host && strings.Contains(getenv("PGHOST"), ",")) {
		return refuse("the DSN names more than one host; no fallbacks are allowed")
	}
	if cc.User == "" {
		return refuse("the DSN names no user")
	}
	ca := c.RootCertFile
	if ca == "" {
		ca = p.params["sslrootcert"]
	}
	if ca == "" {
		ca = getenv("PGSSLROOTCERT")
	}
	if ca == "" || ca == "system" {
		return refuse("a pinned CA file is required (CLEARANCE_DB_SSL_ROOT_CERT_FILE or sslrootcert=); the system trust store is not used")
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return refuse("the pinned CA file cannot be read")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return refuse("the pinned CA file holds no PEM certificate")
	}
	src := c.Source
	if src == nil {
		if src, err = iamauth.New(c.Provider); err != nil {
			return refuse("%v", err)
		}
	}
	region := c.Region
	if region == "" {
		region = iamauth.RegionFromHost(cc.Host)
	}
	if region == "" {
		return refuse("no region: the host name carries none; set CLEARANCE_DB_IAM_REGION")
	}

	// The pinned CA is the only trust root, the server name is the DSN host, and nothing below TLS 1.2 is spoken. Client
	// certificates (sslcert, sslkey) stay as pgx loaded them.
	tc := &tls.Config{RootCAs: pool, ServerName: cc.Host, MinVersion: tls.VersionTLS12}
	if cc.TLSConfig != nil {
		tc.Certificates = cc.TLSConfig.Certificates
		tc.NextProtos = cc.TLSConfig.NextProtos // ALPN "postgresql" for sslnegotiation=direct
	}
	cc.TLSConfig = tc
	cc.Fallbacks = nil
	cc.Password = ""
	return func(ctx context.Context, conn *pgx.ConnConfig) error {
		endpoint := net.JoinHostPort(conn.Host, fmt.Sprint(conn.Port))
		tok, err := src.Token(ctx, endpoint, region, conn.User)
		if err != nil {
			// The source's error is wrapped as it is: a TokenSource must not put a token in one (the interface says so).
			return fmt.Errorf("database token for the connection: %w", err)
		}
		if tok == "" {
			return errors.New("database token for the connection: the provider returned none")
		}
		conn.Password = tok
		return nil
	}, nil
}

// Connect is pgx.ConnectConfig for a connection made outside a pool (the writer's lock connection, an index build): it
// runs the hook on a copy of cc first, so every such connection, and every reconnect, has a token minted just now. A
// failed mint is a failed connection; nothing falls back to a password. A nil hook connects as cc says.
func Connect(ctx context.Context, cc *pgx.ConnConfig, hook Hook) (*pgx.Conn, error) {
	cc = cc.Copy()
	if hook != nil {
		if err := hook(ctx, cc); err != nil {
			return nil, err
		}
	}
	return pgx.ConnectConfig(ctx, cc)
}

// dsn is the parts of a DSN that pgx's parsed form no longer says.
type dsn struct {
	params   map[string]string
	host     bool // a host is named (the URL's, or host=)
	password bool // the URL's userinfo or a password= parameter
}

func (d dsn) hostParam() string { return d.params["host"] }

func parseDSN(s string) (dsn, error) {
	d := dsn{params: map[string]string{}}
	if strings.HasPrefix(s, "postgres://") || strings.HasPrefix(s, "postgresql://") {
		u, err := url.Parse(s)
		if err != nil {
			return d, err
		}
		if u.User != nil {
			_, d.password = u.User.Password()
		}
		d.host = u.Host != ""
		if strings.Contains(u.Host, ",") {
			d.params["host"] = u.Host
		}
		for k, v := range u.Query() {
			if len(v) > 0 {
				d.params[k] = v[0]
			}
		}
	} else {
		kv, err := keywords(s)
		if err != nil {
			return d, err
		}
		d.params = kv
	}
	if d.params["host"] != "" {
		d.host = true
	}
	if _, ok := d.params["password"]; ok {
		d.password = true
	}
	return d, nil
}

// keywords parses a "key=value key='quoted value'" DSN (libpq's key/value form, backslash escapes inside quotes).
func keywords(s string) (map[string]string, error) {
	out := map[string]string{}
	s = strings.TrimSpace(s)
	for s != "" {
		eq := strings.IndexByte(s, '=')
		if eq < 1 {
			return nil, errors.New("bad key/value")
		}
		key := strings.TrimSpace(s[:eq])
		s = strings.TrimLeft(s[eq+1:], " \t\n")
		var val strings.Builder
		if strings.HasPrefix(s, "'") {
			i, closed := 1, false
			for ; i < len(s); i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
					val.WriteByte(s[i])
					continue
				}
				if s[i] == '\'' {
					closed = true
					break
				}
				val.WriteByte(s[i])
			}
			if !closed {
				return nil, errors.New("unterminated quote")
			}
			s = s[i+1:]
		} else {
			i := 0
			for ; i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\n'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				val.WriteByte(s[i])
			}
			s = s[i:]
		}
		out[key] = val.String()
		s = strings.TrimLeft(s, " \t\n")
	}
	return out, nil
}
