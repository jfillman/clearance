// Command clearance-extauthz is Clearance's Envoy ext_authz adapter (docs/core.md, "The ext_authz adapter"). A gateway
// that speaks envoy.service.auth.v3.Authorization/Check asks it; it maps the CheckRequest to the core's foreign
// profile, asks the core, and maps the answer back: OK with a clearance-record header, or PERMISSION_DENIED with the
// rule and the hint. Every error, timeout or unreachable core is PERMISSION_DENIED. It is its own Go module so the
// core takes no Envoy dependency (ADR 0009 decision 2). Configuration is the environment.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// config is the adapter's environment.
type config struct {
	listen, coreURL, tokenFile, caFile string
	tlsCert, tlsKey, clientCA          string
	timeout                            time.Duration
	settings                           Settings
}

func configFromEnv(getenv func(string) string) (config, error) {
	c := config{
		listen:    orDefault(getenv("CLEARANCE_EXTAUTHZ_LISTEN"), ":9191"),
		coreURL:   getenv("CLEARANCE_URL"),
		tokenFile: orDefault(getenv("CLEARANCE_EXTAUTHZ_SA_TOKEN_FILE"), "/var/run/secrets/tokens/clearance"),
		caFile:    getenv("CLEARANCE_CA_FILE"),
		tlsCert:   getenv("CLEARANCE_EXTAUTHZ_TLS_CERT_FILE"),
		tlsKey:    getenv("CLEARANCE_EXTAUTHZ_TLS_KEY_FILE"),
		clientCA:  getenv("CLEARANCE_EXTAUTHZ_CLIENT_CA_FILE"),
		timeout:   2 * time.Second,
		settings: Settings{
			AgentExtension: orDefault(getenv("CLEARANCE_EXTAUTHZ_AGENT_EXTENSION"), "clearance.agent"),
			AgentHeader:    getenv("CLEARANCE_EXTAUTHZ_AGENT_HEADER"),
			ModelPaths:     DefaultModelPaths,
		},
	}
	if c.coreURL == "" {
		return c, errors.New("CLEARANCE_URL is required: the core's address")
	}
	if v := getenv("CLEARANCE_EXTAUTHZ_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return c, fmt.Errorf("CLEARANCE_EXTAUTHZ_TIMEOUT %q is not a positive duration", v)
		}
		c.timeout = d
	}
	if v := getenv("CLEARANCE_EXTAUTHZ_MODEL_PATHS"); v != "" {
		c.settings.ModelPaths = strings.Split(v, ",")
	}
	if (c.tlsCert == "") != (c.tlsKey == "") {
		return c, errors.New("CLEARANCE_EXTAUTHZ_TLS_CERT_FILE and CLEARANCE_EXTAUTHZ_TLS_KEY_FILE are set together")
	}
	if c.clientCA != "" && c.tlsCert == "" {
		return c, errors.New("CLEARANCE_EXTAUTHZ_CLIENT_CA_FILE needs a server certificate: mTLS is TLS")
	}
	return c, nil
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// httpClient talks to the core, trusting the CA file when one is named.
func httpClient(caFile string, timeout time.Duration) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", caFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

// serverCreds is mTLS when a client CA is named, TLS when only a certificate is, and plain otherwise.
func serverCreds(c config) (grpc.ServerOption, error) {
	if c.tlsCert == "" {
		return grpc.Creds(nil), nil
	}
	cert, err := tls.LoadX509KeyPair(c.tlsCert, c.tlsKey)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if c.clientCA != "" {
		pem, err := os.ReadFile(c.clientCA)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", c.clientCA)
		}
		cfg.ClientCAs, cfg.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}
	return grpc.Creds(credentials.NewTLS(cfg)), nil
}

// run is main with its inputs: 0 is a clean stop, 2 a configuration it refuses.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(stdout, "clearance-extauthz", version)
		return 0
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	cfg, err := configFromEnv(getenv)
	if err != nil {
		fmt.Fprintln(stderr, "clearance-extauthz:", err)
		return 2
	}
	hc, err := httpClient(cfg.caFile, cfg.timeout)
	if err != nil {
		fmt.Fprintln(stderr, "clearance-extauthz:", err)
		return 2
	}
	creds, err := serverCreds(cfg)
	if err != nil {
		fmt.Fprintln(stderr, "clearance-extauthz:", err)
		return 2
	}
	lis, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		fmt.Fprintln(stderr, "clearance-extauthz:", err)
		return 2
	}
	gs := grpc.NewServer(creds)
	authv3.RegisterAuthorizationServer(gs, &Server{
		Core:     &Core{URL: cfg.coreURL, TokenFile: cfg.tokenFile, Client: hc},
		Settings: cfg.settings, Timeout: cfg.timeout, Log: log,
	})
	hs := health.NewServer()
	healthpb.RegisterHealthServer(gs, hs)
	log.Info("clearance-extauthz starting", "version", version, "listen", lis.Addr().String(), "core", cfg.coreURL,
		"mtls", cfg.clientCA != "", "timeout", cfg.timeout.String())
	err = serveUntilDrained(ctx, func() error { return gs.Serve(lis) }, func() {
		hs.Shutdown()
		drain(gs, drainPeriod)
	})
	if err != nil {
		fmt.Fprintln(stderr, "clearance-extauthz:", err)
		return 1
	}
	return 0
}

// serveUntilDrained serves until ctx ends, then runs stop, and returns only once stop has finished. grpc-go's Serve
// returns nil as soon as a stop begins, so without the wait the process would exit while calls in flight were still
// being drained.
func serveUntilDrained(ctx context.Context, serve func() error, stop func()) error {
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		stop()
	}()
	err := serve()
	if ctx.Err() != nil {
		<-drained
	}
	return err
}

// drainPeriod is how long a stop waits for calls in flight and open streams (a health Watch the client keeps open never
// ends by itself) before it closes them.
const drainPeriod = 10 * time.Second

// drain stops the server gracefully and, when that has not finished within d, stops it hard, so a client that holds a
// stream open cannot keep the process from exiting.
func drain(gs interface {
	GracefulStop()
	Stop()
}, d time.Duration) {
	done := make(chan struct{})
	go func() { gs.GracefulStop(); close(done) }()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		gs.Stop()
	}
}
