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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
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
	maxCalls                           int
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
		maxCalls:  defaultMaxCalls,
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
	if v := getenv("CLEARANCE_EXTAUTHZ_MAX_CALLS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxCallsCeiling {
			return c, fmt.Errorf("CLEARANCE_EXTAUTHZ_MAX_CALLS %q is not a whole number from 1 to %d", v, maxCallsCeiling)
		}
		c.maxCalls = n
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

// The gRPC server's limits. A message over maxRecvMsgSize is refused by gRPC, which the gateway takes as a deny, and
// nothing is recorded; it leaves room above maxBody for the headers and attributes. maxConcurrentStreams is per
// connection: it bounds what one connection can make the adapter hold, and admission bounds the total over all of them.
// maxCallsCeiling refuses a bound that would be no bound.
const (
	maxRecvMsgSize       = 2 << 20
	maxConcurrentStreams = 16
	maxCallsCeiling      = 10000
	// maxHeaderListSize is the most gRPC metadata a call may carry. grpc-go's default is 16 MiB, which the server would
	// decode from every stream's headers, a refused one's too, before the bound on calls in flight is asked. The request
	// being checked, with its own headers, travels in the message and is not counted here.
	//
	// What Envoy's ext_authz client sends, each field counted as HTTP/2 counts it (name + value + 32 bytes): the
	// pseudo-headers, content-type, te, user-agent and grpc-timeout are about 0.5 KiB; request id, forwarded-for and
	// tracing headers (tracestate up to 512 bytes) about 1.5 KiB. That is 2 KiB, and 16 KiB leaves 14 KiB for what an
	// operator adds with the filter's initial_metadata, such as a token.
	//
	// It does not limit how many refused calls grpc-go keeps; listener.go does.
	maxHeaderListSize = 16 << 10
)

// newGRPCServer is the listener's server with its limits. extra is for tests: a later option wins. A connection that has
// not finished its handshake is closed after the admission's connectionTimeout, unless extra names another.
func newGRPCServer(creds grpc.ServerOption, a *admission, extra ...grpc.ServerOption) *grpc.Server {
	return grpc.NewServer(append([]grpc.ServerOption{creds, grpc.MaxRecvMsgSize(maxRecvMsgSize),
		grpc.MaxConcurrentStreams(maxConcurrentStreams), grpc.MaxHeaderListSize(maxHeaderListSize),
		grpc.InTapHandle(a.tap), grpc.UnaryInterceptor(a.intercept),
		grpc.StatsHandler(connContext{}),
		grpc.ConnectionTimeout(a.connectionTimeout),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: a.maxIdle})}, extra...)...)
}

// certFiles is the listener's certificate, read from its files at every handshake, so a renewed one is served without a
// restart. When the files cannot be read or do not match (half way through a rewrite), the last good pair is served.
type certFiles struct {
	certFile, keyFile string
	log               *slog.Logger

	mu   sync.Mutex
	last *tls.Certificate
}

func (f *certFiles) load() (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cert, err := tls.LoadX509KeyPair(f.certFile, f.keyFile)
	if err != nil {
		if f.last == nil {
			return nil, err
		}
		f.log.Warn("the listener certificate could not be reloaded; serving the last one read", "error", err.Error())
		return f.last, nil
	}
	f.last = &cert
	return f.last, nil
}

// serverCreds is mTLS when a client CA is named, TLS when only a certificate is, and plain otherwise.
func serverCreds(c config, log *slog.Logger) (grpc.ServerOption, error) {
	if c.tlsCert == "" {
		return grpc.Creds(nil), nil
	}
	cert := &certFiles{certFile: c.tlsCert, keyFile: c.tlsKey, log: log}
	if _, err := cert.load(); err != nil {
		return nil, err // a pair that cannot be read at start is a configuration the adapter refuses
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert.load() }}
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
	creds, err := serverCreds(cfg, log)
	if err != nil {
		fmt.Fprintln(stderr, "clearance-extauthz:", err)
		return 2
	}
	lis, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		fmt.Fprintln(stderr, "clearance-extauthz:", err)
		return 2
	}
	adm := newAdmission(cfg.maxCalls, cfg.timeout, log)
	gs := newGRPCServer(creds, adm)
	authv3.RegisterAuthorizationServer(gs, &Server{
		Core:     &Core{URL: cfg.coreURL, TokenFile: cfg.tokenFile, Client: hc},
		Settings: cfg.settings, Timeout: cfg.timeout, Log: log,
	})
	hs := health.NewServer()
	healthpb.RegisterHealthServer(gs, hs)
	log.Info("clearance-extauthz starting", "version", version, "listen", lis.Addr().String(), "core", cfg.coreURL,
		"mtls", cfg.clientCA != "", "timeout", cfg.timeout.String(), "max_calls", cfg.maxCalls)
	err = serveUntilDrained(ctx, func() error { return gs.Serve(adm.listen(lis)) }, func() {
		log.Info("clearance-extauthz stopping", "serving_for", lingerPeriod.String())
		hs.Shutdown()
		linger(gs, lingerPeriod, drainPeriod)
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

// lingerPeriod is how long the adapter goes on serving, new connections too, after it is told to stop. A gateway is sent to a
// pod until the Service has dropped it, which happens at the same time as the SIGTERM and not before it; a listener closed at
// once would refuse those calls (clearance#675). The grant-expiry webhook does the same. With drainPeriod it must stay well
// inside the chart's terminationGracePeriodSeconds (30).
const lingerPeriod = 5 * time.Second

// linger serves on for d, then drains within max.
func linger(gs stopper, d, max time.Duration) {
	time.Sleep(d)
	drain(gs, max)
}

// stopper is the part of a gRPC server a stop needs.
type stopper interface {
	GracefulStop()
	Stop()
}

// drainPeriod is how long a stop waits for calls in flight and open streams (a health Watch the client keeps open never
// ends by itself) before it closes them.
const drainPeriod = 10 * time.Second

// drain stops the server gracefully and, when that has not finished within d, stops it hard, so a client that holds a
// stream open cannot keep the process from exiting.
func drain(gs stopper, d time.Duration) {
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
