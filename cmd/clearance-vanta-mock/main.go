// Command clearance-vanta-mock is a TEST DOUBLE of the Vanta API, for proving clearance-grc (docs/grc-push.md) end to
// end in an environment that has no Vanta account. It is not Vanta, it holds no real data, and nothing it stores
// leaves its memory. It runs the same behaviour as the unit-test fake (internal/grc/grctest): POST /oauth/token
// (JSON, client_credentials) and PUT /v1/resources/custom_resource (a full-state replace keyed by uniqueId), and adds
// one read-only inspection endpoint, GET /mock/resources, so a test can assert what was pushed and the link back.
//
// Every response carries the header X-Mock: clearance-vanta-mock. It serves HTTPS only (clearance-grc refuses an http
// hub; that rule is not relaxed for the mock), from a certificate and key it re-reads at every handshake, so a
// cert-manager renewal needs no restart.
//
// Configuration (flags, or the environment variable in brackets):
//
//	--listen           address to serve on (CLEARANCE_VANTA_MOCK_LISTEN, default :8443)
//	--client-id        the client id it accepts (CLEARANCE_VANTA_MOCK_CLIENT_ID; required)
//	--client-secret-file  the client secret it accepts, a file (CLEARANCE_VANTA_MOCK_CLIENT_SECRET_FILE; required)
//	--tls-cert-file    PEM certificate chain (CLEARANCE_VANTA_MOCK_TLS_CERT_FILE; required)
//	--tls-key-file     PEM private key (CLEARANCE_VANTA_MOCK_TLS_KEY_FILE; required)
//
// State is in memory: a restart empties it, and clearance-grc re-sends an unchanged set only every grc.resendEvery,
// so restart clearance-grc after the mock to see its set at once.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jfillman/clearance/internal/grc/grctest"
)

// Marker is the value of the X-Mock header on every response.
const Marker = "clearance-vanta-mock"

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func envOr(getenv func(string) string, k, def string) string {
	if v := getenv(k); v != "" {
		return v
	}
	return def
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(stdout, "clearance-vanta-mock", version, "(a test double, not Vanta)")
		return 0
	}
	fs := flag.NewFlagSet("clearance-vanta-mock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", envOr(getenv, "CLEARANCE_VANTA_MOCK_LISTEN", ":8443"), "address to serve on")
	id := fs.String("client-id", getenv("CLEARANCE_VANTA_MOCK_CLIENT_ID"), "the client id it accepts")
	secFile := fs.String("client-secret-file", getenv("CLEARANCE_VANTA_MOCK_CLIENT_SECRET_FILE"), "the client secret it accepts (a file)")
	certFile := fs.String("tls-cert-file", getenv("CLEARANCE_VANTA_MOCK_TLS_CERT_FILE"), "PEM certificate chain")
	keyFile := fs.String("tls-key-file", getenv("CLEARANCE_VANTA_MOCK_TLS_KEY_FILE"), "PEM private key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	for name, v := range map[string]string{"client-id": *id, "client-secret-file": *secFile, "tls-cert-file": *certFile, "tls-key-file": *keyFile} {
		if v == "" {
			fmt.Fprintf(stderr, "clearance-vanta-mock: --%s is required\n", name)
			return 2
		}
	}
	b, err := os.ReadFile(*secFile)
	secret := strings.TrimSpace(string(b))
	if err != nil || secret == "" {
		fmt.Fprintln(stderr, "clearance-vanta-mock: the client secret file is unreadable or empty")
		return 2
	}
	if _, err := tls.LoadX509KeyPair(*certFile, *keyFile); err != nil {
		fmt.Fprintln(stderr, "clearance-vanta-mock: the TLS certificate and key do not load:", err)
		return 2
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           Handler(*id, secret),
		ReadHeaderTimeout: 10 * time.Second,
		// The fake reads a body while holding its lock: a client that stalls mid-body must not hold every other request.
		ReadTimeout:  60 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  2 * time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, err := tls.LoadX509KeyPair(*certFile, *keyFile)
			return &c, err
		}},
	}
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Warn("clearance-vanta-mock is a TEST DOUBLE of Vanta, not Vanta", "version", version, "listen", *listen)
	if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "clearance-vanta-mock:", err)
		return 1
	}
	<-drained // ListenAndServe returns as soon as Shutdown starts; wait for the in-flight requests to finish
	return 0
}

// Handler is the mock: the fake Vanta API plus GET /healthz and GET /mock/resources, all marked X-Mock.
func Handler(clientID, secret string) http.Handler {
	v := grctest.NewVantaHandler(clientID, secret)
	v.NoEcho, v.NoHistory = true, true
	api := v.Handler()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	// The inspection endpoint: read-only, holds only what clearance-grc pushed (counts, hashes, links, names). Filter
	// with ?resourceId=. Reach it through kubectl port-forward; the NetworkPolicy admits only clearance-grc.
	mux.HandleFunc("GET /mock/resources", func(w http.ResponseWriter, r *http.Request) {
		st := v.Snapshot()
		sets := st.Sets
		if rid := r.URL.Query().Get("resourceId"); rid != "" {
			sets = map[string]map[string]map[string]any{rid: sets[rid]}
		}
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"mock": Marker, "notVanta": true, "puts": st.Puts, "accepted": st.Accepted, "tokenMints": st.Tokens, "resources": sets})
	})
	mux.Handle("/", api)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Mock", Marker)
		mux.ServeHTTP(w, r)
	})
}
