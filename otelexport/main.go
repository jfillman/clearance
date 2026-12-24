// Command clearance-otel sends an OpenTelemetry span for each runtime decision Clearance records (docs/core/otel.md).
// It reads the record stream of clearance-api as a record reader, so it can read every evidence record and nothing else;
// what it sends is built from an allowlist (span.go). It never writes to Clearance, and no decision waits for it. It is its own Go module so the
// core takes no OpenTelemetry SDK or OTLP dependency. Configuration is the environment.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// config is the exporter's environment. The OTLP exporter reads the OTEL_EXPORTER_OTLP_* variables itself; they are
// checked here because it ignores one it cannot use.
type config struct {
	apiURL, tokenFile, positionFile string
}

func configFromEnv(getenv func(string) string) (config, error) {
	c := config{
		apiURL:       getenv("CLEARANCE_API_URL"),
		tokenFile:    getenv("CLEARANCE_OTEL_SA_TOKEN_FILE"),
		positionFile: getenv("CLEARANCE_OTEL_POSITION_FILE"),
	}
	for name, v := range map[string]string{"CLEARANCE_API_URL": c.apiURL, "CLEARANCE_OTEL_SA_TOKEN_FILE": c.tokenFile,
		"CLEARANCE_OTEL_POSITION_FILE": c.positionFile} {
		if v == "" {
			return c, errors.New(name + " is required")
		}
	}
	// No credential belongs in the endpoint, which the chart's notes print: a credential goes in the headers. Neither
	// value is repeated in an error.
	u, err := url.Parse(getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return c, errors.New("OTEL_EXPORTER_OTLP_ENDPOINT is required: an http or https URL of an OTLP/HTTP receiver")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return c, errors.New("OTEL_EXPORTER_OTLP_ENDPOINT takes no user, query or fragment: a credential goes in the headers")
	}
	for _, variable := range []string{"OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_TRACES_HEADERS"} {
		h := getenv(variable)
		if h == "" {
			continue
		}
		for _, pair := range strings.Split(h, ",") {
			name, value, ok := strings.Cut(pair, "=")
			if _, err := url.PathUnescape(value); !ok || strings.TrimSpace(name) == "" || err != nil {
				return c, errors.New(variable + " is not name=value pairs separated by commas")
			}
		}
	}
	if f := getenv("OTEL_EXPORTER_OTLP_CERTIFICATE"); f != "" {
		pem, err := os.ReadFile(f)
		if err != nil {
			return c, fmt.Errorf("OTEL_EXPORTER_OTLP_CERTIFICATE: %w", err)
		}
		if !x509.NewCertPool().AppendCertsFromPEM(pem) {
			return c, fmt.Errorf("OTEL_EXPORTER_OTLP_CERTIFICATE: %s holds no certificate", f)
		}
	}
	return c, nil
}

// run is main with its inputs: 0 is a clean stop, 2 a configuration it refuses.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) > 0 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(stdout, "clearance-otel", version)
		return 0
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	cfg, err := configFromEnv(getenv)
	if err != nil {
		fmt.Fprintln(stderr, "clearance-otel:", err)
		return 2
	}
	// The SDK's own logger repeats the headers it cannot parse. Its errors (a partly rejected batch) come to ours.
	otel.SetLogger(logr.Discard())
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		log.Warn("OpenTelemetry", "error", capped(err.Error(), maxExcerpt))
	}))
	// The exporter's own retry is off: export.go retries, and moves the position only on success.
	client, answered, err := receiverClient(getenv("OTEL_EXPORTER_OTLP_CERTIFICATE"))
	if err != nil {
		fmt.Fprintln(stderr, "clearance-otel:", err)
		return 2
	}
	warnIgnored(log, os.Environ())
	// The endpoint is given here, so that OTEL_EXPORTER_OTLP_TRACES_ENDPOINT cannot send the spans past the checks
	// above (configFromEnv has parsed it).
	endpoint, err := url.Parse(getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	if err != nil {
		fmt.Fprintln(stderr, "clearance-otel: OTEL_EXPORTER_OTLP_ENDPOINT is not a URL")
		return 2
	}
	collect, err := otlptracehttp.New(ctx, otlptracehttp.WithRetry(otlptracehttp.RetryConfig{}),
		otlptracehttp.WithHTTPClient(client), otlptracehttp.WithEndpointURL(endpoint.JoinPath("v1/traces").String()))
	if err != nil {
		fmt.Fprintln(stderr, "clearance-otel:", err)
		return 2
	}
	e := &exporter{
		source: &source{url: cfg.apiURL, tokenFile: cfg.tokenFile, idle: time.Minute,
			client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}},
		spans: newSpanner(version), collect: collect, position: position(cfg.positionFile), log: log,
		minWait: time.Second, maxWait: 30 * time.Second, answers: answered,
	}
	log.Info("clearance-otel starting", "version", version, "api", cfg.apiURL, "genai_conventions", genAIConventionsCommit)
	err = e.run(ctx)
	if ctx.Err() != nil {
		return 0
	}
	fmt.Fprintln(stderr, "clearance-otel:", err)
	return 1
}
