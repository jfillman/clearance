package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

// maxExcerpt is the most of the receiver's answer that is kept, and so the most that is logged.
const maxExcerpt = 256

// answers keeps the status of the receiver's last answer that was not a success, with the start of its body. The OTLP
// exporter gives its caller neither as a value, and it reads the whole body of a refusal into its error.
type answers struct {
	next    http.RoundTripper
	mu      sync.Mutex
	status  int
	excerpt string
}

func (a *answers) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := a.next.RoundTrip(req)
	if err != nil || (resp.StatusCode >= 200 && resp.StatusCode <= 299) {
		return resp, err
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxExcerpt))
	resp.Body.Close()
	resp.Header.Del("Content-Encoding") // the excerpt is raw bytes: nothing is to decode them
	resp.Body = io.NopCloser(bytes.NewReader(b))
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status, a.excerpt = resp.StatusCode, string(b)
	return resp, nil
}

func (a *answers) last() (int, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status, a.excerpt
}

func (a *answers) clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status, a.excerpt = 0, ""
}

// receiverClient is the HTTP client of the OTLP exporter. The exporter applies neither its certificate variable nor its
// timeout to a client that is given to it, so both are applied here.
func receiverClient(caFile string) (*http.Client, *answers, error) {
	t := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, nil, errors.New("no certificate in " + caFile)
		}
		t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	a := &answers{next: t}
	return &http.Client{Transport: a, Timeout: 10 * time.Second}, a, nil
}
