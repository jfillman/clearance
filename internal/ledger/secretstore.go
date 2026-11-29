package ledger

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The in-cluster service-account files (the same ones internal/authn reads).
const (
	saDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	// secretKeyField and secretIDField are the data keys of a key Secret.
	secretKeyField = "skey"
	secretIDField  = "key_id"
	// maxSecretBytes caps what the core reads back of a Secret.
	maxSecretBytes = 64 << 10
)

var secretNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,200}[a-z0-9])?$`)

// SecretStore is the `secret` KeyStore: each generation of the log key is a Kubernetes Secret `<prefix>-<generation>` in
// the core's own namespace, created by the core with its own service-account token, create-only (a 409 is
// ErrKeyStoreExists and nothing is ever updated or deleted), labelled, and read back by the same name. The Role the
// chart renders for it is namespaced: create and get on secrets, nothing else. It needs etcd encryption at rest.
//
// API is the API server's base URL, Namespace the core's own (the service-account namespace file), TokenFile and CAFile
// are re-read on every call (the kubelet rotates the token). Do, when set, replaces the HTTPS client (tests).
type SecretStore struct {
	API       string
	Namespace string
	Prefix    string
	TokenFile string
	CAFile    string
	Timeout   time.Duration
	Do        func(*http.Request) (*http.Response, error)

	mu     sync.Mutex
	ca     []byte
	client *http.Client
}

// NewSecretStore is the store for the in-cluster API server, in the namespace the pod runs in.
func NewSecretStore(prefix string) (*SecretStore, error) {
	ns, err := os.ReadFile(saDir + "/namespace")
	if err != nil {
		return nil, fmt.Errorf("ledger: the secret key store needs the pod's namespace (%s/namespace): %w", saDir, err)
	}
	return NewSecretStoreIn(strings.TrimSpace(string(ns)), prefix)
}

// NewSecretStoreIn is NewSecretStore with the namespace given.
func NewSecretStoreIn(namespace, prefix string) (*SecretStore, error) {
	s := &SecretStore{API: "https://kubernetes.default.svc", Namespace: namespace, Prefix: prefix,
		TokenFile: saDir + "/token", CAFile: saDir + "/ca.crt", Timeout: 15 * time.Second}
	if err := s.check(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *SecretStore) check() error {
	if !secretNameRe.MatchString(s.Namespace) {
		return errors.New("ledger: the secret key store's namespace is not a Kubernetes name")
	}
	if !secretNameRe.MatchString(s.Prefix) || len(s.Prefix) > 200 {
		return errors.New("ledger: CLEARANCE_LEDGER_KEY_SECRET_PREFIX is not a Kubernetes name")
	}
	return nil
}

func (s *SecretStore) name(gen int) string { return fmt.Sprintf("%s-%d", s.Prefix, gen) }

func (s *SecretStore) httpClient() (*http.Client, error) {
	ca, err := os.ReadFile(s.CAFile)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != nil && bytes.Equal(ca, s.ca) {
		return s.client, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("no CA certificate in " + s.CAFile)
	}
	s.ca = ca
	s.client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s.client, nil
}

type secretObject struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name        string            `json:"name"`
		Labels      map[string]string `json:"labels,omitempty"`
		Annotations map[string]string `json:"annotations,omitempty"`
	} `json:"metadata"`
	Type string            `json:"type,omitempty"`
	Data map[string]string `json:"data"`
}

func (s *SecretStore) call(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	own, err := os.ReadFile(s.TokenFile)
	if err != nil {
		return 0, nil, fmt.Errorf("reading the service-account token: %w", err)
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(s.API, "/")+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(own)))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	do := s.Do
	if do == nil {
		c, err := s.httpClient()
		if err != nil {
			return 0, nil, err
		}
		do = c.Do
	}
	resp, err := do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSecretBytes+1))
	if err != nil {
		return 0, nil, err
	}
	if len(raw) > maxSecretBytes {
		return 0, nil, errors.New("the API server's answer is over the cap")
	}
	return resp.StatusCode, raw, nil
}

// Create stores generation gen as a new Secret. The error names the Secret, never its content.
func (s *SecretStore) Create(ctx context.Context, gen int, k StoredKey) error {
	if err := s.check(); err != nil {
		return err
	}
	var o secretObject
	o.APIVersion, o.Kind, o.Type = "v1", "Secret", "Opaque"
	o.Metadata.Name = s.name(gen)
	o.Metadata.Labels = map[string]string{"app.kubernetes.io/component": "ledger-key", "app.kubernetes.io/managed-by": "clearance-core"}
	o.Metadata.Annotations = map[string]string{"clearance/key-id": k.KeyID}
	o.Data = map[string]string{secretKeyField: base64.StdEncoding.EncodeToString(k.Secret), secretIDField: base64.StdEncoding.EncodeToString([]byte(k.KeyID))}
	body, err := json.Marshal(o)
	if err != nil {
		return err
	}
	code, _, err := s.call(ctx, http.MethodPost, "/api/v1/namespaces/"+s.Namespace+"/secrets", body)
	switch {
	case err != nil:
		return fmt.Errorf("ledger: creating Secret %s: %w", o.Metadata.Name, err)
	case code == http.StatusConflict:
		return ErrKeyStoreExists
	case code < 200 || code > 299:
		return fmt.Errorf("ledger: creating Secret %s: HTTP %d", o.Metadata.Name, code)
	}
	return nil
}

// Get reads generation gen back.
func (s *SecretStore) Get(ctx context.Context, gen int) (StoredKey, error) {
	if err := s.check(); err != nil {
		return StoredKey{}, err
	}
	name := s.name(gen)
	code, raw, err := s.call(ctx, http.MethodGet, "/api/v1/namespaces/"+s.Namespace+"/secrets/"+name, nil)
	switch {
	case err != nil:
		return StoredKey{}, fmt.Errorf("ledger: reading Secret %s: %w", name, err)
	case code == http.StatusNotFound:
		return StoredKey{}, ErrKeyStoreNotFound
	case code < 200 || code > 299:
		return StoredKey{}, fmt.Errorf("ledger: reading Secret %s: HTTP %d", name, code)
	}
	var o secretObject
	if err := json.Unmarshal(raw, &o); err != nil {
		return StoredKey{}, fmt.Errorf("ledger: Secret %s is not readable", name)
	}
	// The core made this Secret Opaque. Any other type (a kubernetes.io/service-account-token someone with create on
	// secrets made under this name, say) was not made by the core: it is never adopted.
	if o.Type != "Opaque" {
		return StoredKey{}, fmt.Errorf("ledger: Secret %s is of type %q, not Opaque: not a key the core made, not adopted", name, o.Type)
	}
	skey, e1 := base64.StdEncoding.DecodeString(o.Data[secretKeyField])
	id, e2 := base64.StdEncoding.DecodeString(o.Data[secretIDField])
	if e1 != nil || e2 != nil || len(skey) == 0 || len(id) == 0 {
		return StoredKey{}, fmt.Errorf("ledger: Secret %s does not hold a log key (fields %s and %s)", name, secretKeyField, secretIDField)
	}
	return StoredKey{KeyID: string(id), Secret: skey}, nil
}

// MemoryKeyStore is a KeyStore in memory: the fake of the tests and of a core run with --memory.
type MemoryKeyStore struct {
	mu   sync.Mutex
	keys map[int]StoredKey
	// FailCreate, when set, is returned by Create before it stores anything (a test's crash).
	FailCreate error
}

// Create is create-only.
func (m *MemoryKeyStore) Create(_ context.Context, gen int, k StoredKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailCreate != nil {
		return m.FailCreate
	}
	if _, ok := m.keys[gen]; ok {
		return ErrKeyStoreExists
	}
	if m.keys == nil {
		m.keys = map[int]StoredKey{}
	}
	m.keys[gen] = StoredKey{KeyID: k.KeyID, Secret: bytes.Clone(k.Secret)}
	return nil
}

// Get reads a generation.
func (m *MemoryKeyStore) Get(_ context.Context, gen int) (StoredKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[gen]
	if !ok {
		return StoredKey{}, ErrKeyStoreNotFound
	}
	return StoredKey{KeyID: k.KeyID, Secret: bytes.Clone(k.Secret)}, nil
}

// Held is how many generations the store holds.
func (m *MemoryKeyStore) Held() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.keys)
}
