package pg

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A connection string with sslmode=verify-ca: without a root certificate the server's host name is checked too, and with one it is not. The
// operator chooses the connection string, and the changelog says this. No server is needed: the check is a function of the
// parsed TLS configuration.
func TestVerifyCAWithoutARootCertificateChecksTheHostName(t *testing.T) {
	const child = "CLEARANCE_TEST_VERIFY_CA"
	if os.Getenv(child) == "" {
		// The system's roots are set once in a process, so the checks run in one of their own, whose only system root is the test's.
		cmd := osexec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		for _, e := range os.Environ() {
			if !strings.HasPrefix(e, "PG") && !strings.HasPrefix(e, "GODEBUG=") {
				cmd.Env = append(cmd.Env, e)
			}
		}
		cmd.Env = append(cmd.Env, child+"=1", "GODEBUG=x509usefallbackroots=1", "HOME="+t.TempDir()) // no ~/.postgresql/root.crt
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example test server"}, DNSNames: []string{"db.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	file := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(file, root, 0o600); err != nil {
		t.Fatal(err)
	}
	system := x509.NewCertPool()
	system.AppendCertsFromPEM(root)
	x509.SetFallbackRoots(system)

	for _, c := range []struct {
		host, params string
		refused      bool
	}{
		{"db.example", "sslmode=verify-ca", false},
		{"other.example", "sslmode=verify-ca", true},
		{"other.example", "sslmode=verify-ca&sslrootcert=" + file, false},
	} {
		cfg, _, err := poolConfig("postgres://u:pw@"+c.host+":5432/d?"+c.params, Options{}.withDefaults(), false)
		if err != nil {
			t.Fatal(err)
		}
		tc := cfg.ConnConfig.TLSConfig
		if tc == nil || tc.VerifyPeerCertificate == nil || len(cfg.ConnConfig.Fallbacks) != 0 {
			t.Fatalf("%s %s: the server's certificate is not checked", c.host, c.params)
		}
		err = tc.VerifyPeerCertificate([][]byte{der}, nil)
		var name x509.HostnameError
		if c.refused != errors.As(err, &name) || (!c.refused && err != nil) {
			t.Errorf("%s %s: %v, want refused for its name: %t", c.host, c.params, err, c.refused)
		}
	}
}
