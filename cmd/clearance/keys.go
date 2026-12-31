package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/cli"
	"github.com/jfillman/clearance/internal/token"
)

func init() {
	cli.Register(cli.Command{Name: "keys thumbprint", Summary: "print the RFC 7638 thumbprint of a key file, or of each key a running core serves (--key-file or --url; --out writes the public key as PEM)", Run: keysThumbprint})
}

// keysThumbprint prints the thumbprint a gate pins (SDK-18). With --url it recomputes every thumbprint from the key the core serves
// and never trusts the kid beside it: a kid that is not its key's thumbprint is a mismatch, exit 1.
func keysThumbprint(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keys thumbprint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key-file", "", "a PEM ECDSA P-256 public or private key file")
	url := fs.String("url", "", "a running core's base URL: reads GET /v1/keys and prints the thumbprint of each key")
	out := fs.String("out", "", "write the public key as PEM to this file (one key only)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: clearance keys thumbprint (--key-file <pem> | --url <core url>) [--out <file>]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if (*keyFile == "") == (*url == "") || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if *out != "" && *keyFile != "" {
		// --out must never replace the key it was read from (a private key file loses its key): same path, symlink or hard link.
		if a, errA := os.Stat(*keyFile); errA == nil {
			if b, errB := os.Stat(*out); errB == nil && os.SameFile(a, b) {
				fmt.Fprintln(stderr, "clearance: keys thumbprint: --out is the --key-file; give another file")
				return 2
			}
		}
	}
	var pubs []*ecdsa.PublicKey
	mismatch, skipped := false, 0
	if *keyFile != "" {
		pub, err := readPublicKeyFile(*keyFile)
		if err != nil {
			fmt.Fprintln(stderr, "clearance: keys thumbprint:", err)
			return 1
		}
		pubs = append(pubs, pub)
	} else {
		raw, err := fetchJWKS(ctx, *url)
		var entries []token.JWKSEntry
		if err == nil {
			entries, err = token.JWKSEntries(raw)
		}
		if err != nil {
			fmt.Fprintln(stderr, "clearance: keys thumbprint:", err)
			return 1
		}
		for _, e := range entries {
			if s := e.Skipped; s != nil {
				skipped++
				fmt.Fprintf(stderr, "clearance: keys thumbprint: not checked: %s (the key served as %q)\n", s.Kind(), s.Kid)
				continue
			}
			k := e.JWK
			pub, err := jwkPoint(k)
			if err != nil {
				fmt.Fprintf(stderr, "clearance: keys thumbprint: the key served as %q is not a point on P-256\n", k.Kid)
				mismatch = true
				continue
			}
			tp, _ := token.KeyID(pub)
			if tp != k.Kid {
				fmt.Fprintf(stderr, "clearance: keys thumbprint: MISMATCH: the core serves a key as kid %q whose thumbprint is %q\n", k.Kid, tp)
				mismatch = true
				continue
			}
			pubs = append(pubs, pub)
		}
	}
	if *out != "" && (mismatch || len(pubs) != 1) {
		fmt.Fprintf(stderr, "clearance: keys thumbprint: --out needs exactly one good key; there are %d\n", len(pubs))
		return 1
	}
	for _, pub := range pubs {
		tp, err := token.KeyID(pub)
		if err != nil {
			fmt.Fprintln(stderr, "clearance: keys thumbprint:", err)
			return 1
		}
		fmt.Fprintln(stdout, tp)
	}
	if *out != "" {
		der, err := x509.MarshalPKIXPublicKey(pubs[0])
		if err != nil {
			fmt.Fprintln(stderr, "clearance: keys thumbprint:", err)
			return 1
		}
		if err := os.WriteFile(*out, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
			fmt.Fprintln(stderr, "clearance: keys thumbprint: writing --out:", err)
			return 1
		}
	}
	if mismatch {
		return 1
	}
	if len(pubs) == 0 {
		if skipped > 0 {
			fmt.Fprintln(stderr, "clearance: keys thumbprint: the core serves only keys of a kind this release does not know")
			return 1
		}
		fmt.Fprintln(stderr, "clearance: keys thumbprint: the core serves no keys")
		return 1
	}
	return 0
}

// readPublicKeyFile reads the public key of a PEM file holding an EC private key (SEC 1 or PKCS #8) or a PKIX public key. Errors never
// quote the file.
func readPublicKeyFile(path string) (*ecdsa.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("the key file: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, token.MaxKeyFileBytes+1))
	if err != nil {
		return nil, errors.New("reading the key file failed")
	}
	if len(raw) > token.MaxKeyFileBytes {
		return nil, errors.New("the key file is too large")
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("the key file is not PEM")
	}
	if block.Type == "PUBLIC KEY" {
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, errors.New("the key file is not a PKIX public key")
		}
		pub, ok := k.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("the key must be ECDSA P-256")
		}
		if _, err := token.KeyID(pub); err != nil {
			return nil, errors.New("the key must be ECDSA P-256")
		}
		return pub, nil
	}
	s, err := token.ParseKeyPEM(raw)
	if err != nil {
		return nil, err
	}
	return s.Public(), nil
}

// jwkPoint is the key a JWK carries, without Public's check of the kid: the caller compares the kid with the thumbprint itself, to say
// which of the two is wrong. k is a key of ours (token.JWKSEntries).
func jwkPoint(k token.JWK) (*ecdsa.PublicKey, error) {
	x, errX := base64.RawURLEncoding.DecodeString(k.X)
	y, errY := base64.RawURLEncoding.DecodeString(k.Y)
	if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("bad coordinates")
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
}

// fetchJWKS is the body of GET /v1/keys, not yet read.
func fetchJWKS(ctx context.Context, base string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/v1/keys", nil)
	if err != nil {
		return nil, errors.New("--url is not a URL")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, errors.New("the core could not be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /v1/keys answered %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, token.MaxJWKSBytes+1))
	if err != nil || len(raw) > token.MaxJWKSBytes {
		return nil, errors.New("the key set could not be read")
	}
	return raw, nil
}
