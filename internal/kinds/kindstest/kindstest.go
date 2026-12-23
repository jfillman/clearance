// Package kindstest is test support for kind packs (SDK-2): a test pack, com.example.db-migration (D-9), a change
// description of it with a correct merkle/1 root, and signing a pack with a throwaway key or a throwaway keyless
// identity (a fake Fulcio and Rekor). Nothing here is a real key. Never use it outside tests.
package kindstest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/jfillman/clearance/internal/attest"
	"github.com/jfillman/clearance/internal/attest/attesttest"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/token"
)

// KindName is the test pack's kind.
const KindName = "com.example.db-migration"

// Commit is the fixture description's commit.
const Commit = "0123456789abcdef0123456789abcdef01234567"

// Kind is the test pack's one kind as a JSON object: tables, indexes and grants of a database migration. A dropped
// table is tier 3 (data-integrity), an index tier 2 (availability), a grant tier 3 (privilege), anything else the
// default tier 1; a migration that names no window is raised one tier, to at least 2.
func Kind() map[string]any {
	return map[string]any{
		"apiVersion": "clearance.kind/v1", "name": KindName, "version": 1, "root": "merkle/1", "defaultTier": 1,
		"description": "The SDK-2 test pack: database migrations.",
		"itemTypes": []any{
			map[string]any{"type": "table", "attrs": map[string]any{"type": "object", "additionalProperties": false,
				"properties": map[string]any{"rows": map[string]any{"type": "integer", "minimum": 0}}}},
			map[string]any{"type": "index", "ops": []any{"create", "delete"}},
			map[string]any{"type": "grant.*"},
		},
		"subjectSchema": map[string]any{"type": "object", "additionalProperties": false,
			"properties": map[string]any{"engine": map[string]any{"enum": []any{"postgres", "mysql"}}, "window": map[string]any{"type": "string"}}},
		"itemRules": []any{
			map[string]any{"name": "db:drop", "types": []any{"table"}, "when": "item.op == 'delete'", "tier": 3, "class": []any{"data-integrity"},
				"reason": "a dropped table loses its data"},
			map[string]any{"name": "db:index", "types": []any{"index"}, "when": "true", "tier": 2, "class": []any{"availability"}},
			map[string]any{"name": "db:grant", "types": []any{"grant.*"}, "when": "true", "tier": 3, "class": []any{"privilege"}},
		},
		"changeRules": []any{
			map[string]any{"name": "db:no-window", "when": "!has(change.subject.facts.window)", "raise": 1, "floor": 2},
		},
		"consistency": []any{
			map[string]any{"name": "db:engine", "expr": "has(change.subject.facts.engine)", "message": "the engine is named"},
		},
	}
}

// Pack is the test pack file: the kind, as JSON.
func Pack(t testing.TB) []byte {
	t.Helper()
	raw, err := json.Marshal(Kind())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Item is one item of a description.
type Item = describe.Item

// Description is a description of the test kind with items and facts, its root computed: target scope db-main,
// environment env.
func Description(t testing.TB, env string, facts map[string]any, items ...Item) map[string]any {
	t.Helper()
	if facts == nil {
		facts = map[string]any{"engine": "postgres", "window": "night"}
	}
	if items == nil {
		items = []Item{}
	}
	root, err := describe.Merkle1(items, facts)
	if err != nil {
		t.Fatal(err)
	}
	d := &describe.Description{
		Subject:     describe.Subject{Kind: KindName, Version: 1, RootFn: describe.RootMerkle1, Root: root, Facts: facts},
		Target:      describe.Target{Scope: "db-main", Environment: env, App: "billing"},
		Items:       items,
		Source:      describe.Source{Repo: "example/migrations", Commit: Commit, PR: 3},
		DescribedBy: describe.DescribedBy{Provider: "example-gate", Version: "1.0.0"},
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	dec := json.NewDecoder(bytesReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

// Statement is the in-toto statement a pack's bundle signs: its subject is the pack's sha256.
func Statement(t testing.TB, pack []byte, predicateType string) []byte {
	t.Helper()
	st := map[string]any{"_type": attest.StatementType, "predicateType": predicateType, "predicate": map[string]any{},
		"subject": []any{map[string]any{"name": "pack.json", "digest": map[string]any{"sha256": kinds.PackDigest(pack)[len("sha256:"):]}}}}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Key is a throwaway signing key and its public half as PEM.
type Key struct {
	Signer *token.KeySigner
	PEM    []byte
}

// NewKey makes a throwaway P-256 key.
func NewKey(t testing.TB) Key {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := token.NewKeySigner(k)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return Key{s, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}
}

// Sign signs a pack with the key: the Sigstore bundle (a DSSE envelope of the kind-pack statement).
func (k Key) Sign(t testing.TB, pack []byte) []byte {
	t.Helper()
	return k.SignStatement(t, Statement(t, pack, kinds.PackPredicateType))
}

// SignStatement signs any statement with the key.
func (k Key) SignStatement(t testing.TB, statement []byte) []byte {
	t.Helper()
	s, err := (&attest.Static{Signer: k.Signer}).Sign(context.Background(), statement)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(s.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Keyless signs as a keyless identity: a fake Fulcio and Rekor, and the trusted root that verifies them.
type Keyless struct {
	backend     *attest.Keyless
	TrustedRoot []byte
	Identity    string
}

// NewKeyless starts the fake Fulcio and Rekor for identity.
func NewKeyless(t *testing.T, identity string) Keyless {
	t.Helper()
	f, r := attesttest.NewFulcio(t), attesttest.NewRekor(t)
	rk, err := attest.NewRekor(r.URL(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := attest.BuildTrustedRoot([]attest.BuildCA{{URI: "http://fulcio", PEM: f.RootPEM}}, []attest.BuildLog{{BaseURL: "http://rekor", PEM: r.KeyPEM}})
	if err != nil {
		t.Fatal(err)
	}
	return Keyless{backend: &attest.Keyless{Fulcio: f.URL(), Rekor: rk, TokenFile: attesttest.WriteToken(t, attesttest.Issuer, identity)},
		TrustedRoot: tr, Identity: identity}
}

// Issuer is the fake Fulcio's OIDC issuer.
const Issuer = attesttest.Issuer

// Sign signs a pack keyless.
func (k Keyless) Sign(t testing.TB, pack []byte) []byte {
	t.Helper()
	s, err := k.backend.Sign(context.Background(), Statement(t, pack, kinds.PackPredicateType))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(s.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Write writes a file under dir and returns its path.
func Write(t testing.TB, dir, name string, raw []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// WritePack writes a pack and, when bundle is not nil, its bundle beside it; it returns the pack's path.
func WritePack(t testing.TB, dir, name string, pack, bundle []byte) string {
	t.Helper()
	p := Write(t, dir, name, pack)
	if bundle != nil {
		Write(t, dir, name+".sigstore.json", bundle)
	}
	return p
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }
