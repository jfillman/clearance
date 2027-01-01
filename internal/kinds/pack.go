package kinds

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/jfillman/clearance/internal/attest"
	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/internal/token"
)

// SDK-2: kind packs. A pack is a file of one clearance.kind/v1 kind, or a JSON array of them, signed by a Sigstore
// bundle beside it (<file>.sigstore.json, D-1). The bundle is a DSSE envelope of an in-toto Statement v1 whose
// predicate type is PackPredicateType and whose subject names the pack file's sha256. A pack is trusted only when its
// bundle verifies against a signer the admin lists (a public key, or a keyless identity and issuer, exact match),
// with internal/attest. Deny by default: no signers, no packs. First-party kinds are the ones embedded in the binary,
// so a pack may never name a kind under a reserved prefix (D-2) or a kind another pack or the binary already has.

// PackPredicatePath is the path of a kind pack's predicate type under the product domain.
const PackPredicatePath = "/kind-pack/v1"

// PackPredicateType is the in-toto predicate type a kind pack's statement carries:
// https://clearancehq.dev/kind-pack/v1 for the default product domain. Only the compiled-in domain's type is
// accepted: a pack is signed once and read by every install, whatever product domain the install names.
var PackPredicateType = "https://" + product.DefaultDomain + PackPredicatePath

// ReservedPrefixes are the kind name prefixes reserved for embedded kinds whatever product domain an install names
// (D-2): the default domain's and the legacy one's.
var ReservedPrefixes = []string{product.Default().KindPrefix(), product.LegacyKindPrefix}

// MaxPackKinds bounds the kinds of one pack; MaxPackBytes bounds a pack file.
const (
	MaxPackKinds = 100
	MaxPackBytes = 8 << 20
)

// Reserved says whether a kind name is the embedded kinds' alone: a built-in name, or under a reserved prefix.
func Reserved(name string) bool {
	if _, builtin := BuiltinNames[name]; builtin {
		return true
	}
	for _, p := range ReservedPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// PackDigest is a pack file's digest as records carry it: "sha256:<hex>".
func PackDigest(raw []byte) string {
	h := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(h[:])
}

// PackDocuments splits a pack file into its kind documents: the file itself when it is one kind, or the elements of
// a JSON array of 1 to MaxPackKinds kinds.
func PackDocuments(raw []byte) ([][]byte, error) {
	if len(raw) > MaxPackBytes {
		return nil, malformed("the pack is over %d bytes", MaxPackBytes)
	}
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '[' {
		return [][]byte{raw}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var list []json.RawMessage
	if err := dec.Decode(&list); err != nil {
		return nil, malformed("the pack does not decode: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, malformed("the pack is one JSON document, with nothing after it")
	}
	if len(list) == 0 || len(list) > MaxPackKinds {
		return nil, malformed("a pack holds 1 to %d kinds", MaxPackKinds)
	}
	docs := make([][]byte, 0, len(list))
	for _, d := range list {
		docs = append(docs, d)
	}
	return docs, nil
}

func reservedErr(name string) error {
	return malformed("kind %s: the name is reserved for the kinds built into the core (%s, and %s)",
		name, strings.Join(slices.Sorted(maps.Keys(BuiltinNames)), ", "), strings.Join(ReservedPrefixes, ", "))
}

// ParsePack parses a pack file (PackDocuments): every kind is parsed (and its CEL compiled) by Parse; a reserved
// name, a builtin kind or a name listed twice is refused.
func ParsePack(raw []byte) ([]*Compiled, error) {
	docs, err := PackDocuments(raw)
	if err != nil {
		return nil, err
	}
	out := make([]*Compiled, 0, len(docs))
	seen := map[string]bool{}
	for i, d := range docs {
		// The name first, so a pack that claims an embedded kind is refused for that, whatever else it says.
		var named struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(d, &named) == nil && Reserved(named.Name) {
			return nil, reservedErr(named.Name)
		}
		k, err := Parse(d)
		if err != nil {
			return nil, fmt.Errorf("kind %d: %w", i, err)
		}
		switch {
		case Reserved(k.Name):
			return nil, reservedErr(k.Name)
		case k.Builtin:
			return nil, malformed("kind %s: only an embedded kind is builtin", k.Name)
		case seen[k.Name]:
			return nil, malformed("kind %s is in the pack twice", k.Name)
		}
		seen[k.Name] = true
		out = append(out, k)
	}
	return out, nil
}

// Signer is one entry of CLEARANCE_KIND_SIGNERS: a public key file (PEM ECDSA), or a keyless build identity (the
// certificate's identity, a workflow of a repository, and the OIDC issuer that vouched for it), compared exactly.
type Signer struct {
	PublicKeyFile string `json:"publicKeyFile,omitempty"`
	Identity      string `json:"identity,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
}

// String names the signer in logs and errors.
func (s Signer) String() string {
	if s.PublicKeyFile != "" {
		return "key " + s.PublicKeyFile
	}
	return s.Identity + " (" + s.Issuer + ")"
}

// ParseSigners reads CLEARANCE_KIND_SIGNERS: a JSON list of {publicKeyFile} or {identity, issuer}, nothing else.
func ParseSigners(v string) ([]Signer, error) {
	if strings.TrimSpace(v) == "" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(v))
	dec.DisallowUnknownFields()
	var out []Signer
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("a JSON list of {publicKeyFile} or {identity, issuer}: %w", err)
	}
	// More() is false before a stray "]" or "}", so only a second decode that meets EOF proves nothing follows.
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("one JSON list, nothing after it")
	}
	for i, s := range out {
		key, keyless := s.PublicKeyFile != "", s.Identity != "" || s.Issuer != ""
		switch {
		case key == keyless:
			return nil, fmt.Errorf("[%d] is {publicKeyFile} or {identity, issuer}, one of them", i)
		case keyless && (s.Identity == "" || s.Issuer == ""):
			return nil, fmt.Errorf("[%d]: a keyless signer names both identity and issuer (exact values, no patterns)", i)
		}
	}
	return out, nil
}

// Trust is the signers a pack may be signed by, read and ready to verify with.
type Trust struct {
	keys    []keySigner
	keyless []Signer
	root    *attest.TrustedRoot
}

type keySigner struct {
	signer Signer
	keys   token.KeySet
}

// NewTrust reads each signer's public key file and the trusted root (for keyless signers, which need one: a
// Sigstore trusted-root.json, as `clearance attest verify --trust-root` takes). read reads a file.
func NewTrust(signers []Signer, trustedRoot string, read func(string) ([]byte, error)) (*Trust, error) {
	t := &Trust{}
	for _, s := range signers {
		if s.PublicKeyFile == "" {
			t.keyless = append(t.keyless, s)
			continue
		}
		raw, err := read(s.PublicKeyFile)
		if err != nil {
			return nil, fmt.Errorf("signer %s: %w", s, err)
		}
		ks, err := attest.ParseKeys(raw)
		if err != nil {
			return nil, fmt.Errorf("signer %s: %w", s, err)
		}
		token.NoteSkipped(os.Stderr, fmt.Sprintf("the public key file of signer %s", s), raw)
		t.keys = append(t.keys, keySigner{s, ks})
	}
	if trustedRoot != "" {
		raw, err := read(trustedRoot)
		if err != nil {
			return nil, fmt.Errorf("trusted root: %w", err)
		}
		if t.root, err = attest.ParseTrustedRoot(raw); err != nil {
			return nil, fmt.Errorf("trusted root %s: %w", trustedRoot, err)
		}
	}
	if len(t.keyless) > 0 && t.root == nil {
		return nil, errors.New("a keyless signer needs CLEARANCE_KIND_TRUSTED_ROOT (a Sigstore trusted-root.json)")
	}
	return t, nil
}

// Empty says no signer is listed: no pack can be trusted.
func (t *Trust) Empty() bool { return t == nil || len(t.keys)+len(t.keyless) == 0 }

// Verify checks a pack's bundle against the listed signers: the bundle signs a kind-pack statement naming the pack's
// digest, by one of them. It names the signer that verified it; with none, the error says why each refused.
func (t *Trust) Verify(pack, bundle []byte) (Signer, error) {
	if t.Empty() {
		return Signer{}, errors.New("no signer is listed (CLEARANCE_KIND_SIGNERS): no pack is trusted")
	}
	if len(bundle) == 0 {
		return Signer{}, errors.New("the pack is unsigned: no Sigstore bundle beside it")
	}
	digest := PackDigest(pack)
	types := []string{PackPredicateType}
	var why []string
	for _, k := range t.keys {
		_, err := attest.VerifyArtifact(bundle, digest, types, attest.VerifyOptions{Keys: k.keys, KeyIDOptional: true})
		if err == nil {
			return k.signer, nil
		}
		why = append(why, k.signer.String()+": "+err.Error())
	}
	for _, s := range t.keyless {
		_, err := attest.VerifyArtifact(bundle, digest, types, attest.VerifyOptions{Trust: t.root, Identity: s.Identity, Issuer: s.Issuer})
		if err == nil {
			return s, nil
		}
		why = append(why, s.String()+": "+err.Error())
	}
	sort.Strings(why)
	return Signer{}, fmt.Errorf("no listed signer signed it (%s)", strings.Join(why, "; "))
}

// Pack is a verified, parsed pack.
type Pack struct {
	Source string // where it was read: a file path, or source:<name> and its location
	Digest string // PackDigest of the file
	Signer Signer
	Kinds  []*Compiled
}

// LoadPack verifies a pack's bundle with trust, then parses it. Nothing in a pack is read before its signature is
// checked.
func LoadPack(source string, raw, bundle []byte, trust *Trust) (*Pack, error) {
	signer, err := trust.Verify(raw, bundle)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	ks, err := ParsePack(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return &Pack{Source: source, Digest: PackDigest(raw), Signer: signer, Kinds: ks}, nil
}

// Ref names a kind as a record does (D-5): its name, and for a kind loaded from a pack the kind's version as the
// pack declares it and the pack's digest. Both are empty for an embedded kind.
type Ref struct {
	Name        string `json:"name"`
	PackVersion string `json:"pack_version"`
	PackDigest  string `json:"pack_digest"`
}

// Loaded is a kind from a verified pack.
type Loaded struct {
	*Compiled
	Pack *Pack
}

// Ref is the record's name for the kind.
func (l *Loaded) Ref() Ref {
	return Ref{Name: l.Name, PackVersion: strconv.Itoa(l.Version), PackDigest: l.Pack.Digest}
}

// Set is the kinds loaded from packs, by name.
type Set struct {
	byName map[string]*Loaded
	packs  []*Pack
}

// NewSet puts packs together: a kind name in two packs is refused (and a reserved one, which ParsePack refuses
// already, again here).
func NewSet(packs []*Pack) (*Set, error) {
	s := &Set{byName: map[string]*Loaded{}, packs: packs}
	for _, p := range packs {
		for _, k := range p.Kinds {
			if Reserved(k.Name) {
				return nil, fmt.Errorf("%s: kind %s: the name is reserved for the kinds built into the core", p.Source, k.Name)
			}
			if prev, dup := s.byName[k.Name]; dup {
				return nil, fmt.Errorf("%s: kind %s is also in %s: a kind is loaded from one pack", p.Source, k.Name, prev.Pack.Source)
			}
			s.byName[k.Name] = &Loaded{Compiled: k, Pack: p}
		}
	}
	return s, nil
}

// Kind is the loaded kind of a name.
func (s *Set) Kind(name string) (*Loaded, bool) {
	if s == nil {
		return nil, false
	}
	k, ok := s.byName[name]
	return k, ok
}

// Names are the loaded kinds' names, sorted.
func (s *Set) Names() []string {
	if s == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(s.byName))
}

// Packs are the set's packs, in load order.
func (s *Set) Packs() []*Pack {
	if s == nil {
		return nil
	}
	return s.packs
}
