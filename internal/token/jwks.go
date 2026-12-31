package token

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Reading a key set (GET /v1/keys, or a key file that holds one). A set may hold keys of a kind this release does not
// know (RFC 7517, section 5), and those are skipped. One rule says which, the same as in the Python client
// (clearance_client/_verify.py); schemas/vectors/jwks-v1.json holds both to it:
//
//   - an entry that is no JSON object, or whose kty is missing, empty or no text, refuses the set;
//   - an entry is ours when kty is EC, crv is P-256, alg is absent or ES256, and use is absent or sig. Ours is checked
//     (JWK.Public), and one that is bad refuses the set, whatever is beside it;
//   - any other entry is skipped. Nothing but those four members is read to decide it: its x may be a number, and its
//     kid counts for nothing, also when it is the kid of one of ours.
//
// So no kind of key and no algorithm is ever accepted but ES256 on P-256.

// JWKSEntry is one entry of a key set: a key of ours, not yet checked, or a skipped one.
type JWKSEntry struct {
	JWK     JWK // when Skipped is nil
	Skipped *SkippedKey
}

// SkippedKey is an entry of a kind this release does not know. All of it is the set's own word, for messages only.
type SkippedKey struct {
	Kty, Kid string // Kid is "" when the entry has none that is text
	detail   string // what else is not ours, for a kty that is
}

// Kind is the kty, and for a kty that this release knows also what it does not know about the key. It is safe to print.
func (k SkippedKey) Kind() string { return printable(k.Kty) + k.detail }

// JWKSEntries reads a key set and says of each entry whether it is ours. It refuses a set that is too large or no key
// set, and one with an entry that is no object or has no kty. It does not check the keys: ReadJWKS does.
func JWKSEntries(raw []byte) ([]JWKSEntry, error) {
	if len(raw) > MaxJWKSBytes {
		return nil, fmt.Errorf("%w: key set over %d bytes", ErrMalformed, MaxJWKSBytes)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("%w: key set: %v", ErrMalformed, err)
	}
	out := make([]JWKSEntry, 0, len(set.Keys))
	for i, r := range set.Keys {
		// A map and not a struct: names are compared exactly, as every other JSON reader does, and absent is not empty.
		var m map[string]json.RawMessage
		if err := json.Unmarshal(r, &m); err != nil {
			return nil, fmt.Errorf("%w: key %d of the set is not an object", ErrMalformed, i+1)
		}
		kty, ok := text(m["kty"])
		if !ok || kty == "" {
			return nil, fmt.Errorf("%w: key %d of the set has no kty", ErrMalformed, i+1)
		}
		if s := skipped(kty, m); s != nil {
			out = append(out, JWKSEntry{Skipped: s})
			continue
		}
		k := JWK{Kty: kty}
		for name, to := range map[string]*string{"crv": &k.Crv, "alg": &k.Alg, "use": &k.Use, "kid": &k.Kid, "x": &k.X, "y": &k.Y} {
			v, there := m[name]
			if !there {
				continue // Public refuses what must be there
			}
			if *to, ok = text(v); !ok {
				return nil, fmt.Errorf("%w: key %d of the set: %s is not text", ErrMalformed, i+1, name)
			}
		}
		out = append(out, JWKSEntry{JWK: k})
	}
	return out, nil
}

// skipped is the rule: nil for a key of ours, decided from kty, crv, alg and use alone.
func skipped(kty string, m map[string]json.RawMessage) *SkippedKey {
	is := func(name, want string) bool { v, ok := text(m[name]); return ok && v == want }
	absentOr := func(name, want string) bool { _, there := m[name]; return !there || is(name, want) }
	if kty == "EC" && is("crv", "P-256") && absentOr("alg", Algorithm) && absentOr("use", "sig") {
		return nil
	}
	s := &SkippedKey{Kty: kty}
	s.Kid, _ = text(m["kid"])
	if kty == "EC" {
		for _, name := range []string{"crv", "alg", "use"} {
			if v, ok := text(m[name]); ok {
				s.detail += " " + name + " " + printable(v)
			}
		}
	}
	return s
}

// text is a JSON string's value; false for any other JSON value and for none.
func text(raw json.RawMessage) (string, bool) {
	var s *string
	if len(raw) == 0 || json.Unmarshal(raw, &s) != nil || s == nil {
		return "", false
	}
	return *s, true
}

// printable is a word of a key set as a message shows it: as it is when it is a plain word, else quoted, and cut.
func printable(s string) string {
	const most = 64
	cut := ""
	if len(s) > most {
		s, cut = s[:most], "..."
	}
	if s == "" || strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.+:/", r))
	}) {
		return strconv.QuoteToASCII(s) + cut
	}
	return s + cut
}

// ReadJWKS reads a key set: the keys that can be used, by kid, and the entries that were skipped. Each used key is ECDSA
// P-256 and its kid is its thumbprint, so that a set cannot file one key under another's id.
func ReadJWKS(raw []byte) (KeySet, []SkippedKey, error) {
	entries, err := JWKSEntries(raw)
	if err != nil {
		return nil, nil, err
	}
	ks := KeySet{}
	var skip []SkippedKey
	for _, e := range entries {
		if e.Skipped != nil {
			skip = append(skip, *e.Skipped)
			continue
		}
		pub, err := e.JWK.Public()
		if err != nil {
			return nil, nil, err
		}
		ks[e.JWK.Kid] = pub
	}
	return ks, skip, nil
}

// ParseJWKS is ReadJWKS for a caller that has nobody to tell about a skipped key.
func ParseJWKS(raw []byte) (KeySet, error) {
	ks, _, err := ReadJWKS(raw)
	return ks, err
}

// OnlyUnknownKinds says that a key set held keys and none that can be used, and names their kinds; "" when that is not so.
// served and skip are what ReadJWKS answered, before a pin's filter.
func OnlyUnknownKinds(served KeySet, skip []SkippedKey) string {
	if len(served) > 0 || len(skip) == 0 {
		return ""
	}
	var kinds []string
	for _, k := range skip {
		if kind := k.Kind(); !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	slices.Sort(kinds)
	if len(kinds) > 5 {
		kinds = append(kinds[:5], "...")
	}
	return "the key set holds only keys of a kind this release does not know (kty " + strings.Join(kinds, ", ") + ")"
}

// NoUsableKey adds OnlyUnknownKinds to a verification that found no key. Any other result is returned as it is, and what
// it returns still matches err.
func NoUsableKey(err error, served KeySet, skip []SkippedKey) error {
	if why := OnlyUnknownKinds(served, skip); why != "" && errors.Is(err, ErrUnknownKey) {
		return fmt.Errorf("%w: %s", err, why)
	}
	return err
}

// NoteSkipped tells an operator which entries of a key file do not count: one line for each to w. what names the setting
// the file came from. A file of PEM blocks, or one that does not read, has none.
func NoteSkipped(w io.Writer, what string, raw []byte) {
	_, skip, err := ReadJWKS(raw)
	if err != nil {
		return
	}
	for _, k := range skip {
		kid := "without a kid"
		if k.Kid != "" {
			kid = printable(k.Kid)
		}
		fmt.Fprintf(w, "clearance: %s: the key %s is skipped and does not count: this release does not know its kind (kty %s)\n", what, kid, k.Kind())
	}
}
