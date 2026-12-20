package gate

import (
	"encoding/hex"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/describe"
)

// Canonical hashing (refinement 7). Every function here calls the core's reference implementation (internal/canon,
// internal/describe); schemas/vectors holds the golden vectors they reproduce.

// Canonical is v's canonical JSON: keys sorted by code point, no whitespace, floats as Python's repr, only quote,
// backslash and control characters escaped (docs/change-description.md, Canonicalization).
func Canonical(v any) ([]byte, error) { return canon.Canonical(v) }

// CanonicalJSON is the canonical form of a JSON text, with its number literals kept as written.
func CanonicalJSON(raw []byte) ([]byte, error) {
	v, err := canon.Parse(raw)
	if err != nil {
		return nil, err
	}
	return canon.Canonical(v)
}

// ItemDigest is an item's merkle/1 digest, hex.
func ItemDigest(it Item) (string, error) {
	d, err := describe.ItemDigest(it)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(d), nil
}

// FactsDigest is the merkle/1 facts digest F, hex (the digest of {} when there are none).
func FactsDigest(facts map[string]any) (string, error) {
	d, err := describe.FactsDigest(facts)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(d), nil
}

// Root is the merkle/1 root of items and facts: what a merkle/1 description's subject.root must be.
func Root(items []Item, facts map[string]any) (string, error) { return describe.Merkle1(items, facts) }

// VerifyItem checks an item's inclusion proof (Description.ProveItem) against a merkle/1 root.
func VerifyItem(root string, it Item, inc Inclusion) error { return describe.VerifyItem(root, it, inc) }
