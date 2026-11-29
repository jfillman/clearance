package memory

import (
	"bytes"
	"context"
	"slices"
	"sort"
	"time"

	"github.com/jfillman/clearance/internal/store"
)

var (
	_ store.LedgerKeyReader = (*Store)(nil)
	_ store.LedgerKeyReader = (*tx)(nil)
	_ store.LedgerKeyWriter = (*tx)(nil)
)

func cloneLedgerKeys(in []store.LedgerKey) []store.LedgerKey {
	out := make([]store.LedgerKey, len(in))
	for i, k := range in {
		k.PublicKey = bytes.Clone(k.PublicKey)
		if k.NotAfter != nil {
			at := *k.NotAfter
			k.NotAfter = &at
		}
		out[i] = k
	}
	return out
}

func sortLedgerKeys(ks []store.LedgerKey) {
	sort.SliceStable(ks, func(i, j int) bool {
		if !ks[i].NotBefore.Equal(ks[j].NotBefore) {
			return ks[i].NotBefore.Before(ks[j].NotBefore)
		}
		return ks[i].KeyID < ks[j].KeyID
	})
}

// LedgerKeys are the ledger's public keys, oldest first.
func (s *Store) LedgerKeys(ctx context.Context) ([]store.LedgerKey, error) {
	v, err := s.view()
	if err != nil {
		return nil, err
	}
	return cloneLedgerKeys(v.lkeys), nil
}

func (t *tx) LedgerKeys(ctx context.Context) ([]store.LedgerKey, error) {
	v, err := t.view()
	if err != nil {
		return nil, err
	}
	return cloneLedgerKeys(v.lkeys), nil
}

func (t *tx) AddLedgerKey(ctx context.Context, k store.LedgerKey) error {
	v, err := t.view()
	if err != nil {
		return err
	}
	if err := store.CheckAddLedgerKey(v.lkeys, k); err != nil {
		return err
	}
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	k.PublicKey = bytes.Clone(k.PublicKey)
	k.NotBefore, k.CreatedAt = k.NotBefore.UTC(), time.Now().UTC()
	next := append(cloneLedgerKeys(v.lkeys), k)
	sortLedgerKeys(next)
	t.lkeys = next
	return nil
}

func (t *tx) CloseLedgerKey(ctx context.Context, keyID string, at time.Time) error {
	v, err := t.view()
	if err != nil {
		return err
	}
	if _, err := store.CheckCloseLedgerKey(v.lkeys, keyID, at); err != nil {
		return err
	}
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	next := cloneLedgerKeys(v.lkeys)
	i := slices.IndexFunc(next, func(k store.LedgerKey) bool { return k.KeyID == keyID })
	end := at.UTC()
	next[i].NotAfter = &end
	t.lkeys = next
	return nil
}
