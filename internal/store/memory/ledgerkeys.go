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

func (t *tx) RotateLedgerKey(ctx context.Context, next store.LedgerKey, now time.Time) error {
	v, err := t.view()
	if err != nil {
		return err
	}
	open, err := store.CheckRotateLedgerKey(v.lkeys, next, now)
	if err != nil {
		return err
	}
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	rows := cloneLedgerKeys(v.lkeys)
	i := slices.IndexFunc(rows, func(k store.LedgerKey) bool { return k.KeyID == open.KeyID })
	end := next.NotBefore.UTC()
	rows[i].NotAfter = &end
	next.PublicKey = bytes.Clone(next.PublicKey)
	next.NotBefore, next.CreatedAt = end, time.Now().UTC()
	rows = append(rows, next)
	sortLedgerKeys(rows)
	t.lkeys = rows
	return nil
}

func (t *tx) SupersedeLedgerKey(ctx context.Context, next store.LedgerKey, now time.Time) error {
	v, err := t.view()
	if err != nil {
		return err
	}
	pending, inUse, err := store.CheckSupersedeLedgerKey(v.lkeys, next, now)
	if err != nil {
		return err
	}
	if err := t.lock(); err != nil {
		return err
	}
	defer t.mu.Unlock()
	rows := cloneLedgerKeys(v.lkeys)
	start, end := pending.NotBefore.UTC(), next.NotBefore.UTC()
	i := slices.IndexFunc(rows, func(k store.LedgerKey) bool { return k.KeyID == pending.KeyID })
	rows[i].NotAfter = &start // zero length: never used
	j := slices.IndexFunc(rows, func(k store.LedgerKey) bool { return k.KeyID == inUse.KeyID })
	rows[j].NotAfter = &end
	next.PublicKey = bytes.Clone(next.PublicKey)
	next.NotBefore, next.CreatedAt = end, time.Now().UTC()
	rows = append(rows, next)
	sortLedgerKeys(rows)
	t.lkeys = rows
	return nil
}
