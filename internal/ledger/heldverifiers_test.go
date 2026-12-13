package ledger_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jfillman/clearance/internal/ledger"
)

type fakeKeyStore struct {
	keys map[int]ledger.StoredKey
	err  error
}

func (f *fakeKeyStore) Create(_ context.Context, gen int, k ledger.StoredKey) error {
	f.keys[gen] = k
	return nil
}

func (f *fakeKeyStore) Get(_ context.Context, gen int) (ledger.StoredKey, error) {
	if f.err != nil {
		return ledger.StoredKey{}, f.err
	}
	if k, ok := f.keys[gen]; ok {
		return k, nil
	}
	return ledger.StoredKey{}, ledger.ErrKeyStoreNotFound
}

// HeldVerifiers is what the store's signed checkpoints are checked against, so it must hold exactly the keys the
// key store holds (not the database's), stop at the first missing generation, honour the chart's generation bound,
// and fail rather than return a partial set when the store cannot be read.
func TestHeldVerifiers(t *testing.T) {
	a, b, c := newKey(t, origin), newKey(t, origin), newKey(t, origin)
	fs := &fakeKeyStore{keys: map[int]ledger.StoredKey{
		1: {KeyID: "k1", Secret: []byte(a.skey + "\n")},
		2: {KeyID: "k2", Secret: []byte(b.skey)},
		4: {KeyID: "k4", Secret: []byte(c.skey)}, // after a gap: never reached
	}}
	cfg := ledger.Config{Minted: &ledger.Minted{Origin: origin}}

	vs, err := cfg.HeldVerifiers(bg, fs)
	if err != nil || len(vs) != 2 || vs[0].KeyHash() != a.vkey.KeyHash() || vs[1].KeyHash() != b.vkey.KeyHash() {
		t.Fatalf("two generations before the gap: %d %v", len(vs), err)
	}
	cfg.Minted.Generations = 1
	if vs, err = cfg.HeldVerifiers(bg, fs); err != nil || len(vs) != 1 || vs[0].KeyHash() != a.vkey.KeyHash() {
		t.Fatalf("bounded to one generation: %d %v", len(vs), err)
	}
	cfg.Minted.Generations = 0
	if _, err := cfg.HeldVerifiers(bg, nil); err == nil {
		t.Error("a minted key with no key store")
	}
	boom := errors.New("boom")
	if vs, err = cfg.HeldVerifiers(bg, &fakeKeyStore{err: boom}); !errors.Is(err, boom) || vs != nil {
		t.Errorf("an unreadable store must be an error, not a short list: %v %v", vs, err)
	}
	fs.keys[2] = ledger.StoredKey{KeyID: "k2", Secret: []byte("not a key")}
	if vs, err = cfg.HeldVerifiers(bg, fs); err == nil || vs != nil {
		t.Errorf("a stored key that is not a secret key: %v %v", vs, err)
	}
	if vs, err = (ledger.Config{}).HeldVerifiers(bg, nil); err != nil || len(vs) != 0 {
		t.Errorf("a file key with no verifiers: %v %v", vs, err)
	}
	// A file key returns a copy: altering the result must not alter the config.
	file := ledger.Config{Log: ledger.LogConfig{Key: logKey(a, b)}}
	vs, err = file.HeldVerifiers(bg, nil)
	if err != nil || len(vs) != 2 {
		t.Fatalf("%v %v", vs, err)
	}
	vs[0] = nil
	if file.Log.Key.Verifiers[0] == nil {
		t.Error("HeldVerifiers returned the config's own slice")
	}
}
