package main

// A packet that cannot be made leaves nothing: no file, no directory, nothing beside where the directory would be.
// Nothing is left in the directory for temporary files either.
//
// Two failures are in internal/packet's tests. An inclusion proof that does not verify cannot be provoked from here:
// the proofs and the root they are checked against come from the same hashes, and a checkpoint whose root differs is
// refused before any proof is built. And a job that ends, or is killed, while the packet is being written.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

// goldLong is n plain records: more than one page of the packet's reads.
func goldLong(n int) *goldChain {
	c := &goldChain{name: "long"}
	for range n {
		c.add(goldCore, goldGateEv("2026-10-12T00:00:00Z", "deploy.config", "app-one", "prod", "cluster-one", map[string]any{"enforcement": "enforce"}))
	}
	return c
}

// goldFault is a store with one thing wrong.
type goldFault struct {
	*memory.Store
	page bool                    // the second page of records cannot be read
	edit bool                    // record 550 says something else
	gap  bool                    // record 550 is not there
	cp   *store.LedgerCheckpoint // what LedgerCheckpoint answers
	err  error                   // what LedgerCheckpoint fails with
}

func (f goldFault) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	if f.page && from > 0 {
		return nil, errors.New("made-up read failure")
	}
	recs, err := f.Store.Records(ctx, from, limit)
	if i := 550 - from; err == nil && i >= 0 && i < int64(len(recs)) {
		if f.edit {
			recs[i]["principal"] = "someone-else"
		}
		if f.gap {
			recs = slices.Delete(recs, int(i), int(i)+1)
		}
	}
	return recs, err
}

func (f goldFault) LedgerCheckpoint(ctx context.Context) (store.LedgerCheckpoint, error) {
	switch {
	case f.err != nil:
		return store.LedgerCheckpoint{}, f.err
	case f.cp != nil:
		return *f.cp, nil
	}
	return f.Store.LedgerCheckpoint(ctx)
}

func goldNothingLeft(t *testing.T, parent string, want ...string) {
	t.Helper()
	ents, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
		if e.IsDir() {
			sub, err := os.ReadDir(filepath.Join(parent, e.Name()))
			if err != nil || len(sub) > 0 {
				t.Errorf("%s holds %d entries (%v)", e.Name(), len(sub), err)
			}
		}
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("left %q, want %q", got, want)
	}
}

func TestPacketLeavesNothingWhenItFails(t *testing.T) {
	mem := memory.New()
	t.Cleanup(mem.Close)
	recs, _ := goldAppend(t, mem, goldLong(600))
	note, root := goldNote(t, goldOrigin, goldHashes(t, recs), 600)
	_, otherKey := goldKey(t, "another-log")
	good := store.LedgerCheckpoint{Origin: goldOrigin, Size: 600, Root: root, Note: []byte(note)}
	wrongRoot, tooLong := good, good
	wrongRoot.Root, tooLong.Size = goldHex('0'), 601
	for name, f := range map[string]struct {
		r      goldFault
		keys   []string
		signer error
		want   string
	}{
		"a page cannot be read":                  {r: goldFault{Store: mem, page: true}, want: "reading the chain"},
		"a record was altered":                   {r: goldFault{Store: mem, edit: true}, want: "chain broken at record 550: hash does not match"},
		"a record is missing":                    {r: goldFault{Store: mem, gap: true}, want: "chain broken at record 550: seq is 551"},
		"the checkpoint cannot be read":          {r: goldFault{Store: mem, err: errors.New("made up")}, want: "reading the ledger checkpoint"},
		"the chain and the ledger have diverged": {r: goldFault{Store: mem, cp: &wrongRoot}, want: "diverged"},
		"the checkpoint covers more":             {r: goldFault{Store: mem, cp: &tooLong}, want: "covers 601 records"},
		"the checkpoint does not verify":         {r: goldFault{Store: mem, cp: &good}, keys: []string{otherKey}, want: "does not verify under the keys given"},
		"signing fails":                          {r: goldFault{Store: mem}, signer: errors.New("made-up signing failure"), want: "made-up signing failure"},
	} {
		for _, made := range []bool{false, true} { // the output directory absent, then there and empty
			t.Run(name, func(t *testing.T) {
				parent, tmp := t.TempDir(), t.TempDir()
				t.Setenv("TMPDIR", tmp)
				dir := filepath.Join(parent, "p")
				var left []string
				if made {
					if err := os.Mkdir(dir, 0o755); err != nil {
						t.Fatal(err)
					}
					left = []string{"p"}
				}
				p := goldParams(t, packet.Params{})
				p.LogKeys = f.keys
				res, err := packet.Build(context.Background(), f.r, p)
				if err == nil {
					_, err = packet.Write(context.Background(), dir, res, nil, goldSigner{err: f.signer})
				}
				if err == nil || !strings.Contains(err.Error(), f.want) {
					t.Fatalf("%v, want %q", err, f.want)
				}
				goldNothingLeft(t, parent, left...)
				goldNothingLeft(t, tmp)
			})
		}
	}
}

// The command with a dump whose 501st record was altered: exit 1 and no directory.
func TestPacketCommandLeavesNothingForABrokenDump(t *testing.T) {
	mem := memory.New()
	t.Cleanup(mem.Close)
	recs, _ := goldAppend(t, mem, goldLong(600))
	var b bytes.Buffer
	for i, r := range recs {
		c, err := canon.Canonical(r)
		if err != nil {
			t.Fatal(err)
		}
		if i == 500 {
			c = bytes.Replace(c, []byte(`"app-one/prod"`), []byte(`"app-one/prox"`), 1)
		}
		b.Write(c)
		b.WriteByte('\n')
	}
	file := filepath.Join(t.TempDir(), "chain.jsonl")
	if err := os.WriteFile(file, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	parent, tmp := t.TempDir(), t.TempDir()
	t.Setenv("TMPDIR", tmp)
	code, _, se := runCLI("packet", "--file", file, "--from", goldFrom, "--to", goldTo, "--out", filepath.Join(parent, "p"))
	if code != 1 || !strings.Contains(se, "record 500") {
		t.Fatalf("%d %q", code, se)
	}
	goldNothingLeft(t, parent)
	goldNothingLeft(t, tmp)
}

// The command with a database whose checkpoint does not match its chain, or is not signed by the key given.
func TestPacketCommandLeavesNothingForABadCheckpointOnADatabase(t *testing.T) {
	dsn := goldScratchDSN(t)
	if dsn == "" {
		t.Skip("CLEARANCE_TEST_DSN not set")
	}
	st, _ := goldOpenPG(t, dsn)
	recs, _ := goldAppend(t, st, goldLong(600))
	goldCheckpoint(t, st, recs, 300)
	_, otherKey := goldKey(t, "another-log")
	keys := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(keys, []byte(otherKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(want string, more ...string) {
		parent := t.TempDir()
		args := append([]string{"packet", "--dsn", dsn, "--from", goldFrom, "--to", goldTo, "--out", filepath.Join(parent, "p")}, more...)
		code, _, se := runCLI(args...)
		if code != 1 || !strings.Contains(se, want) {
			t.Errorf("%d %q, want %q", code, se, want)
		}
		goldNothingLeft(t, parent)
	}
	run("does not verify under the keys given", "--ledger-log-keys", keys)
	// A larger checkpoint with a root that is not the chain's.
	signed, _ := goldNote(t, goldOrigin, goldHashes(t, recs), 600)
	if err := st.PutLedgerCheckpoint(context.Background(), store.LedgerCheckpoint{Origin: goldOrigin, Size: 600, Root: goldHex('0'), Note: []byte(signed)}); err != nil {
		t.Fatal(err)
	}
	run("diverged")
}
