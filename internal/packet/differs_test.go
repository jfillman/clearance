package packet_test

import (
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
)

// pack is the bundle of a packet folder, as publishing makes it.
func pack(t *testing.T, dir string) *packet.Bundle {
	t.Helper()
	b, err := packet.PackDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDiffersIsEmptyForEveryPacketTheChainGives(t *testing.T) {
	st, _ := labChain(t)
	vkey, policy := witnessedLab(t, st)
	for name, mod := range map[string]func(p *packet.Params){
		"named scopes":  func(*packet.Params) {},
		"every scope":   func(p *packet.Params) { p.Scopes = nil },
		"one scope":     func(p *packet.Params) { p.Scopes = []string{"aws-111"} },
		"twice":         func(p *packet.Params) { p.Scopes = []string{"aws-111", "aws-111"} },
		"one app":       func(p *packet.Params) { p.App = "network" },
		"one env":       func(p *packet.Params) { p.Env = "prod" },
		"short window":  func(p *packet.Params) { p.From, p.To = p.From.AddDate(0, 0, 2), p.From.AddDate(0, 0, 12) },
		"no ledger key": func(p *packet.Params) { p.LogKeys, p.WitnessPolicy = nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			p := params(t)
			p.LogKeys, p.WitnessPolicy = []string{vkey}, policy
			mod(&p)
			res, err := packet.Build(bg, st, p)
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(t.TempDir(), "packet")
			if _, err := packet.Write(bg, dir, res, []string{"json"}, nil); err != nil {
				t.Fatal(err)
			}
			// No file may be written: a core has no disk.
			t.Setenv("TMPDIR", filepath.Join(dir, "no", "such", "folder"))
			if why, err := packet.Differs(bg, st, pack(t, dir)); err != nil || len(why) > 0 {
				t.Errorf("%v %v", why, err)
			}
		})
	}
}

func TestDiffersNamesWhatIsNotTheChains(t *testing.T) {
	st, seqs := labChain(t)
	p := params(t)
	vkey, policy := witnessedLab(t, st)
	p.LogKeys, p.WitnessPolicy = []string{vkey}, policy
	res, err := packet.Build(bg, st, p)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "packet")
	if _, err := packet.Write(bg, dir, res, []string{"json"}, nil); err != nil {
		t.Fatal(err)
	}
	obj := func(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }
	for name, tc := range map[string]struct {
		edit func(m map[string]any)
		want string
	}{
		"exceptions": {func(m map[string]any) { obj(m, "exceptions")["rows"] = []any{} }, "its exceptions are not"},
		"approvals":  {func(m map[string]any) { m["human_cleared_changes"] = []any{} }, "its approvals are not"},
		"changes":    {func(m map[string]any) { m["changes"] = m["changes"].([]any)[1:] }, "its changes are not"},
		"degraded":   {func(m map[string]any) { obj(m, "coverage_statement")["degraded_windows"] = []any{} }, "its coverage figures are not"},
		"head":       {func(m map[string]any) { obj(obj(m, "header"), "chain")["head"] = strings.Repeat("0", 64) }, "do not end in the head"},
		"a mirror's": {func(m map[string]any) {
			obj(obj(m, "header"), "chain")["stream"] = map[string]any{"id": "a", "origin": "b"}
		}, "mirrored stream"},
		"no times":        {func(m map[string]any) { obj(m, "header")["from"] = "yesterday" }, "RFC 3339"},
		"no chain":        {func(m map[string]any) { obj(obj(m, "header"), "chain")["count"] = 0 }, "names no chain"},
		"a longer chain":  {func(m map[string]any) { obj(obj(m, "header"), "chain")["count"] = 1 << 40 }, "do not end in the head"},
		"a shorter chain": {func(m map[string]any) { obj(obj(m, "header"), "chain")["count"] = seqs["obs2"] }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			d := copyDir(t, dir)
			editJSON(t, d, "packet.json", tc.edit)
			rewriteManifest(t, d)
			why, err := packet.Differs(bg, st, pack(t, d))
			if err != nil || len(why) == 0 || !strings.Contains(strings.Join(why, "; "), tc.want) {
				t.Errorf("%q %v, want %q", why, err, tc.want)
			}
		})
	}
	t.Run("another record", func(t *testing.T) {
		d := copyDir(t, dir)
		lines := strings.SplitAfter(string(rd(t, d, packet.FileRecords)), "\n")
		v, err := canon.Parse([]byte(lines[3]))
		if err != nil {
			t.Fatal(err)
		}
		r := v.(map[string]any) // a record that is whole, and not the chain's
		r["prev_hash"] = strings.Repeat("0", 64)
		delete(r, "hash")
		raw, err := canon.Canonical(r)
		if err != nil {
			t.Fatal(err)
		}
		r["hash"] = canon.SHA256Hex(raw)
		if raw, err = canon.Canonical(r); err != nil {
			t.Fatal(err)
		}
		lines[3] = string(raw) + "\n"
		wr(t, d, packet.FileRecords, []byte(strings.Join(lines, "")))
		rewriteManifest(t, d)
		if why, err := packet.Differs(bg, st, pack(t, d)); err != nil || !strings.Contains(strings.Join(why, "; "), "is not this chain's") {
			t.Errorf("%v %v", why, err)
		}
	})
}

// The comparison works out the root at the packet's checkpoint while it reads the chain, and holds the packet to it.
func TestDiffersHoldsThePacketToItsCheckpoint(t *testing.T) {
	st, seqs := labChain(t)
	p := params(t)
	bundle := func() *packet.Bundle {
		t.Helper()
		res, err := packet.Build(bg, st, p)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "packet")
		if _, err := packet.Write(bg, dir, res, []string{"json"}, nil); err != nil {
			t.Fatal(err)
		}
		return pack(t, dir)
	}
	same := func(b *packet.Bundle, what string) {
		t.Helper()
		if why, err := packet.Differs(bg, st, b); err != nil || len(why) > 0 {
			t.Errorf("%s: %v %v", what, why, err)
		}
	}
	b := bundle()
	if b.Meta.Checkpoint != nil {
		t.Fatalf("a checkpoint of a chain with none: %+v", b.Meta.Checkpoint)
	}
	same(b, "no checkpoint")

	size := seqs["obs2"] // in the window: some of the carried records come after it
	roots, err := ledger.Roots(bg, st, size)
	if err != nil {
		t.Fatal(err)
	}
	cp := store.LedgerCheckpoint{Origin: "x", Size: size, Root: hex.EncodeToString(roots[0]), Note: []byte("x")}
	if err := st.PutLedgerCheckpoint(bg, cp); err != nil {
		t.Fatal(err)
	}
	b = bundle()
	if c := b.Meta.Checkpoint; c == nil || c.Size != size {
		t.Fatalf("the packet's checkpoint: %+v", c)
	}
	same(b, "a checkpoint of a part of the chain")

	for name, tc := range map[string]struct {
		size int64
		root string
		want string
	}{
		"another root":                   {size, strings.Repeat("ab", 32), "have diverged"},
		"a smaller size":                 {size - 1, cp.Root, "have diverged"},
		"a larger size":                  {size + 1, cp.Root, "have diverged"},
		"larger than the chain":          {b.Meta.ChainCount + 1, cp.Root, "the chain holds"},
		"a size that no checkpoint has":  {-1, cp.Root, "a checkpoint over -1 records"},
		"none of the chain, and no root": {0, cp.Root, "have diverged"},
	} {
		c := *b
		c.Meta.Checkpoint = &packet.CheckpointRef{Origin: cp.Origin, Size: tc.size, Root: tc.root}
		if why, err := packet.Differs(bg, st, &c); err != nil || !strings.Contains(strings.Join(why, "; "), tc.want) {
			t.Errorf("%s: %q %v, want %q", name, why, err, tc.want)
		}
	}
}

type brokenReader struct{}

func (brokenReader) Records(context.Context, int64, int) ([]store.Record, error) {
	return nil, errors.New("down")
}

func TestDiffersSaysNothingOfAPacketWhenTheChainCannotBeRead(t *testing.T) {
	lp := buildLabPacket(t, true)
	if why, err := packet.Differs(bg, brokenReader{}, pack(t, lp.dir)); err == nil || why != nil {
		t.Errorf("%v %v", why, err)
	}
}
