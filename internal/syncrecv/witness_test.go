package syncrecv

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

type witnessKey struct {
	signer note.Signer
	vkey   string
}

func newWitnessKey(t *testing.T, name string) witnessKey {
	t.Helper()
	skey, vkey, err := note.GenerateKey(nil, name)
	if err != nil {
		t.Fatal(err)
	}
	cos, err := f_note.VKeyToCosignatureV1(vkey)
	if err != nil {
		t.Fatal(err)
	}
	s, err := f_note.NewSignerForCosignatureV1(skey)
	if err != nil {
		t.Fatal(err)
	}
	return witnessKey{s, cos}
}

func logNote(t *testing.T, signers ...note.Signer) []byte {
	t.Helper()
	text := f_log.Checkpoint{Origin: "log", Size: 3, Hash: make([]byte, 32)}.Marshal()
	raw, err := note.Sign(&note.Note{Text: string(text)}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func logSigner(t *testing.T) note.Signer {
	t.Helper()
	skey, _, err := note.GenerateKey(nil, "log")
	if err != nil {
		t.Fatal(err)
	}
	s, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// corrupt flips a bit in the signature line of the named signer: the line still names a known key and its hash.
func corrupt(t *testing.T, raw []byte, name string) []byte {
	t.Helper()
	lines := strings.Split(string(raw), "\n")
	for i, l := range lines {
		if rest, ok := strings.CutPrefix(l, "— "+name+" "); ok {
			b, err := base64.StdEncoding.DecodeString(rest)
			if err != nil {
				t.Fatal(err)
			}
			b[len(b)-1] ^= 1
			lines[i] = "— " + name + " " + base64.StdEncoding.EncodeToString(b)
			return []byte(strings.Join(lines, "\n"))
		}
	}
	t.Fatal("no signature by " + name)
	return nil
}

func TestWitnessCheck(t *testing.T) {
	w1, w2, stranger := newWitnessKey(t, "w1"), newWitnessKey(t, "w2"), newWitnessKey(t, "w3")
	log := logSigner(t)
	one, err := ParseWitnessKeys([]byte("# the witnesses\n"+w1.vkey+"\n"+w2.vkey+" # second\n"), 1)
	if err != nil {
		t.Fatal(err)
	}
	two, err := ParseWitnessKeys([]byte(w1.vkey+"\n"+w2.vkey+"\n"), 2)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		w       *Witnesses
		raw     []byte
		ok      bool
		mention string
	}{
		"a valid cosignature":               {one, logNote(t, log, w1.signer), true, ""},
		"two valid, two required":           {two, logNote(t, log, w1.signer, w2.signer), true, ""},
		"one valid, two required":           {two, logNote(t, log, w1.signer), false, "1 configured witness(es); 2 are required"},
		"no cosignature":                    {one, logNote(t, log), false, "no valid cosignature"},
		"a cosignature of an unknown key":   {one, logNote(t, log, stranger.signer), false, "no valid cosignature"},
		"a corrupted cosignature":           {one, corrupt(t, logNote(t, log, w1.signer), "w1"), false, `witness "w1" does not verify`},
		"a corrupted one beside a good one": {one, corrupt(t, logNote(t, log, w1.signer, w2.signer), "w2"), false, `witness "w2" does not verify`},
		"not a note":                        {one, []byte("hello"), false, "not a signed note"},
	} {
		got, err := c.w.Check(c.raw)
		if c.ok != (err == nil) || err != nil && !strings.Contains(err.Error(), c.mention) {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	// A rotation: two keys of one name count as one witness.
	w1b := newWitnessKey(t, "w1")
	rot, err := ParseWitnessKeys([]byte(w1.vkey+"\n"+w1b.vkey+"\n"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := rot.Check(logNote(t, log, w1b.signer)); err != nil || len(got) != 1 {
		t.Errorf("%v %v", got, err)
	}
	if _, err := ParseWitnessKeys([]byte(w1.vkey+"\n"+w1b.vkey+"\n"), 2); err == nil {
		t.Error("two keys of one name are one witness: a minimum of 2 is not met by the list")
	}
}

func TestParseWitnessKeysIsStrict(t *testing.T) {
	w := newWitnessKey(t, "w1")
	_, plain, _ := note.GenerateKey(nil, "plain-ok")
	for name, c := range map[string]struct {
		in  string
		min int
	}{
		"empty":            {"", 1},
		"only a comment":   {"# none\n", 1},
		"garbage":          {"nope", 1},
		"a repeat":         {w.vkey + "\n" + w.vkey, 1},
		"a minimum of 0":   {w.vkey, 0},
		"a minimum over":   {w.vkey, 2},
		"a half line":      {w.vkey + "\n" + w.vkey[:20], 1},
		"trailing garbage": {w.vkey + " extra", 1},
	} {
		if _, err := ParseWitnessKeys([]byte(c.in), c.min); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseWitnessKeys([]byte(plain), 1); err != nil {
		t.Errorf("a plain Ed25519 verifier key is read as the witness's cosignature key: %v", err)
	}
	if _, err := ParseWitnessKeys([]byte(strings.Repeat("x", MaxWitnessKeysBytes+1)), 1); err == nil {
		t.Error("over the size cap")
	}
}

func FuzzParseWitnessKeys(f *testing.F) {
	f.Add([]byte("w1+00000000+AQ=="), 1)
	f.Add([]byte("# c\n\n"), 0)
	f.Fuzz(func(t *testing.T, raw []byte, min int) {
		if w, err := ParseWitnessKeys(raw, min); err == nil {
			_, _ = w.Check(raw)
		}
	})
}

func FuzzWitnessCheck(f *testing.F) {
	k := func() witnessKey {
		skey, vkey, _ := note.GenerateKey(nil, "w")
		cos, _ := f_note.VKeyToCosignatureV1(vkey)
		s, _ := f_note.NewSignerForCosignatureV1(skey)
		return witnessKey{s, cos}
	}()
	w, err := ParseWitnessKeys([]byte(k.vkey), 1)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte("log\n3\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n— w AAAA\n"))
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = w.Check(raw) })
}

func TestWitnessEnv(t *testing.T) {
	w := newWitnessKey(t, "w1")
	dir := t.TempDir()
	file := filepath.Join(dir, "keys")
	if err := os.WriteFile(file, []byte(w.vkey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	on := map[string]string{"CLEARANCE_SYNC_RECEIVE": "true"}
	c, err := FromEnv(env(on))
	if err != nil || c.Witnesses != nil {
		t.Fatalf("no keys configured is no check: %+v %v", c, err)
	}
	c, err = FromEnv(env(map[string]string{"CLEARANCE_SYNC_RECEIVE": "true", "CLEARANCE_SYNC_WITNESS_KEYS_FILE": file}))
	if err != nil || c.Witnesses == nil || c.Witnesses.Min() != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	for name, m := range map[string]map[string]string{
		"a missing file":           {"CLEARANCE_SYNC_WITNESS_KEYS_FILE": filepath.Join(dir, "none")},
		"a min with no keys":       {"CLEARANCE_SYNC_WITNESS_MIN": "1"},
		"a min over the witnesses": {"CLEARANCE_SYNC_WITNESS_KEYS_FILE": file, "CLEARANCE_SYNC_WITNESS_MIN": "2"},
		"a min that is not":        {"CLEARANCE_SYNC_WITNESS_KEYS_FILE": file, "CLEARANCE_SYNC_WITNESS_MIN": "two"},
	} {
		m["CLEARANCE_SYNC_RECEIVE"] = "true"
		if _, err := FromEnv(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, []byte("garbage\n"), 0o600)
	if _, err := FromEnv(env(map[string]string{"CLEARANCE_SYNC_RECEIVE": "true", "CLEARANCE_SYNC_WITNESS_KEYS_FILE": bad})); err == nil {
		t.Error("a file of garbage")
	}
}

// A note that repeats a configured witness's signature (same name, same key hash) is judged on every copy, in either order:
// note.Open stops at the first copy that verifies, so this is the receiver's own check.
func TestWitnessCheckJudgesRepeatedSignatures(t *testing.T) {
	w1 := newWitnessKey(t, "w1")
	log := logSigner(t)
	w, err := ParseWitnessKeys([]byte(w1.vkey), 1)
	if err != nil {
		t.Fatal(err)
	}
	good := logNote(t, log, w1.signer)
	bad := corrupt(t, good, "w1")
	line := func(raw []byte) string {
		for _, l := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(l, "\u2014 w1 ") {
				return l
			}
		}
		t.Fatal("no w1 line")
		return ""
	}
	withSigs := func(base []byte, lines ...string) []byte {
		head, _, _ := strings.Cut(string(base), "\n\n")
		return []byte(head + "\n\n" + strings.Join(lines, "\n") + "\n")
	}
	g, b := line(good), line(bad)
	if g == b {
		t.Fatal("the corruption changed nothing")
	}
	if got, err := w.Check(withSigs(good, g, g)); err != nil || len(got) != 1 {
		t.Errorf("a valid repeat is one witness: %v %v", got, err)
	}
	for name, lines := range map[string][]string{"valid then corrupted": {g, b}, "corrupted then valid": {b, g}} {
		if got, err := w.Check(withSigs(good, lines...)); err == nil {
			t.Errorf("%s: accepted %v", name, got)
		}
	}
}

// A key whose written hash is not the hash of its name and key bytes is refused, not silently repaired.
func TestParseWitnessKeysChecksTheHash(t *testing.T) {
	w := newWitnessKey(t, "w1")
	name, rest, _ := strings.Cut(w.vkey, "+")
	hash, key, _ := strings.Cut(rest, "+")
	for label, k := range map[string]string{
		"a non-hex hash":    name + "+zzzzzzzz+" + key,
		"another hash":      name + "+00000000+" + key,
		"a hash off by one": name + "+" + strings.Replace(hash, hash[:1], map[bool]string{true: "1", false: "0"}[hash[0] == '0'], 1) + "+" + key,
	} {
		if _, err := ParseWitnessKeys([]byte(k), 1); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
	if _, err := ParseWitnessKeys([]byte(w.vkey), 1); err != nil {
		t.Errorf("the real key: %v", err)
	}
}
