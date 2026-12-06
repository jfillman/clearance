package syncrecv

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

// Witness limits: the keys file is operator-written, but never unbounded.
const (
	MaxWitnessKeysBytes = 64 << 10
	MaxWitnessKeys      = 64
)

// Witnesses are the witness keys a receiver is configured with (docs/sync.md, Witness cosignatures): the cosignature
// verifier keys (C2SP tlog-cosignature/v1, the form `clearance ledger keygen --witness` prints) and how many distinct
// witnesses must have cosigned a checkpoint for it to be accepted. A nil *Witnesses is "none configured": nothing is checked.
type Witnesses struct {
	verifiers []note.Verifier
	min       int
}

// ParseWitnessKeys reads one cosignature verifier key per line ('#' starts a comment) and the minimum number of distinct
// witness names that must have a valid cosignature on a note. Several keys with one name are one witness in a key
// rotation. Anything malformed, a list with no key, a duplicate key or a minimum above the distinct names is an error.
func ParseWitnessKeys(raw []byte, min int) (*Witnesses, error) {
	if len(raw) > MaxWitnessKeysBytes {
		return nil, fmt.Errorf("the witness keys are over %d bytes", MaxWitnessKeysBytes)
	}
	w := &Witnesses{min: min}
	names := map[string]bool{}
	seen := map[string]bool{}
	for i, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if !hashMatches(line) {
			return nil, fmt.Errorf("line %d: the key's hash is not the hash of its name and key", i+1)
		}
		v, err := f_note.NewVerifierForCosignatureV1(line)
		if err != nil {
			return nil, fmt.Errorf("line %d is not a cosignature verifier key", i+1)
		}
		id := fmt.Sprintf("%s+%08x", v.Name(), v.KeyHash())
		if seen[id] {
			return nil, fmt.Errorf("line %d repeats a key", i+1)
		}
		seen[id] = true
		names[v.Name()] = true
		w.verifiers = append(w.verifiers, v)
		if len(w.verifiers) > MaxWitnessKeys {
			return nil, fmt.Errorf("more than %d witness keys", MaxWitnessKeys)
		}
	}
	if len(w.verifiers) == 0 {
		return nil, errors.New("the witness keys list no key")
	}
	if min < 1 || min > len(names) {
		return nil, fmt.Errorf("the minimum is 1 to %d (the distinct witnesses listed), got %d", len(names), min)
	}
	return w, nil
}

// hashMatches says whether a verifier key's encoded hash (8 hex digits) is the signed-note hash of its name and its
// algorithm-tagged key bytes: SHA-256 of name, a newline and the key bytes, first four bytes. The library that builds the
// verifier recomputes the hash and ignores the one written, so a key with a wrong or non-hex hash would be accepted.
func hashMatches(vkey string) bool {
	name, rest, ok := strings.Cut(vkey, "+")
	hash, key64, ok2 := strings.Cut(rest, "+")
	if !ok || !ok2 || len(hash) != 8 {
		return false
	}
	want, err := hex.DecodeString(hash)
	if err != nil {
		return false
	}
	key, err := base64.StdEncoding.DecodeString(key64)
	if err != nil {
		return false
	}
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte("\n"))
	h.Write(key)
	return bytes.Equal(h.Sum(nil)[:4], want)
}

// LoadWitnessKeys reads a keys file (ParseWitnessKeys).
func LoadWitnessKeys(file string, min int) (*Witnesses, error) {
	fi, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	if fi.Size() > MaxWitnessKeysBytes {
		return nil, fmt.Errorf("the witness keys are over %d bytes", MaxWitnessKeysBytes)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return ParseWitnessKeys(raw, min)
}

// Min is the number of distinct witnesses that must have cosigned.
func (w *Witnesses) Min() int { return w.min }

// Names are the distinct witness names, sorted.
func (w *Witnesses) Names() []string {
	var out []string
	for _, v := range w.verifiers {
		if !slices.Contains(out, v.Name()) {
			out = append(out, v.Name())
		}
	}
	slices.Sort(out)
	return out
}

// Check verifies the witness cosignatures on a signed checkpoint note. It fails closed: a cosignature that names a
// configured witness (its name and key hash) and does not verify is an error whatever else the note carries, and so is a note
// with fewer than Min distinct configured witnesses' valid cosignatures. Signatures by other names are ignored here (the
// log's own signature is checked elsewhere). The error names witnesses and counts, never any part of the note.
func (w *Witnesses) Check(raw []byte) ([]string, error) {
	_, err := note.Open(raw, note.VerifierList(w.verifiers...))
	if err != nil {
		var bad *note.InvalidSignatureError
		var none *note.UnverifiedNoteError
		switch {
		case errors.As(err, &bad):
			return nil, fmt.Errorf("the cosignature of witness %q does not verify", bad.Name)
		case errors.As(err, &none):
			return nil, fmt.Errorf("the checkpoint carries no valid cosignature of the %d configured witness(es); %d are required", len(w.Names()), w.min)
		}
		return nil, errors.New("the checkpoint is not a signed note")
	}
	// note.Open skips a second signature with the same name and key hash once one verified, so a note with a valid and a
	// corrupted signature of one witness could pass in one order and fail in the other. Every signature that names a
	// configured witness and key hash is verified here, and any that fails refuses the note, in either order.
	text, sigs, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok {
		return nil, errors.New("the checkpoint is not a signed note")
	}
	msg := raw[:len(text)+1]
	var got []string
	for _, line := range strings.Split(string(sigs), "\n") {
		rest, isSig := strings.CutPrefix(line, "\u2014 ")
		if !isSig {
			continue
		}
		name, b64, _ := strings.Cut(rest, " ")
		sig, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(sig) < 4 {
			continue // not a signature any verifier could match; note.Open judged the note's form
		}
		hash := binary.BigEndian.Uint32(sig)
		for _, v := range w.verifiers {
			if v.Name() != name || v.KeyHash() != hash {
				continue
			}
			if !v.Verify(msg, sig[4:]) {
				return nil, fmt.Errorf("the cosignature of witness %q does not verify", name)
			}
			if !slices.Contains(got, name) {
				got = append(got, name)
			}
		}
	}
	slices.Sort(got)
	if len(got) < w.min {
		return got, fmt.Errorf("the checkpoint carries valid cosignatures of %d configured witness(es); %d are required", len(got), w.min)
	}
	return got, nil
}
