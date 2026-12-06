package syncrecv

import (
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
	n, err := note.Open(raw, note.VerifierList(w.verifiers...))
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
	var got []string
	for _, s := range n.Sigs {
		if !slices.Contains(got, s.Name) {
			got = append(got, s.Name)
		}
	}
	slices.Sort(got)
	if len(got) < w.min {
		return got, fmt.Errorf("the checkpoint carries valid cosignatures of %d configured witness(es); %d are required", len(got), w.min)
	}
	return got, nil
}
