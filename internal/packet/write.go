package packet

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/token"
)

// Formats of a written packet.
const (
	FormatJSON = "json"
	FormatCSV  = "csv"
	FormatPDF  = "pdf"
)

// Manifest lists every file of a written packet with its SHA-256.
type Manifest struct {
	Schema string            `json:"schema"`
	Files  map[string]string `json:"files"`
}

const fileManifest = "MANIFEST.json"

// Write puts the packet in dir (which must not exist or be empty): packet.json (canonical), csv/*.csv, packet.pdf,
// evidence/records.jsonl, evidence/proofs.json, ledger/*, attestations/*, oscal/component-definition.json (and its
// .dsse.json when signer is not nil), and MANIFEST.json. formats limits the three presentations (nil is all); the
// evidence an offline verifier needs is always written, because a packet without it cannot be checked. A mirrored
// stream's packet has packet.json whatever formats says.
//
// The files are written as they are made, into a hidden directory (stagePrefix) that is renamed to dir at the end, so
// dir is a whole packet or is not there; a dir that exists and is empty gets the files moved into it, MANIFEST.json
// last, since it may be a mount. Nothing is left when Write fails or ctx ends. A killed job leaves the hidden directory.
func Write(ctx context.Context, dir string, res *Result, formats []string, signer token.Signer) (Manifest, error) {
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return Manifest{}, notEmpty(dir, ents)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Manifest{}, err
	}
	want := map[string]bool{FormatJSON: true, FormatCSV: true, FormatPDF: true}
	if len(formats) > 0 {
		want = map[string]bool{}
		for _, f := range formats {
			if f != FormatJSON && f != FormatCSV && f != FormatPDF {
				return Manifest{}, fmt.Errorf("packet: format is json, csv or pdf, not %q", f)
			}
			want[f] = true
		}
	}
	pk := res.Packet
	// A mirrored stream's packet always has packet.json: it is where the verifier reads that the records are another
	// install's.
	if pk.Header.Chain.Stream != nil {
		want[FormatJSON] = true
	}
	oscal, err := OSCAL(res.Mappings)
	if err != nil {
		return Manifest{}, err
	}
	var signed []byte
	if signer != nil {
		env, err := SignOSCAL(ctx, oscal, signer)
		if err != nil {
			return Manifest{}, err
		}
		if signed, err = json.Marshal(env); err != nil {
			return Manifest{}, err
		}
		pk.Verification.OSCAL = FileOSCAL + " (signed: oscal/component-definition.dsse.json, key " + signer.KeyID() + ")"
	} else {
		pk.Verification.OSCAL = FileOSCAL + " (unsigned: no signing key was given to the job)"
	}
	// Nothing was created up to here.
	s, err := newStage(ctx, dir)
	if err != nil {
		return Manifest{}, errors.Join(err, s.undo())
	}
	if err := s.packet(res, want, oscal, signed); err != nil {
		return Manifest{}, errors.Join(err, s.undo())
	}
	if err := s.finish(); err != nil {
		return Manifest{}, errors.Join(err, s.undo())
	}
	return s.m, nil
}

// notEmpty refuses dir, and says what to do when all that is in it is what a killed job left.
func notEmpty(dir string, ents []os.DirEntry) error {
	names := make([]string, len(ents))
	for i, e := range ents {
		if !strings.HasPrefix(e.Name(), stagePrefix) {
			return fmt.Errorf("packet: %s is not empty", dir)
		}
		names[i] = filepath.Join(dir, e.Name())
	}
	return fmt.Errorf("packet: %s is not empty: it holds only %s, which an earlier job left when it was killed, or which another job is writing now. "+
		"Delete it if no other job is running", dir, strings.Join(names, ", "))
}

// packet writes every file but the manifest.
func (s *stage) packet(res *Result, want map[string]bool, oscal, signed []byte) error {
	pk := res.Packet
	if err := s.bytes(FileOSCAL, oscal); err != nil {
		return err
	}
	if signed != nil {
		if err := s.bytes(FileOSCAL[:len(FileOSCAL)-len(".json")]+".dsse.json", signed); err != nil {
			return err
		}
	}
	if err := s.file(FileRecords, res.writeRecords); err != nil {
		return err
	}
	if pk.Verification.Ledger.ProofsCarried > 0 {
		if err := s.file(FileProofs, func(w io.Writer) error { return s.proofs(w, res) }); err != nil {
			return err
		}
	}
	for _, f := range []struct {
		name string
		b    []byte
	}{{FileCheckpoint, res.Checkpoint}, {FileLogKeys, res.LogKeys}, {FilePolicy, res.WitnessPolicy}} {
		if len(f.b) > 0 {
			if err := s.bytes(f.name, f.b); err != nil {
				return err
			}
		}
	}
	if err := res.EachBundle(func(change string, raw []byte) error {
		return s.bytes(DirAttestations+"/"+change+".json", raw)
	}); err != nil {
		return err
	}
	if want[FormatJSON] {
		if err := s.file("packet.json", func(w io.Writer) error { return s.json(w, "packet.json", pk) }); err != nil {
			return err
		}
	}
	if want[FormatCSV] {
		cs, err := CSVs(pk)
		if err != nil {
			return err
		}
		for _, n := range sortedKeys(cs) {
			if err := s.bytes("csv/"+n, cs[n]); err != nil {
				return err
			}
			delete(cs, n)
		}
	}
	if want[FormatPDF] {
		b := PDF(pk)
		probe(s.ctx, "held packet.pdf")
		if err := s.bytes("packet.pdf", b); err != nil {
			return err
		}
	}
	return nil
}

// json writes v's canonical JSON and a newline, the file name. The packet's JSON text is held whole, its parsed form is not.
func (s *stage) json(w io.Writer, name string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	probe(s.ctx, "held "+name)
	if err := canon.Recode(w, raw); err != nil {
		return err
	}
	_, err = io.WriteString(w, "\n")
	return err
}

// proofs writes proofs.json, each proof as it is made. The bytes are the canonical JSON of the document, so the keys
// are in their sorted order: origin, proofs, root, schema, tree_size.
func (s *stage) proofs(w io.Writer, res *Result) error {
	l := res.Packet.Verification.Ledger
	origin, err := canon.Canonical(l.Origin)
	if err != nil {
		return err
	}
	root, err := canon.Canonical(l.Root)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, `{"origin":%s,"proofs":[`, origin); err != nil {
		return err
	}
	n := 0
	if err := res.EachProof(func(pe ProofEntry) error {
		if n > 0 {
			if _, err := io.WriteString(w, ","); err != nil {
				return err
			}
		}
		if n++; n%1000 == 0 {
			probe(s.ctx, "proofs")
		}
		raw, err := canonJSON(pe)
		if err != nil {
			return err
		}
		_, err = w.Write(raw)
		return err
	}); err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, `],"root":%s,"schema":"clearance.packet-proofs/v1","tree_size":%d}`, root, l.Size)
	return err
}

// stagePrefix starts the name of the directory a packet is written in before it is whole.
const stagePrefix = ".clearance-packet-"

// stage is a packet directory in the making.
type stage struct {
	ctx  context.Context
	out  string // where the packet goes
	into bool   // out exists: the files are moved into it
	dir  string // the hidden directory, "" once it is out
	m    Manifest
	made []string // what to remove from outside dir on a failure, in the order it was made
}

// newStage makes the hidden directory: beside out, on the same file system, or in out when that exists. The stage is
// good for undo after an error too.
func newStage(ctx context.Context, out string) (*stage, error) {
	s := &stage{ctx: ctx, out: filepath.Clean(out), m: Manifest{Schema: "clearance.packet-manifest/v1", Files: map[string]string{}}}
	in := s.out
	if _, err := os.Stat(s.out); err == nil {
		s.into = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return s, err
	} else {
		in = filepath.Dir(s.out)
		var missing []string
		for d := in; ; d = filepath.Dir(d) {
			if _, err := os.Stat(d); !errors.Is(err, os.ErrNotExist) || d == filepath.Dir(d) {
				break
			}
			missing = append(missing, d)
		}
		slices.Reverse(missing)
		s.made = missing
		if err := os.MkdirAll(in, 0o755); err != nil {
			return s, err
		}
	}
	d, err := os.MkdirTemp(in, stagePrefix+"*") // mode 0700 until it is whole
	if err != nil {
		return s, err
	}
	s.dir = d
	return s, nil
}

// file writes one file of the packet and enters it in the manifest.
func (s *stage) file(name string, write func(io.Writer) error) error {
	h := sha256.New()
	if err := s.create(name, h, write); err != nil {
		return err
	}
	s.m.Files[name] = hex.EncodeToString(h.Sum(nil))
	return nil
}

func (s *stage) bytes(name string, b []byte) error {
	return s.file(name, func(w io.Writer) error { _, err := w.Write(b); return err })
}

func (s *stage) create(name string, also io.Writer, write func(io.Writer) error) (err error) {
	probe(s.ctx, "begin "+name)
	p := filepath.Join(s.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	w := bufio.NewWriterSize(endable{s.ctx, io.MultiWriter(f, also)}, 64<<10)
	if err := write(w); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	probe(s.ctx, "end "+name)
	return nil
}

// endable is a writer that fails once ctx ends.
type endable struct {
	ctx context.Context
	w   io.Writer
}

func (e endable) Write(b []byte) (int, error) {
	if err := e.ctx.Err(); err != nil {
		return 0, fmt.Errorf("packet: writing: %w", err)
	}
	return e.w.Write(b)
}

// finish writes the manifest and puts the packet where it goes.
func (s *stage) finish() error {
	probe(s.ctx, "staged")
	if err := s.create(fileManifest, io.Discard, func(w io.Writer) error { return s.json(w, fileManifest, s.m) }); err != nil {
		return err
	}
	if err := s.ctx.Err(); err != nil { // the last moment at which an ended job leaves nothing
		return fmt.Errorf("packet: writing: %w", err)
	}
	if !s.into {
		// The packet's directory gets the mode a directory made here gets, as the ones inside it did.
		st, err := os.Stat(filepath.Join(s.dir, filepath.Dir(filepath.FromSlash(FileRecords))))
		if err != nil {
			return err
		}
		if err := os.Chmod(s.dir, st.Mode().Perm()); err != nil {
			return err
		}
		if err := os.Rename(s.dir, s.out); err != nil {
			return err
		}
		s.dir = ""
		return nil
	}
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		if e.Name() != fileManifest {
			names = append(names, e.Name())
		}
	}
	for _, n := range append(names, fileManifest) {
		to := filepath.Join(s.out, n)
		if _, err := os.Lstat(to); err == nil {
			return fmt.Errorf("packet: %s is not empty", s.out) // someone else's, since Write looked
		}
		if err := os.Rename(filepath.Join(s.dir, n), to); err != nil {
			return err
		}
		s.made = append(s.made, to)
	}
	if err := os.Remove(s.dir); err != nil {
		return err
	}
	s.dir = ""
	return nil
}

// undo removes everything the stage made.
func (s *stage) undo() error {
	var errs []error
	if s.dir != "" {
		errs = append(errs, os.RemoveAll(s.dir))
	}
	for _, p := range slices.Backward(s.made) {
		if s.into {
			errs = append(errs, os.RemoveAll(p))
			continue
		}
		_ = os.Remove(p) // a directory above the packet: it stays when something else is in it, or it was never made
	}
	return errors.Join(errs...)
}
