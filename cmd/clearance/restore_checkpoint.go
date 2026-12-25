package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/jackc/pgx/v5/pgconn"
	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/verify"
	"github.com/jfillman/clearance/pkg/syncverify"
)

// `clearance restore verify --checkpoint <file>`: a checkpoint of the same log that is newer than the one in the
// restored database. A backup taken after the last records and before their checkpoint was stored holds the records
// and not the checkpoint, and a witness answers with a size only; the file supplies the root at that size.
//
// The file is untrusted. It is used only when it names this log, verifies under a log key, is cosigned as the witness
// policy asks and is not smaller than the stored checkpoint. Anything else is a refusal: it says something about the
// file and nothing about the chain, so it is never recorded. Once the file is accepted, a chain that does not hold
// what it covers is a finding about the chain.

const (
	// maxCheckpointFile bounds the checkpoint file: the largest note a receiver of mirrored streams stores.
	maxCheckpointFile = syncverify.CeilingMaxNoteBytes
	// maxLogKeysFile bounds the --log-keys file: store.LedgerKeyMax keys, each with a name of store.LedgerOriginMax
	// bytes, fit.
	maxLogKeysFile = 1 << 20
)

// checkpointHint says, in a failure that a newer checkpoint can settle, that the option exists and where such a file
// is.
const checkpointHint = "if you have a newer checkpoint of this log, pass it with --checkpoint <file>: it is ledger/checkpoint.txt in an evidence packet made after " +
	"that checkpoint was stored, and in a packet made with --stream on a core that mirrors this log"

// checkpointRefusal is why the checkpoint file (or the log keys to check it with) cannot be used.
type checkpointRefusal struct{ why string }

func (r checkpointRefusal) Error() string { return r.why }

func refuseCheckpoint(format string, a ...any) error {
	return checkpointRefusal{fmt.Sprintf(format, a...)}
}

// newerCheckpoint is an accepted checkpoint file, and the tree over the chain's first size records.
type newerCheckpoint struct {
	origin string
	size   uint64 // as the note says it: a size past int64 is past any chain
	root   []byte
	note   []byte

	tree    *syncverify.Accumulator
	treeErr error
}

// askedCheckpoint is the checkpoint the witnesses are asked about, and how the messages name it.
type askedCheckpoint struct {
	size   uint64
	seq    int64 // where a fork at this checkpoint is recorded
	note   []byte
	name   string
	fork   string
	behind string
}

// loadNewerCheckpoint reads the checkpoint file and what the database holds to check it with. A refusal is an error of
// type checkpointRefusal; any other error is the database's.
func loadNewerCheckpoint(ctx context.Context, r *pg.Reader, path, logKeysPath string, policy []byte) (*newerCheckpoint, error) {
	raw, err := readBounded(path, maxCheckpointFile)
	if err != nil {
		return nil, refuseCheckpoint("the checkpoint file cannot be read: %v", err)
	}
	var given []note.Verifier
	if logKeysPath != "" {
		b, err := readBounded(logKeysPath, maxLogKeysFile)
		if err != nil {
			return nil, refuseCheckpoint("the --log-keys file cannot be read: %v", err)
		}
		if given, err = verify.ParseVKeys(b); err != nil {
			return nil, refuseCheckpoint("the --log-keys file: %v", err)
		}
		if len(given) == 0 {
			return nil, refuseCheckpoint("the --log-keys file holds no key")
		}
	}
	var held *store.LedgerCheckpoint
	switch h, err := r.LedgerCheckpoint(ctx); {
	case err == nil:
		held = &h
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	rows, err := r.LedgerKeys(ctx)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "42P01" { // no such table: a backup from before the core minted log keys
		rows, err = nil, nil
	}
	if err != nil {
		return nil, err
	}
	return acceptCheckpoint(raw, given, rows, held, policy)
}

// acceptCheckpoint is the rules a checkpoint file must pass. given are the keys of --log-keys, which are used alone
// when there are any; rows are the log keys the database holds; held is the stored checkpoint, nil when there is none.
func acceptCheckpoint(raw []byte, given []note.Verifier, rows []store.LedgerKey, held *store.LedgerCheckpoint, policy []byte) (*newerCheckpoint, error) {
	// What the file says, not yet verified: only to name in a refusal the log it is of. note.Open below verifies the
	// same bytes, and a signed note's text is a prefix of them.
	var said f_log.Checkpoint
	if _, err := said.Unmarshal(raw); err != nil {
		return nil, refuseCheckpoint("the checkpoint file is not a checkpoint: %s", clip(err.Error()))
	}
	// This log's name: the stored checkpoint's, or the name of the log key in use when the database holds one.
	var names []string
	if held != nil && held.Origin != "" {
		names = append(names, held.Origin)
	}
	for _, k := range rows {
		if k.NotAfter == nil && (len(names) == 0 || names[0] != k.Origin) {
			names = append(names, k.Origin)
		}
	}
	if len(names) > 0 && said.Origin != names[0] && said.Origin != names[len(names)-1] {
		return nil, refuseCheckpoint("the checkpoint file is of another log: it names %q, this database's log is %q", clip(said.Origin), names[len(names)-1])
	}
	keys := given
	if len(keys) == 0 {
		for _, k := range rows {
			if k.Origin != said.Origin {
				continue
			}
			v, err := f_note.NewVerifier(ledger.VKey(k.Origin, ed25519.PublicKey(k.PublicKey)))
			if err != nil {
				return nil, fmt.Errorf("the database's log key %s is not a signed-note verifier key: %w", k.KeyID, err)
			}
			keys = append(keys, v)
		}
		if len(keys) == 0 {
			return nil, refuseCheckpoint("the database holds no public key of the log %q (it never does with key source file), so the checkpoint file cannot be verified: "+
				"pass the log's public keys with --log-keys <file>", clip(said.Origin))
		}
	}
	if n := keys[0].Name(); n != said.Origin {
		return nil, refuseCheckpoint("the checkpoint file and the --log-keys file are of different logs: %q and %q", clip(said.Origin), n)
	}
	cp, err := ledger.ParseCheckpointNote(raw, keys, policy)
	if err != nil {
		return nil, refuseCheckpoint("the checkpoint file does not verify under the log's keys and the witness policy: %s", clip(err.Error()))
	}
	switch {
	case !cp.Witnessed:
		return nil, refuseCheckpoint("the checkpoint file is not cosigned as the witness policy asks")
	case len(cp.Root) != 32:
		return nil, refuseCheckpoint("the checkpoint file's root is %d bytes, not 32", len(cp.Root))
	case said.Size == 0:
		return nil, refuseCheckpoint("the checkpoint file covers no record, so it proves nothing about the chain")
	case held != nil && held.Size > 0 && said.Size < uint64(held.Size):
		return nil, refuseCheckpoint("the checkpoint file is older than the database's own checkpoint: it covers %d records, the stored one %d", said.Size, held.Size)
	}
	tree, err := syncverify.NewAccumulator(syncverify.Frontier{})
	if err != nil {
		return nil, err
	}
	return &newerCheckpoint{origin: cp.Origin, size: said.Size, root: cp.Root, note: raw, tree: tree}, nil
}

// add takes the next record of the chain as pg.Reader.Verify goes by it. The hash Verify gives is the one it has just
// computed from the record's content, so the tree stands on the records and not on what the database says their hashes
// are.
func (n *newerCheckpoint) add(seq int64, hash string) {
	if n.treeErr == nil && uint64(seq) < n.size {
		n.treeErr = n.tree.Add(hash)
	}
}

// against holds the chain of count verified records to the checkpoint: nil when the chain holds what the checkpoint
// covers.
func (n *newerCheckpoint) against(count int64) (*restoreFinding, error) {
	if n.treeErr != nil {
		return nil, n.treeErr
	}
	if n.size > uint64(count) {
		return &restoreFinding{seq: count, reason: fmt.Sprintf(
			"restore verify: the restored chain holds %d records and a newer witnessed checkpoint of its log covers %d: records %d to %d are missing", count, n.size, count, n.size-1)}, nil
	}
	if got := n.tree.Count(); uint64(got) != n.size {
		return nil, fmt.Errorf("the tree over the chain holds %d records, not the checkpoint's %d", got, n.size)
	}
	root, err := n.tree.Root()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(root, n.root) {
		return &restoreFinding{seq: int64(n.size) - 1, reason: fmt.Sprintf(
			"restore verify: the restored chain's first %d records hash to %s, a newer witnessed checkpoint of its log says %s: a record below %d was changed",
			n.size, hex.EncodeToString(root), hex.EncodeToString(n.root), n.size)}, nil
	}
	return nil, nil
}

// asked is the checkpoint as the witnesses are asked about it.
func (n *newerCheckpoint) asked(count int64) askedCheckpoint {
	seq := count // past the chain's end: the first record it lacks
	if n.size <= uint64(count) {
		seq = int64(n.size) - 1
	}
	return askedCheckpoint{size: n.size, seq: seq, note: n.note, name: "the checkpoint file", fork: "the checkpoint file",
		behind: "holds an older checkpoint than the file: it did not cosign the file's, or its state was lost or restored from an older copy"}
}

// readBounded reads a file of at most limit bytes; a larger one is an error, never a cut-off read.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is over %d bytes", path, limit)
	}
	return b, nil
}

// clip keeps text that may come from the file short in a message.
func clip(s string) string {
	const most = 200
	if len(s) <= most {
		return s
	}
	return s[:most] + "..."
}
