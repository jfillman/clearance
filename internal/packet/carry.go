package packet

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"slices"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
)

// Files of the packet an offline verifier reads (relative to the packet directory).
const (
	FileRecords     = "evidence/records.jsonl"
	FileProofs      = "evidence/proofs.json"
	FileCheckpoint  = "ledger/checkpoint.txt"
	FileLogKeys     = "ledger/log-keys.txt"
	FilePolicy      = "ledger/witness-policy.txt"
	DirAttestations = "attestations"
	FileOSCAL       = "oscal/component-definition.json"
)

// carry picks the records the packet carries in full: every record from the first to the last in the window (so the
// chain's prev_hash links between them can be rechecked), and, beside them, the records outside that range the
// packet's statements read (chain says which, and how each is kept), so a verifier can rebuild the coverage statement
// from the file alone.
func (b *builder) carry(res *Result) error {
	c := b.c
	seqs := make([]int64, 0, len(c.extra))
	for s := range c.extra {
		if c.lo < 0 || s < c.lo || s > c.hi {
			seqs = append(seqs, s)
		}
	}
	slices.Sort(seqs)
	after := 0
	if c.lo >= 0 {
		after, _ = slices.BinarySearch(seqs, c.lo)
	}
	one := func(s int64) error {
		if at, ok := c.kept[s]; ok {
			res.parts = append(res.parts, part{s, 1, c.aside, at})
			return nil
		}
		if c.lo < 0 || s < c.lo {
			return fmt.Errorf("packet: record %d was not kept", s)
		}
		res.parts = append(res.parts, part{s, 1, c.lines, c.span(s)})
		return nil
	}
	for i, s := range seqs {
		if c.lo >= 0 && i == after {
			break
		}
		if err := one(s); err != nil {
			return err
		}
	}
	if c.lo >= 0 {
		last := c.span(c.hi)
		res.parts = append(res.parts, part{c.lo, c.hi - c.lo + 1, c.lines, span{0, last.off + last.n}})
		for _, s := range seqs[after:] {
			if err := one(s); err != nil {
				return err
			}
		}
	}
	for _, p := range res.parts {
		res.Packet.Header.Chain.Carried += int(p.count)
	}
	return nil
}

// covered is how many records of the part the checkpoint covers: the first ones.
func (ls *ledgerState) covered(p part) int64 {
	if ls.cp == nil {
		return 0
	}
	return min(max(ls.cp.Size-p.first, 0), p.count)
}

// EachRecord gives the stored records the packet carries, in seq order, each in its canonical form: the bytes that were
// hashed, plus "hash" (no assurance). raw is good until fn returns.
func (res *Result) EachRecord(fn func(raw []byte) error) error {
	for _, p := range res.parts {
		sec, err := p.f.section(p.at)
		if err != nil {
			return err
		}
		br := bufio.NewReaderSize(sec, 64<<10)
		for range p.count {
			raw, err := br.ReadBytes('\n')
			if err != nil {
				return fmt.Errorf("packet: reading a temporary file: %w", err)
			}
			if err := fn(raw[:len(raw)-1]); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeRecords writes records.jsonl: one canonical record a line, hash included.
func (res *Result) writeRecords(w io.Writer) error {
	for _, p := range res.parts {
		sec, err := p.f.section(p.at)
		if err != nil {
			return err
		}
		if n, err := io.Copy(w, sec); err != nil {
			return err
		} else if n != p.at.n {
			return fmt.Errorf("packet: reading a temporary file: %w", io.ErrUnexpectedEOF)
		}
	}
	return nil
}

// proof makes the inclusion proof of a record the checkpoint covers, and checks it.
func (res *Result) proof(seq int64, root []byte) (path [][]byte, err error) {
	size := res.ls.cp.Size
	if path, err = res.ls.tree.Prove(seq, size); err == nil {
		err = ledger.VerifyInclusion(seq, size, res.c.hash(seq), path, root)
	}
	if err != nil {
		// The packet is not issued with a proof that does not verify.
		return nil, fmt.Errorf("packet: an inclusion proof does not verify: record %d: %w", seq, err)
	}
	return path, nil
}

// EachProof gives one inclusion proof for each carried record under the checkpoint, in seq order. Each is made, and
// checked, as it is given: together they are larger than the records' hashes and the tree.
func (res *Result) EachProof(fn func(ProofEntry) error) error {
	if res.ls.cp == nil {
		return nil
	}
	root := rootBytes(res.ls.cp.Root)
	for _, p := range res.parts {
		for seq := p.first; seq < p.first+res.ls.covered(p); seq++ {
			path, err := res.proof(seq, root)
			if err != nil {
				return err
			}
			pe := ProofEntry{Seq: seq, Hash: hex.EncodeToString(res.c.hash(seq)), LeafHash: hex.EncodeToString(res.ls.tree.LeafHash(seq)), TreeSize: res.ls.cp.Size}
			for _, h := range path {
				pe.Path = append(pe.Path, hex.EncodeToString(h))
			}
			if err := fn(pe); err != nil {
				return err
			}
		}
	}
	return nil
}

// EachBundle gives the Sigstore bundles of the changes' attestations.
func (res *Result) EachBundle(fn func(change string, raw []byte) error) error {
	for _, b := range res.bundles {
		raw, err := res.c.aside.line(b.at)
		if err != nil {
			return err
		}
		if err := fn(b.change, raw); err != nil {
			return err
		}
	}
	return nil
}

// verification fills the Verification section and the proofs, bundles and ledger files that back it.
func (b *builder) verification(ctx context.Context, pk *Packet, res *Result) error {
	v := Verification{Records: FileRecords, Ledger: b.ls.Ledger}
	v.Chain = fmt.Sprintf("The job read and verified the chain from genesis: %d records, head %s. Every stored record is carried in %s as it was hashed, so its hash can be recomputed.",
		b.c.head.Count, b.c.head.Head, FileRecords)
	if b.stream != nil {
		v.Chain = b.streamChainWords()
	}
	l := &v.Ledger
	carried := pk.Header.Chain.Carried
	for _, p := range res.parts {
		l.Checkpointed += int(b.ls.covered(p))
	}
	l.NotCheckpointed = carried - l.Checkpointed
	if b.ls.cp != nil {
		res.Checkpoint = b.ls.raw
		l.CheckpointFile = FileCheckpoint
		if b.ls.logKeys != "" {
			res.LogKeys, l.LogKeysFile = []byte(b.ls.logKeys), FileLogKeys
		}
		if b.ls.policy != "" {
			res.WitnessPolicy, l.WitnessPolicyFile = []byte(b.ls.policy), FilePolicy
		}
		// Every proof is made and checked here, so a bad one makes no packet, and made again when it is written. A build that is
		// compared with a packet is never written, and has no tree to make them from: it counts them.
		root := rootBytes(b.ls.cp.Root)
		for _, p := range res.parts {
			if b.ls.tree == nil {
				break
			}
			for seq := p.first; seq < p.first+b.ls.covered(p); seq++ {
				if seq%pageSize == 0 && ctx.Err() != nil {
					return ctx.Err()
				}
				if _, err := res.proof(seq, root); err != nil {
					return err
				}
			}
		}
		l.ProofsCarried = l.Checkpointed
		v.Proofs = FileProofs
	}
	// Attestation bundles.
	for i := range pk.Changes {
		c := &pk.Changes[i]
		if c.Attestation == nil || !isChangeID(c.ID) {
			continue
		}
		if b.stream != nil { // the same change id in this install's store is another install's change
			v.AttestationsMissing = append(v.AttestationsMissing, c.ID)
			continue
		}
		if err := ctx.Err(); err != nil {
			return err // else each read fails, and the packet would say the bundles are missing
		}
		at, err := b.r.Attestation(ctx, c.ID)
		if err != nil || len(at.Bundle) == 0 {
			v.AttestationsMissing = append(v.AttestationsMissing, c.ID)
			continue
		}
		held, err := b.c.aside.put(at.Bundle)
		if err != nil {
			return err
		}
		res.bundles = append(res.bundles, heldBundle{c.ID, held})
		c.Attestation.Bundle = DirAttestations + "/" + c.ID + ".json"
		v.Attestations++
	}
	if v.Attestations > 0 || len(v.AttestationsMissing) > 0 {
		v.AttestationDir = DirAttestations
	}
	if b.stream != nil {
		v.Statement = b.streamVerificationWords(v, carried)
	} else {
		v.Statement = b.verificationWords(v, carried)
	}
	pk.Verification = v
	return ctx.Err()
}

func rootBytes(h string) []byte { r, _ := hex.DecodeString(h); return r }

func isChangeID(s string) bool {
	if len(s) != 19 || s[:3] != "ch-" {
		return false
	}
	_, err := hex.DecodeString(s[3:])
	return err == nil
}

func (b *builder) verificationWords(v Verification, carried int) string {
	l := v.Ledger
	switch {
	case b.ls.cp == nil:
		return "NOT CHECKPOINTED. This deployment's evidence ledger is off, or has not published a witnessed checkpoint, so every record in this packet is " +
			store.AssuranceRecorded + ". The records are linked in a hash chain, verified from genesis by this job, which shows the records are consistent with one another; " +
			"no independent witness has seen the chain, so it does not show the chain was not rewritten as a whole. No inclusion proofs or checkpoint are carried."
	default:
		s := fmt.Sprintf("A witnessed checkpoint of %d records (root %s, log %s) covers %d of the %d records carried; each of those has an inclusion proof in %s, built from the chain's record hashes (the log volume is a cache of the chain and is not served over HTTP).",
			l.Size, l.Root, l.Origin, l.Checkpointed, carried, FileProofs)
		if l.NotCheckpointed > 0 {
			s += fmt.Sprintf(" %d carried records come after the checkpoint: they are %s, chained but not yet seen by a witness.", l.NotCheckpointed, store.AssuranceRecorded)
		}
		if l.SignaturesChecked {
			s += fmt.Sprintf(" The job checked the checkpoint's signatures under the log keys it was given; cosigned by %v, witness policy satisfied: %v.", l.Cosigned, l.Witnessed)
		} else {
			s += " The job was not given the log's public keys, so the checkpoint's signatures were NOT checked here; the note is carried for the verifier to check under keys it trusts."
		}
		return s
	}
}
