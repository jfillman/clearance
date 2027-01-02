package verify

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	f_log "github.com/transparency-dev/formats/log"
	f_note "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera"
	"golang.org/x/mod/sumdb/note"
)

// checkpoint is a C2SP checkpoint as the verifier has it.
type checkpoint struct {
	raw      []byte
	origin   string
	size     int64
	root     []byte
	cosigned []string
}

// proofsDoc is evidence/proofs.json.
type proofsDoc struct {
	Schema   string       `json:"schema"`
	Origin   string       `json:"origin"`
	TreeSize int64        `json:"tree_size"`
	Root     string       `json:"root"`
	Proofs   []proofEntry `json:"proofs"`
}

// proofEntry is one proof. It is an alias because an error of encoding/json, which the report prints, spells out the
// type a value did not fit.
type proofEntry = struct {
	Seq      int64    `json:"seq"`
	Hash     string   `json:"hash"`
	LeafHash string   `json:"leaf_hash"`
	Path     []string `json:"path"`
	TreeSize int64    `json:"tree_size"`
}

// proofs reads proofs.json and gives each its proofs in turn, holding one at a time. It returns the document without
// them. A document of any form but the one the packet builder writes (a key twice, unknown or in other capitals, a null, data
// after it, anything that is not JSON) is read a second time, whole, by json.Unmarshal, whose reading of it and whose
// error are the ones that count: start is called before each reading, and what each was given before it is void. So such
// a document takes memory for all its proofs. err is a file that cannot be read, decErr one that is not such a document;
// after either, what each was given is void too.
func (c *ctx) proofs(start func(), each func(*proofEntry)) (doc proofsDoc, err, decErr error) {
	f, err := c.open(fileProofs)
	if err != nil {
		return proofsDoc{}, err, nil
	}
	defer f.Close()
	start()
	if doc, plain := plainProofs(f, each); plain {
		return doc, nil, nil
	}
	if f.err != nil {
		return proofsDoc{}, f.err, nil
	}
	raw, err := c.read(fileProofs)
	if err != nil {
		return proofsDoc{}, err, nil
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return proofsDoc{}, nil, err
	}
	start()
	for i := range doc.Proofs {
		each(&doc.Proofs[i])
	}
	doc.Proofs = nil
	return doc, nil, nil
}

// plainProofs reads a proofs.json of the usual form: one object with the document's keys, each at most once, in any
// order, and nothing after it. plain is false for any other, which it does not judge.
func plainProofs(r io.Reader, each func(*proofEntry)) (doc proofsDoc, plain bool) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	is := func(want json.Delim) bool {
		t, err := dec.Token()
		return err == nil && t == want
	}
	if !is('{') {
		return doc, false
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok || seen[key] {
			return doc, false
		}
		seen[key] = true
		switch key {
		case "schema":
			err = dec.Decode(&doc.Schema)
		case "origin":
			err = dec.Decode(&doc.Origin)
		case "tree_size":
			err = dec.Decode(&doc.TreeSize)
		case "root":
			err = dec.Decode(&doc.Root)
		case "proofs":
			if !is('[') {
				return doc, false
			}
			for dec.More() {
				var e proofEntry
				if err := dec.Decode(&e); err != nil {
					return doc, false
				}
				each(&e)
			}
			if !is(']') {
				return doc, false
			}
		default:
			return doc, false
		}
		if err != nil {
			return doc, false
		}
	}
	if !is('}') {
		return doc, false
	}
	_, err := dec.Token()
	return doc, err == io.EOF
}

// material picks a trust input: the user's, else the packet's own copy.
func (c *ctx) material(supplied []byte, packetFile string) (b []byte, t trust) {
	if len(supplied) > 0 {
		return supplied, trustSupplied
	}
	if b, err := c.read(packetFile); err == nil && len(bytes.TrimSpace(b)) > 0 {
		return b, trustPacket
	}
	return nil, trustNone
}

func trustWords(t trust) string {
	switch t {
	case trustSupplied:
		return "keys you supplied"
	case trustPacket:
		return "TAKEN FROM THE PACKET ITSELF: a packet vouching for its own keys proves nothing"
	}
	return "no key available"
}

func statusFor(t trust) Status {
	switch t {
	case trustSupplied:
		return Pass
	case trustPacket:
		return SelfVouched
	}
	return NotChecked
}

// ParseVKeys reads a --log-keys file: signed-note verifier keys, one per line, the key in use first. "#" starts a comment and
// blank lines are skipped. A file with no key is an empty list, not an error.
func ParseVKeys(raw []byte) ([]note.Verifier, error) {
	var out []note.Verifier
	for i, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		v, err := f_note.NewVerifier(line)
		if err != nil {
			return nil, fmt.Errorf("key list line %d is not a signed-note verifier key", i+1)
		}
		out = append(out, v)
	}
	return out, nil
}

// ledgerCheck verifies the checkpoint (the log's signature, the witnesses' countersignatures) and every inclusion
// proof, or reports honestly that the packet has no witnessed checkpoint.
func (c *ctx) ledgerCheck() {
	claims := c.exists(fileProofs)
	if p := c.pk; p != nil {
		l := p.Verification.Ledger
		claims = claims || l.State == "checkpointed" || l.CheckpointFile != "" || p.Verification.Proofs != ""
	}
	if !c.exists(fileCheckpoint) {
		if claims {
			detail := "the packet says it has a witnessed checkpoint (or carries proofs for one) and the checkpoint file is missing: " +
				"a checkpoint removed to make the packet look unwitnessed, or a packet cut short"
			if c.stream() {
				detail = "the packet says it has a checkpoint of the sender's log (or carries proofs for one) and the checkpoint file is missing: " +
					"the checkpoint was removed, or the packet was cut short"
			}
			c.rep.add(Check{Name: "ledger checkpoint", Status: Fail, Detail: detail})
			return
		}
		detail := "this packet has no witnessed checkpoint, so no independent witness has seen the chain these records are on. " +
			"The records are linked in a hash chain (checked above), which shows they are consistent with one another; it does not show the chain was not rewritten as a whole. " +
			"This is NOT a pass of the witness check, and no inclusion proof or countersignature was checked because none exists."
		if c.stream() {
			detail = fmt.Sprintf("this packet holds no checkpoint of the sender's log %q. The records are linked in a hash chain (checked above), which shows they are "+
				"consistent with one another; no signature from the sender in this packet covers them, so it does not show the chain was not rewritten as a whole. "+
				"This is NOT a pass of the checkpoint check, and no inclusion proof or countersignature was checked because none exists.", c.pk.Header.Chain.Stream.Origin)
		}
		c.rep.add(Check{Name: "ledger checkpoint and witnesses", Status: NotCheckpointed, Detail: detail})
		return
	}
	if p := c.pk; p != nil && p.Verification.Ledger.State != "checkpointed" {
		c.rep.add(Check{Name: "ledger checkpoint", Status: Fail, Detail: fmt.Sprintf("the packet carries a checkpoint and says its ledger state is %q", p.Verification.Ledger.State)})
		return
	}
	raw, err := c.read(fileCheckpoint)
	if err != nil {
		c.rep.add(Check{Name: "ledger checkpoint", Status: Fail, Detail: err.Error()})
		return
	}
	keysRaw, kt := c.material(c.opts.LogKeys, fileLogKeys)
	polRaw, pt := c.material(c.opts.WitnessPolicy, filePolicy)
	vs, err := ParseVKeys(keysRaw)
	if err != nil {
		c.rep.add(Check{Name: "ledger checkpoint", Status: Fail, Trust: trustWords(kt), Detail: "the log keys: " + err.Error()})
		return
	}

	sig := Check{Name: "ledger: checkpoint signed by the log", Trust: trustWords(kt)}
	if c.stream() {
		sig.Name = "ledger: checkpoint signed by the sender's log"
	}
	wit := Check{Name: "ledger: witness countersignatures", Trust: trustWords(pt)}
	var cp checkpoint
	if len(vs) == 0 {
		// No key to authenticate it with: read what it states, so the proofs can still be checked against it.
		cp, err = statedCheckpoint(raw)
		if err != nil {
			c.rep.add(Check{Name: "ledger checkpoint", Status: Fail, Detail: err.Error()})
			return
		}
		sig.Status, sig.Detail = NotChecked, "no log key was supplied and the packet carries none: the checkpoint's signature cannot be checked"
		wit.Status, wit.Detail = NotChecked, "the checkpoint is not authenticated, so its countersignatures cannot be either"
		c.cpTrust = trustNone
	} else {
		var group tessera.WitnessGroup
		var witnesses []note.Verifier
		havePolicy := len(bytes.TrimSpace(polRaw)) > 0
		if havePolicy {
			group, err = tessera.NewWitnessGroupFromPolicy(polRaw)
			if err != nil {
				c.rep.add(Check{Name: "ledger: witness policy", Status: Fail, Trust: trustWords(pt), Detail: "the witness policy does not parse: " + err.Error()})
				return
			}
			for _, v := range group.Endpoints() {
				witnesses = append(witnesses, v)
			}
		}
		// What the note states is read first, without trust: its size lets the figures be recounted without noise whatever the
		// signatures say, and its origin says which of the log keys can have signed it.
		st, err := statedCheckpoint(raw)
		if err != nil {
			sig.Status, sig.Detail = Fail, err.Error()
			c.rep.add(sig)
			return
		}
		c.cp = &st
		// The log keys and the witness keys are never in one list: a name in a note is only a label, and a signature counts
		// for what its key is, the log's or a witness's.
		var own []note.Verifier
		for _, v := range vs {
			if v.Name() == st.origin {
				own = append(own, v)
			}
		}
		n, err := openNote(raw, own)
		if unsigned := (*note.UnverifiedNoteError)(nil); errors.As(err, &unsigned) {
			sig.Status, sig.Detail = Fail, fmt.Sprintf("the checkpoint does not verify: it is of log %q and no signature by a log key you gave verifies (after a key rotation, list the retired keys after the one in use)", st.origin)
			c.rep.add(sig)
			return
		}
		if err != nil {
			sig.Status, sig.Detail = Fail, "the checkpoint does not verify under the log keys: "+err.Error()+
				". It was altered, or signed by a key that is not one of the log's (a key list that lacks a retired key fails here too)."
			c.rep.add(sig)
			return
		}
		var parsed f_log.Checkpoint
		if _, err := parsed.Unmarshal([]byte(n.Text)); err != nil {
			sig.Status, sig.Detail = Fail, "the signed text is not a checkpoint: "+err.Error()
			c.rep.add(sig)
			return
		}
		if parsed.Origin != st.origin { // the same text, read twice
			sig.Status, sig.Detail = Fail, "the signed text names another log than the note"
			c.rep.add(sig)
			return
		}
		cp = checkpoint{raw: raw, origin: parsed.Origin, size: int64(parsed.Size), root: parsed.Hash}
		cp.cosigned = signedBy(raw, witnesses)
		sig.Status = statusFor(kt)
		sig.Detail = fmt.Sprintf("log %q, %d records, root %s", cp.origin, cp.size, hex.EncodeToString(cp.root))
		c.cpTrust = kt
		switch {
		case !havePolicy && len(cp.cosigned) == 0:
			wit.Status, wit.Detail, wit.Trust = NotChecked, "no witness policy was supplied and the packet carries none; the checkpoint carries no countersignature this verifier can check", "no policy available"
		case !havePolicy:
			wit.Status, wit.Detail, wit.Trust = NotChecked, "no witness policy was supplied and the packet carries none, so the countersignatures cannot be judged", "no policy available"
		case len(cp.cosigned) == 0 || !group.Satisfied(raw):
			wit.Status = Fail
			wit.Detail = fmt.Sprintf("WITNESS POLICY NOT SATISFIED: %d countersignature(s) verified (%s). A checkpoint signed by the log alone is exactly what a truncated or re-signed log looks like: "+
				"a witness that has seen the real log refuses to countersign it. Treat this checkpoint as unwitnessed.", len(cp.cosigned), strings.Join(cp.cosigned, ", "))
		default:
			wit.Status = statusFor(pt)
			wit.Detail = fmt.Sprintf("witness policy satisfied by %s", strings.Join(cp.cosigned, ", "))
		}
		if p := c.pk; p != nil && p.Verification.Ledger.Witnessed && wit.Status == Fail {
			wit.Findings = append(wit.Findings, "the packet states the policy was satisfied; it is not")
		}
	}
	c.cp = &cp
	c.rep.add(sig)
	c.rep.add(wit)
	c.crossCheckLedger(cp)
	c.proofsCheck(cp)
}

// signedBy are the names of the verifiers whose own key made one of the note's signatures, each once, in the note's order.
// None when no signature verifies, or when one that a verifier here should have made does not.
func signedBy(raw []byte, vs []note.Verifier) []string {
	if len(vs) == 0 {
		return nil
	}
	n, err := openNote(raw, vs)
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range n.Sigs {
		if !slices.Contains(out, s.Name) {
			out = append(out, s.Name)
		}
	}
	return out
}

// openNote is note.Open with these verifiers, where one may be given more than once: a log key listed twice, a witness at two
// URLs of the policy. note.VerifierList refuses such a pair as ambiguous. A verifier does not tell its key, only its name and a
// short hash of it, which another key can share. So each is tried alone first: a signature that one of two such keys did not make
// is an error there, and what is left under one name and hash made the same signature, or none.
func openNote(raw []byte, vs []note.Verifier) (*note.Note, error) {
	type id struct {
		name string
		hash uint32
	}
	seen := map[id]bool{}
	var once []note.Verifier
	for _, v := range vs {
		_, err := note.Open(raw, note.VerifierList(v))
		if unsigned := (*note.UnverifiedNoteError)(nil); err != nil && !errors.As(err, &unsigned) {
			return nil, err
		}
		if k := (id{v.Name(), v.KeyHash()}); !seen[k] {
			seen[k] = true
			once = append(once, v)
		}
	}
	return note.Open(raw, note.VerifierList(once...))
}

// streamTailCheck: a mirrored stream's records are another install's, and only that install's signature says they are.
// Carried records past the last checkpoint have none in the packet, so the packet is not fully verified, as
// `verify --stream` does not call records verified that no signed note covers. A partial attestation the store holds is
// not in the packet, so it covers nothing here. A packet of an install's own chain is not judged by this.
func (c *ctx) streamTailCheck() {
	if !c.stream() || c.cp == nil {
		return // with no checkpoint the ledger check already says NOT CHECKPOINTED
	}
	after := 0
	for _, r := range c.recs {
		if r.seq >= c.cp.size {
			after++
		}
	}
	if after > 0 {
		c.rep.add(Check{Name: "stream: records after the sender's last checkpoint", Status: NotCheckpointed,
			Detail: fmt.Sprintf("%d carried record(s) come after the checkpoint of %d records, and no signature from the sender in this packet covers them", after, c.cp.size)})
	}
}

// statedCheckpoint reads what a checkpoint note says without authenticating it.
func statedCheckpoint(raw []byte) (checkpoint, error) {
	i := bytes.LastIndex(raw, []byte("\n\n— "))
	if i < 0 {
		return checkpoint{}, errors.New("the checkpoint file is not a signed note")
	}
	var p f_log.Checkpoint
	if _, err := p.Unmarshal(raw[:i+1]); err != nil {
		return checkpoint{}, errors.New("the checkpoint file is not a checkpoint: " + err.Error())
	}
	return checkpoint{raw: raw, origin: p.Origin, size: int64(p.Size), root: p.Hash}, nil
}

// crossCheckLedger: the packet's own statement of its ledger agrees with the checkpoint.
func (c *ctx) crossCheckLedger(cp checkpoint) {
	p := c.pk
	if p == nil {
		return
	}
	l := p.Verification.Ledger
	var bad []string
	if s := p.Header.Chain.Stream; s != nil && s.Origin != cp.origin {
		bad = append(bad, fmt.Sprintf("packet.json names the sender's log %q, the checkpoint says %q", s.Origin, cp.origin))
	}
	if l.Origin != cp.origin {
		bad = append(bad, fmt.Sprintf("packet.json says the log is %q, the checkpoint says %q", l.Origin, cp.origin))
	}
	if l.Size != cp.size {
		bad = append(bad, fmt.Sprintf("packet.json says the checkpoint covers %d records, the checkpoint says %d", l.Size, cp.size))
	}
	if n := p.Header.Chain.Count; cp.size > n {
		bad = append(bad, fmt.Sprintf("packet.json says the chain had %d records, the checkpoint covers %d", n, cp.size))
	}
	if l.Root != hex.EncodeToString(cp.root) {
		bad = append(bad, "packet.json states a different checkpoint root than the checkpoint file")
	}
	if len(bad) > 0 {
		c.rep.add(Check{Name: "ledger: packet.json agrees with the checkpoint", Status: Fail, Findings: bad, Detail: "the packet's description of its checkpoint is not the checkpoint"})
	}
}

// proofsCheck checks every carried record under the checkpoint against its root, and that none is missing a proof.
func (c *ctx) proofsCheck(cp checkpoint) {
	chk := Check{Name: "ledger: inclusion proofs", Trust: trustWords(c.cpTrust)}
	var bad []string
	var have []bool // by place in c.recs: has a proof
	verified, read := 0, 0
	pd, err, decErr := c.proofs(func() {
		bad, have, verified = nil, make([]bool, len(c.recs)), 0
	}, func(e *proofEntry) {
		if read++; read%1000 == 0 {
			c.probe("proofs")
		}
		at, ok := c.find(e.Seq)
		switch {
		case !ok:
			bad = append(bad, fmt.Sprintf("a proof for seq %d, which the packet does not carry", e.Seq))
			return
		case e.Seq >= cp.size:
			bad = append(bad, fmt.Sprintf("a proof for seq %d, which is past the checkpoint (%d records)", e.Seq, cp.size))
			return
		case have[at]:
			bad = append(bad, fmt.Sprintf("seq %d has two proofs", e.Seq))
			return
		case e.TreeSize != cp.size:
			bad = append(bad, fmt.Sprintf("seq %d: its proof is for a tree of %d records, the checkpoint has %d", e.Seq, e.TreeSize, cp.size))
			return
		case e.Hash != c.recs[at].hex():
			bad = append(bad, fmt.Sprintf("seq %d: the log committed to hash %s and the record now hashes to %s: the record was changed after it was logged", e.Seq, short8(e.Hash), short8(c.recs[at].hex())))
			return
		}
		have[at] = true
		var path [][]byte
		for _, h := range e.Path {
			b, good := unhex32(h)
			ok = ok && good
			path = append(path, b)
		}
		if !ok {
			bad = append(bad, fmt.Sprintf("seq %d: a hash in its proof is not a SHA-256", e.Seq))
			return
		}
		if err := proof.VerifyInclusion(rfc6962.DefaultHasher, uint64(e.Seq), uint64(cp.size), rfc6962.DefaultHasher.HashLeaf(c.recs[at].hash[:]), path, cp.root); err != nil {
			bad = append(bad, fmt.Sprintf("seq %d: NOT under the checkpoint. The record, or its proof, is not what the log committed to (%v)", e.Seq, err))
			return
		}
		verified++
	})
	if err != nil {
		chk.Status, chk.Detail = Fail, fileProofs+" cannot be read: "+err.Error()
		c.rep.add(chk)
		return
	}
	if decErr != nil {
		chk.Status, chk.Detail = Fail, fileProofs+" is not readable: "+decErr.Error()
		c.rep.add(chk)
		return
	}
	if pd.Origin != cp.origin || pd.TreeSize != cp.size || pd.Root != hex.EncodeToString(cp.root) {
		bad = slices.Insert(bad, 0, "proofs.json describes a different checkpoint (origin, size or root) than the checkpoint file")
	}
	after := 0
	for _, r := range c.recs {
		if r.seq >= cp.size {
			after++
		} else if at, _ := c.find(r.seq); !have[at] {
			bad = append(bad, fmt.Sprintf("seq %d is under the checkpoint and has no valid inclusion proof", r.seq))
		}
	}
	if len(bad) > 0 {
		chk.Status, chk.Detail, chk.Findings = Fail, fmt.Sprintf("%d problem(s)", len(bad)), bad
		c.rep.add(chk)
		return
	}
	chk.Status = statusFor(c.cpTrust)
	chk.Detail = fmt.Sprintf("%d records under the checkpoint (%d records) each prove into its root", verified, cp.size)
	if c.cpTrust == trustNone {
		chk.Detail += "; the root itself was not authenticated, so this shows only that the records match the checkpoint the packet states"
	}
	if after > 0 {
		unseen := "chained but not seen by a witness"
		if c.stream() {
			unseen = "chained, and no signature from the sender in this packet covers them"
		}
		chk.Findings = append(chk.Findings, fmt.Sprintf("%d carried record(s) come after the checkpoint: recorded-not-checkpointed, %s", after, unseen))
	}
	c.rep.add(chk)
}
