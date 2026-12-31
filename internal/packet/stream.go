package packet

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/syncstream"
)

// A packet of a mirrored stream (docs/packet.md), and the notice a packet of the chain that accepted streams carries
// that it does not include their records.

// toolSyncAccepted is the record the core appends to its own chain for each batch of a mirrored stream it accepts.
const toolSyncAccepted = "sync.accepted"

// StreamRef names the mirrored stream a packet was read from; Origin is the log name it is registered with.
type StreamRef struct {
	ID            string `json:"id"`
	Origin        string `json:"origin"`
	Binding       string `json:"binding"`
	AttestedCount int64  `json:"attested_count"`
	// LastRecordTS is the time of the last record held, as the sender wrote it, which need not be a time. Nil: no record is
	// held. Empty: the record has no text there, or one of more than maxLastRecordTS characters.
	LastRecordTS *string `json:"last_record_ts,omitempty"`
}

const maxLastRecordTS = 64

// lastRecordTS is StreamRef.LastRecordTS of the chain read.
func (c *chain) lastRecordTS() *string {
	if c.head.Count == 0 {
		return nil
	}
	ts := c.lastTS
	if utf8.RuneCountInString(ts) > maxLastRecordTS {
		ts = ""
	}
	return &ts
}

// MirroredStream is one stream the chain names as accepted, whose records the packet therefore does not hold.
type MirroredStream struct {
	Stream   string `json:"stream"`
	Records  int64  `json:"records"`
	HeadHash string `json:"head_hash"`
}

// mirrorFold lists the streams named by the sync.accepted records the core itself wrote, one entry a stream. It reads
// the chain and not the stream tables, so the same chain gives the same answer, a dump of it included.
type mirrorFold map[string]*MirroredStream

func (f *mirrorFold) add(r Record) {
	if str(r, "tool") != toolSyncAccepted || str(obj(r, "provider"), "name") != evidence.CoreProviderName {
		return
	}
	sy := obj(r, "sync")
	id := str(sy, "stream")
	if id == "" {
		return
	}
	if *f == nil {
		*f = mirrorFold{}
	}
	m := (*f)[id]
	if m == nil {
		m = &MirroredStream{Stream: id}
		(*f)[id] = m
	}
	n, _ := num(sy["count"])
	m.Records += n
	m.HeadHash = str(sy, "head_hash")
}

// streams are the streams by id.
func (f mirrorFold) streams() []MirroredStream {
	var out []MirroredStream
	for _, id := range sortedKeys(f) {
		out = append(out, *f[id])
	}
	return out
}

// MirroredNotice is the sentence a packet and the command print for the streams the packet does not include, "" for
// none.
func MirroredNotice(ms []MirroredStream) string {
	if len(ms) == 0 {
		return ""
	}
	var total int64
	parts := make([]string, len(ms))
	for i, m := range ms {
		total += m.Records
		parts[i] = fmt.Sprintf("%s %d", m.Stream, m.Records)
	}
	return fmt.Sprintf("NOT IN THIS PACKET: the chain it was read from accepted %d record(s) of %d mirrored stream(s) (%s), and they are not included. "+
		"Run clearance packet --stream <id> --dsn <dsn> on the database that holds a stream to make a packet of it.", total, len(ms), strings.Join(parts, ", "))
}

// streamRecords reads a stream's records as a chain, up to the head read at the start.
type streamRecords struct {
	r    store.SyncReader
	id   string
	head int64
}

func (s streamRecords) Records(ctx context.Context, from int64, limit int) ([]store.Record, error) {
	if from >= s.head {
		return nil, nil
	}
	rows, err := s.r.SyncRecords(ctx, s.id, from, int(min(int64(limit), s.head-from)))
	if err != nil {
		return nil, err
	}
	out := make([]store.Record, 0, len(rows))
	for _, row := range rows {
		v, err := canon.Parse(row.Raw)
		m, ok := v.(map[string]any)
		if err != nil || !ok {
			return nil, recordError{fmt.Errorf("record %d is not a JSON object", row.Seq)}
		}
		out = append(out, m)
	}
	return out, nil
}

// streamCheckpoint is the sender's newest checkpoint held in full, as the ledger state reads one.
type streamCheckpoint struct {
	origin string
	newest *store.SyncCheckpoint
}

func (s streamCheckpoint) LedgerCheckpoint(context.Context) (store.LedgerCheckpoint, error) {
	if s.newest == nil {
		return store.LedgerCheckpoint{}, store.ErrNotFound
	}
	return store.LedgerCheckpoint{Origin: s.origin, Size: s.newest.Size, Root: s.newest.Root, Note: []byte(s.newest.Note), At: s.newest.ReceivedAt}, nil
}

func diverged(id string) error {
	return refusal{fmt.Errorf("packet: the stream %q is diverged: a checkpoint of the sender's contradicted the records held, so no packet is made of it", id), ReasonDiverged}
}

// BuildStream makes the packet p asks for from the mirrored stream id. The stream is verified first
// (syncstream.Verify), and nothing but what that verified, up to the head read at its start, is in the packet. A stream
// that is unknown, anchored, diverged or has any problem makes no packet, and ReasonOf the error says which it was.
func BuildStream(ctx context.Context, r store.SyncReader, id string, p Params) (*Result, error) {
	if err := p.normalize(); err != nil {
		return nil, err
	}
	maps, err := SelectMappings(p.Mappings)
	if err != nil {
		return nil, err
	}
	unknown := func(err error) error {
		if errors.Is(err, store.ErrNotFound) {
			return refusal{fmt.Errorf("packet: the stream %q is not registered in this database", id), ReasonNotRegistered}
		}
		return fmt.Errorf("packet: reading the stream %q: %w", id, err)
	}
	s, err := r.SyncStream(ctx, id)
	if err != nil {
		return nil, unknown(err)
	}
	if s.AnchorCount > 0 {
		return nil, refusal{fmt.Errorf("packet: the stream %q starts at an anchor (%d records, head %s): the records before it are not held here, and a packet's proofs are built from every record hash from the first",
			id, s.AnchorCount, s.AnchorHash), ReasonAnchored}
	}
	if s.Diverged {
		return nil, diverged(id)
	}
	rep, err := syncstream.Verify(ctx, r, id)
	if err != nil {
		return nil, unknown(err)
	}
	if !rep.OK() {
		why := ReasonNotVerified
		if rep.OnlyKeysUnlisted() {
			why = ReasonKeyUnlisted
		}
		return nil, refusal{fmt.Errorf("packet: the stream %q does not verify: %s", id, strings.Join(rep.Problems, "; ")), why}
	}
	if rep.Diverged {
		return nil, diverged(id)
	}
	s = rep.Row
	c, err := readChain(ctx, streamRecords{r: r, id: id, head: s.HeadCount}, p)
	if bad := (recordError{}); errors.As(err, &bad) {
		return nil, refusal{err, ReasonNotVerified}
	}
	if err != nil {
		return nil, err
	}
	refuse := func(err error) (*Result, error) { return nil, errors.Join(err, c.close()) }
	// The chain ends at the head that was verified, so these are the verified records and no others.
	if c.head.Count != s.HeadCount || c.head.Head != s.HeadHash {
		return refuse(refusal{fmt.Errorf("packet: the records of the stream %q changed after they were verified", id), ReasonNotVerified})
	}
	if len(p.LogKeys) == 0 {
		p.LogKeys = s.VKeys
	}
	ls, err := readLedger(ctx, streamCheckpoint{origin: s.Origin, newest: rep.Newest}, c, p)
	if err != nil {
		return refuse(err)
	}
	b := &builder{p: p, c: c, ls: ls, stream: &StreamRef{ID: s.ID, Origin: s.Origin, Binding: s.Binding, AttestedCount: s.AttestedCount,
		LastRecordTS: c.lastRecordTS()}}
	res, err := b.build(ctx, maps)
	if err != nil {
		return nil, err
	}
	// A stream marked diverged while it was read is refused too.
	now, err := r.SyncStream(ctx, id)
	if err != nil {
		return refuse(unknown(err))
	}
	if now.Diverged {
		return refuse(diverged(id))
	}
	return res, nil
}

// The words of a stream's packet. They say what was checked: a checkpoint signed by the sender's log is not one a
// witness was shown to have countersigned, and whose records they are is what the registration says, which no
// signature covers by itself.

// streamHeldWords says where what is held here stops: a stream that no longer arrives looks like any other in its
// records.
func (b *builder) streamHeldWords() string {
	if b.c.head.Count == 0 {
		return "No record of this mirrored stream is held here; anything the sender recorded is unknown here."
	}
	return fmt.Sprintf("The last record of this mirrored stream held here is seq %d, dated %s; anything the sender recorded after it is unknown here.",
		b.c.head.Count-1, b.c.lastTS)
}

func (b *builder) streamChainWords() string {
	s := b.stream
	return fmt.Sprintf("This packet is of the mirrored stream %s, not of this install's own chain: its records are registered here as %s's. "+
		"The job read and verified the stream from genesis: %d records, head %s. Every carried record is in %s as it was hashed, so its hash can be recomputed. %s",
		s.ID, s.Origin, b.c.head.Count, b.c.head.Head, FileRecords, b.streamHeldWords())
}

// missingBundles is why a stream's packet carries no attestation bundle.
const missingBundles = " No attestation bundle is carried: a bundle is kept by the install that made the change and is not mirrored, " +
	"and an attestation this install holds under the same change id is another install's."

func (b *builder) streamVerificationWords(v Verification, carried int) string {
	l, s := v.Ledger, b.stream
	var out string
	size := int64(0)
	if b.ls.cp == nil {
		out = fmt.Sprintf("NOT CHECKPOINTED. No checkpoint of the sender's log %s is held in full for this mirrored stream, so every record in this packet is %s. "+
			"The records are linked in a hash chain, verified from genesis by this job, which shows they are consistent with one another; "+
			"no signature from the sender in this packet covers them, so it does not show the chain was not rewritten as a whole. No inclusion proofs or checkpoint are carried.",
			s.Origin, store.AssuranceRecorded)
	} else {
		size = l.Size
		out = fmt.Sprintf("A checkpoint of %d records, signed by the sender's log %s (root %s), covers %d of the %d records carried; each of those has an inclusion proof in %s, built from the stream's record hashes.",
			l.Size, l.Origin, l.Root, l.Checkpointed, carried, FileProofs)
		if l.NotCheckpointed > 0 {
			out += fmt.Sprintf(" %d carried records come after the checkpoint: they are %s, chained, and no signature from the sender in this packet covers them.",
				l.NotCheckpointed, store.AssuranceRecorded)
		}
		out += " The job checked the checkpoint's signature under the stream's log keys."
		switch {
		case l.Witnessed:
			out += fmt.Sprintf(" The checkpoint is witnessed: the witness policy given is satisfied (cosigned by %v).", l.Cosigned)
		case len(b.p.WitnessPolicy) > 0:
			out += fmt.Sprintf(" The witness policy given is NOT satisfied (cosigned by %v).", l.Cosigned)
		default:
			out += " No witness policy was given, so no countersignature was judged."
		}
	}
	if s.AttestedCount > size {
		out += fmt.Sprintf(" Records %d to %d rest on a partial attestation of the sender's (a signed note and a consistency proof), which this packet does not carry.",
			size, s.AttestedCount-1)
	}
	if head := b.c.head.Count; head > s.AttestedCount {
		out += fmt.Sprintf(" No signature from the sender covers records %d to %d, in this packet or where the stream is held.", s.AttestedCount, head-1)
	}
	if len(v.AttestationsMissing) > 0 {
		out += missingBundles
	}
	return out
}

// senderSigned rewords, for a stream's packet with no satisfied witness policy, the assertion that would otherwise say
// the records are under a witnessed checkpoint. What it counts is unchanged.
func (b *builder) senderSigned(controls []Control) {
	if b.stream == nil || b.ls.Witnessed {
		return
	}
	for _, c := range controls {
		for i := range c.Assertions {
			a := &c.Assertions[i]
			if a.Evaluator != "records-checkpointed" {
				continue
			}
			a.Statement = "The records this packet rests on are under a checkpoint signed by the sender's log."
			a.Note = "Records are checkpointed when a checkpoint signed by the sender's log covers them."
			if a.Failed > 0 {
				a.Note += fmt.Sprintf(" %d of %d are recorded in the hash chain only.", a.Failed, a.Population)
			}
		}
	}
}
