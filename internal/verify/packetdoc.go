package verify

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"

	"github.com/jfillman/clearance/internal/receipt"
	"github.com/jfillman/clearance/internal/token"
)

// packetDoc is the part of packet.json the verifier reads. It is its own small copy of the shape (the verifier does
// not import the packet builder, so it can be installed alone), tolerant of added fields.
type packetDoc struct {
	Schema string `json:"schema"`
	Header struct {
		Generated string                             `json:"generated_at"`
		From      string                             `json:"from"`
		To        string                             `json:"to"`
		Scopes    []string                           `json:"observation_scopes"`
		Named     bool                               `json:"scopes_named"`
		Filter    struct{ App, Env, Cluster string } `json:"filter"`
		Chain     struct {
			Count    int64  `json:"count"`
			Head     string `json:"head"`
			FirstSeq int64  `json:"first_seq"`
			LastSeq  int64  `json:"last_seq"`
			Window   int    `json:"records_in_window"`
			Carried  int    `json:"records_carried"`
			// Stream is set on a packet of a mirrored stream; Origin is the log name the stream is registered with.
			Stream *struct {
				ID     string `json:"id"`
				Origin string `json:"origin"`
			} `json:"stream"`
		} `json:"chain"`
	} `json:"header"`
	Coverage struct {
		Total      int `json:"total_records"`
		ByCoverage []struct {
			State string `json:"state"`
			Count int    `json:"count"`
		} `json:"by_coverage"`
		ByAssurance []struct {
			State string `json:"state"`
			Count int    `json:"count"`
		} `json:"by_assurance"`
		Matrix []struct {
			Coverage    string `json:"coverage"`
			Checkpoint  int    `json:"checkpointed"`
			Recorded    int    `json:"recorded_not_checkpointed"`
			NotRecorded int    `json:"not_recorded"`
			Total       int    `json:"total"`
		} `json:"coverage_by_assurance"`
		Scopes []struct {
			Scope     string `json:"scope"`
			Collector bool   `json:"collector"`
			Statement struct {
				State   string `json:"state"`
				Clean   bool   `json:"clean"`
				Cleared struct {
					Count int `json:"count"`
				} `json:"cleared_and_verified"`
				Seen struct {
					Count int `json:"count"`
				} `json:"seen_not_cleared"`
				Blind struct {
					Seconds int64 `json:"seconds"`
				} `json:"could_not_see"`
				Integrity struct {
					Observations int `json:"observations"`
					Verified     int `json:"verified"`
					Own          int `json:"verified_by_record"`
					Later        int `json:"verified_later"`
					Unverified   int `json:"unverified"`
				} `json:"source_integrity"`
			} `json:"statement"`
		} `json:"observation_health"`
		WindowVerified bool `json:"window_verified"`
	} `json:"coverage_statement"`
	Changes []struct {
		ID string `json:"id"`
		// Subject is what the change's records say it is about: its kind and digests (the packet's changes[].subject).
		Subject *struct {
			Kind      string `json:"kind"`
			SHA256    string `json:"sha256"`
			GitCommit string `json:"git_commit"`
		} `json:"subject"`
		Attestation *struct {
			Seq    int64  `json:"seq"`
			Digest string `json:"digest"`
			Bundle string `json:"bundle"`
		} `json:"attestation"`
	} `json:"changes"`
	Acceptances struct {
		Status   string `json:"status"`
		Receipts []struct {
			Seq           int64               `json:"seq"`
			RecordHash    string              `json:"record_hash"`
			PacketID      string              `json:"packet_id"`
			PacketDigest  string              `json:"packet_digest"`
			Delivery      string              `json:"delivery"`
			Recipient     string              `json:"recipient"`
			Engagement    string              `json:"engagement"`
			Mappings      []string            `json:"framework_mapping_versions"`
			Checkpoint    *receipt.Checkpoint `json:"checkpoint"`
			Verdict       string              `json:"verdict"`
			Notes         map[string]string   `json:"control_notes"`
			SignedAt      string              `json:"signed_at"`
			KeyID         string              `json:"key_id"`
			Key           *token.JWK          `json:"key"`
			PayloadSHA256 string              `json:"payload_sha256"`
			Envelope      json.RawMessage     `json:"envelope"`
		} `json:"receipts"`
		KeyRevocations []struct {
			Seq        int64  `json:"seq"`
			RecordHash string `json:"record_hash"`
			Recipient  string `json:"recipient"`
			KeyID      string `json:"key_id"`
			AsOf       string `json:"as_of"`
			RevokedAt  string `json:"revoked_at"`
		} `json:"key_revocations"`
	} `json:"acceptances"`
	Verification struct {
		Statement string `json:"statement"`
		Proofs    string `json:"proofs_file"`
		Ledger    struct {
			State           string `json:"state"`
			Origin          string `json:"origin"`
			Size            int64  `json:"size"`
			Root            string `json:"root"`
			CheckpointFile  string `json:"checkpoint_file"`
			Witnessed       bool   `json:"witnessed"`
			Checkpointed    int    `json:"records_checkpointed"`
			NotCheckpointed int    `json:"records_not_checkpointed"`
			ProofsCarried   int    `json:"proofs_carried"`
		} `json:"ledger"`
		Attestations        int      `json:"attestations_carried"`
		AttestationsMissing []string `json:"attestations_missing"`
	} `json:"verification"`
}

// loadPacket reads packet.json when there is one (the JSON presentation is optional in a packet, the evidence is not).
func (c *ctx) loadPacket() {
	p, err, decErr := c.decodePacket()
	if err != nil {
		c.rep.add(Check{Name: "packet.json", Status: NotChecked, Detail: "no packet.json to read the packet's own figures from (" + err.Error() + "); its counts and claims are not checked"})
		return
	}
	if decErr != nil {
		c.rep.add(Check{Name: "packet.json", Status: Fail, Detail: fmt.Sprintf("is not readable: %v", decErr)})
		return
	}
	if p.Schema != "clearance.packet/v1" {
		c.rep.add(Check{Name: "packet.json", Status: Fail, Detail: fmt.Sprintf("schema is %q, this verifier reads clearance.packet/v1", p.Schema)})
		return
	}
	c.pk = p
	if s := p.Header.Chain.Stream; s != nil {
		c.rep.note("This packet is of the mirrored stream %q, not of the chain of the install that made it: its records are registered there as %q's. "+
			"That label is not signed; a checkpoint that verifies under keys you got from the sender is what shows whose records it covers.", s.ID, s.Origin)
	}
}

// decodePacket decodes packet.json from the file: its text is held once, and only until it is decoded. Data after the
// document is not looked at, but the file is read to its end, so one that cannot be read or is too large is err whatever
// it starts with.
func (c *ctx) decodePacket() (p *packetDoc, err, decErr error) {
	f, err := c.open(filePacket)
	if err != nil {
		return nil, err, nil
	}
	defer f.Close()
	p = &packetDoc{}
	dec := json.NewDecoder(f)
	decErr = dec.Decode(p)
	c.probe("packet.json")
	runtime.KeepAlive(dec) // the probe sees the text too
	if _, err := io.Copy(io.Discard, f); err != nil {
		return nil, err, nil
	}
	return p, nil, decErr
}

// stream says whether packet.json says the packet is of a mirrored stream.
func (c *ctx) stream() bool { return c.pk != nil && c.pk.Header.Chain.Stream != nil }
