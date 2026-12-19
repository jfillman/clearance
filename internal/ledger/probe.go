package ledger

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	f_log "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/tessera"
	"golang.org/x/mod/sumdb/note"
)

// The witness probe (N-11): `clearance restore verify` asks every witness of the policy whether the last witnessed checkpoint
// a restored database holds is still the latest one that witness cosigned. It uses only the add-checkpoint request of the
// tlog-witness protocol, so it works with any witness that speaks it, and it never moves a witness forward: the request sends
// the stored checkpoint at its own size ("old <size>"), which a witness accepts only when that is exactly the size it holds,
// and then it re-signs a checkpoint it already holds and records nothing new. (A witness that has never seen the log takes a
// stored checkpoint of the empty log as its first one, which is the checkpoint it would be sent first anyway.)

// PolicyWitness is one witness of a witness policy: its add-checkpoint URL and its cosignature verifier.
type PolicyWitness struct {
	Name string
	URL  string
	Key  note.Verifier
}

// PolicyWitnesses are the witnesses a witness policy (Tessera's text form) names, sorted by name then URL. A policy that
// names none is ErrNoWitness.
func PolicyWitnesses(policy []byte) ([]PolicyWitness, error) {
	g, err := tessera.NewWitnessGroupFromPolicy(policy)
	if err != nil {
		return nil, fmt.Errorf("ledger: the witness policy: %w", err)
	}
	var out []PolicyWitness
	for u, v := range g.Endpoints() {
		out = append(out, PolicyWitness{Name: v.Name(), URL: u, Key: v})
	}
	if len(out) == 0 {
		return nil, ErrNoWitness
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].URL < out[j].URL
	})
	return out, nil
}

// ProbeVerdict is what a witness said about a stored checkpoint.
type ProbeVerdict int

const (
	// ProbeSame: the witness's latest checkpoint for the log is the stored one (same size and root), and its fresh
	// cosignature of it verifies under the policy's key.
	ProbeSame ProbeVerdict = iota + 1
	// ProbeAhead: the witness holds a larger checkpoint (Size) than the stored one: it cosigned records the database
	// may not hold.
	ProbeAhead
	// ProbeBehind: the witness holds a smaller checkpoint (Size) than the stored one: its state was lost or restored from
	// an older copy.
	ProbeBehind
	// ProbeFork: the witness cosigned a different tree of the stored checkpoint's size.
	ProbeFork
	// ProbeRefused: the witness refused the request for another reason (Detail): an unknown log, a log signature it does
	// not trust, a malformed checkpoint, or an answer that is not the protocol's.
	ProbeRefused
)

func (v ProbeVerdict) String() string {
	switch v {
	case ProbeSame:
		return "same"
	case ProbeAhead:
		return "ahead"
	case ProbeBehind:
		return "behind"
	case ProbeFork:
		return "fork"
	case ProbeRefused:
		return "refused"
	}
	return "unknown"
}

// ProbeResult is one witness's answer.
type ProbeResult struct {
	Verdict ProbeVerdict
	// Size is the witness's own size for the log (ProbeAhead, ProbeBehind; the stored size for ProbeSame).
	Size uint64
	// Detail is the witness's message or why its answer was not accepted.
	Detail string
}

// maxProbeAnswer bounds what is read of a witness's answer: a few cosignature lines or a short message.
const maxProbeAnswer = 16 << 10

// ProbeWitness sends the stored checkpoint stored (a signed note: the log's signature and any cosignatures) to w at its
// own size and classifies the answer. The error is a failed exchange (the witness unreachable, a timeout, a body that
// cannot be read): the caller treats it as a failure, never as agreement.
func ProbeWitness(ctx context.Context, client *http.Client, w PolicyWitness, stored []byte) (ProbeResult, error) {
	text, _, ok := bytes.Cut(stored, []byte("\n\n"))
	if !ok {
		return ProbeResult{}, errors.New("ledger: the stored checkpoint is not a signed note")
	}
	text = append(bytes.Clone(text), '\n') // a copy: text is a slice of stored
	var cp f_log.Checkpoint
	if _, err := cp.Unmarshal(text); err != nil {
		return ProbeResult{}, fmt.Errorf("ledger: the stored checkpoint: %w", err)
	}
	if client == nil {
		client = &http.Client{Timeout: DefaultWitnessTimeout}
	}
	body := fmt.Sprintf("old %d\n\n%s", cp.Size, stored)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, strings.NewReader(body))
	if err != nil {
		return ProbeResult{}, fmt.Errorf("ledger: witness %s: %w", w.Name, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("ledger: witness %s: %w", w.Name, err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeAnswer))
	if err != nil {
		return ProbeResult{}, fmt.Errorf("ledger: witness %s: reading its answer: %w", w.Name, err)
	}
	msg := strings.TrimSpace(string(answer))
	switch {
	case resp.StatusCode == http.StatusOK:
		// The cosignature must verify over the stored checkpoint's text under the key the policy names: an answer of 200 from
		// anything else (a proxy, a different witness) is not agreement.
		n, err := note.Open(append(append(append([]byte{}, text...), '\n'), answer...), note.VerifierList(w.Key))
		if err != nil {
			return ProbeResult{Verdict: ProbeRefused, Detail: "its 200 answer carries no cosignature that verifies under the policy's key: " + err.Error()}, nil
		}
		for _, s := range n.Sigs {
			if s.Name == w.Key.Name() && s.Hash == w.Key.KeyHash() {
				return ProbeResult{Verdict: ProbeSame, Size: cp.Size}, nil
			}
		}
		return ProbeResult{Verdict: ProbeRefused, Detail: "its 200 answer carries no cosignature of its key"}, nil
	case resp.StatusCode == http.StatusConflict && resp.Header.Get("Content-Type") == "text/x.tlog.size":
		size, err := strconv.ParseUint(msg, 10, 64)
		if err != nil {
			return ProbeResult{Verdict: ProbeRefused, Detail: fmt.Sprintf("its size answer %q is not a number", probeDetail(msg))}, nil
		}
		switch {
		case size > cp.Size:
			return ProbeResult{Verdict: ProbeAhead, Size: size}, nil
		case size < cp.Size:
			return ProbeResult{Verdict: ProbeBehind, Size: size}, nil
		}
		// Its size is the one sent, and still a conflict: not the protocol.
		return ProbeResult{Verdict: ProbeRefused, Detail: fmt.Sprintf("it answered 409 with its size %d, the size sent", size)}, nil
	case resp.StatusCode == http.StatusConflict:
		return ProbeResult{Verdict: ProbeFork, Size: cp.Size, Detail: probeDetail(msg)}, nil
	}
	return ProbeResult{Verdict: ProbeRefused, Detail: fmt.Sprintf("HTTP %d: %s", resp.StatusCode, probeDetail(msg))}, nil
}

// probeDetail keeps a witness's message to one short line.
func probeDetail(s string) string {
	return clipDetail(strings.Join(strings.Fields(s), " "), 200)
}
