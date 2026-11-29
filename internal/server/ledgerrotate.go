package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/vocab"
)

// LedgerRotator rotates the evidence ledger's minted log key (ledger.Rotator).
type LedgerRotator interface {
	Rotate(ctx context.Context, req ledger.RotateRequest) (ledger.Rotation, error)
}

// LedgerKeyRotateRequest is POST /v1/ledger/keys/rotate's body. Every field is optional: an empty body {} is a routine
// rotation with the configured lead.
type LedgerKeyRotateRequest struct {
	// Emergency starts the new key signing now (no lead), for a key that may have leaked. Witnesses that have not learned
	// the new key reject its checkpoints until they do (state witness-unavailable or witness-rejected): see docs/core.md.
	Emergency bool `json:"emergency"`
	// Reason is recorded in the chain (1 to 200 printable characters); required with emergency.
	Reason string `json:"reason"`
}

// LedgerKeyRotated is POST /v1/ledger/keys/rotate's answer: the pending key, and when it takes over.
type LedgerKeyRotated struct {
	// KeyID is the new key, PreviousKeyID the key in use until NotBefore.
	KeyID         string `json:"key_id" contract:"required"`
	PreviousKeyID string `json:"previous_key_id" contract:"required"`
	// NotBefore is when the new key starts signing, and the previous key's not_after (RFC 3339, UTC).
	NotBefore string `json:"not_before" contract:"required"`
	Emergency bool   `json:"emergency" contract:"required"`
	// Supersedes is the pending key an emergency rotation replaced: it never signs, and stays listed with a zero-length period.
	Supersedes string `json:"supersedes,omitempty"`
	// Seq and Hash are the chain record (ledger.key.rotate) written before this answer.
	Seq  *int64 `json:"seq"`
	Hash string `json:"hash,omitempty"`
}

// rotateLedgerKey is POST /v1/ledger/keys/rotate: an admin starts a rotation of the minted log key. The ledger.key.rotate
// record and the key table commit together before the answer. A rotation while one is pending is 409; a core whose key is
// not minted answers 404 saying how a key from a file is rotated.
func (s *Server) rotateLedgerKey(w http.ResponseWriter, r *http.Request) {
	g := s.opt.Gate
	if g == nil {
		writeError(w, http.StatusNotFound, "this core keeps no evidence ledger key to rotate")
		return
	}
	p, ok := authn.From(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "a bearer token is required")
		return
	}
	sub, err := g.LedgerAdmin(r.Context(), p, r.Header.Get(vocab.Get().OnBehalfOfHeader))
	if err != nil {
		if !gateFail(w, err) {
			s.log.ErrorContext(r.Context(), "ledger key rotation: admin check failed", "error", err.Error())
			writeError(w, http.StatusServiceUnavailable, "the request could not be checked")
		}
		return
	}
	if s.opt.LedgerRotator == nil {
		writeError(w, http.StatusNotFound, ledger.ErrRotationNeedsMinted.Error())
		return
	}
	var req LedgerKeyRotateRequest
	if raw, ok := readBody(w, r, MaxRevokeBody); !ok {
		return
	} else if len(raw) > 0 {
		if err := strictDecode(bytes.NewReader(raw), &req); err != nil {
			writeError(w, http.StatusBadRequest, "the body is {emergency?, reason?}: "+err.Error())
			return
		}
	}
	if req.Reason != "" || req.Emergency {
		if badReason(w, req.Reason) {
			return
		}
	}
	rot, err := s.opt.LedgerRotator.Rotate(r.Context(), ledger.RotateRequest{Emergency: req.Emergency, Reason: req.Reason,
		Principal: sub.Person, Initiator: initiator(sub), Delegate: sub.Via, InitiatorVerified: sub.Via == nil})
	var pending *ledger.PendingError
	switch {
	case errors.As(err, &pending):
		writeError(w, http.StatusConflict, "a rotation is already pending: key "+pending.KeyID+" starts signing at "+
			pending.NotBefore.UTC().Format(time.RFC3339)+"; wait for it, then rotate again")
		return
	case errors.Is(err, ledger.ErrKeyLimit), errors.Is(err, ledger.ErrGenerationLimit):
		writeError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.log.ErrorContext(r.Context(), "ledger key rotation failed", "error", err.Error())
		writeError(w, http.StatusServiceUnavailable, "the rotation could not be recorded")
		return
	}
	out := LedgerKeyRotated{KeyID: rot.KeyID, PreviousKeyID: rot.PreviousKeyID, NotBefore: pycompat.ISO(rot.NotBefore), Emergency: rot.Emergency, Supersedes: rot.Supersedes, Hash: rot.Hash}
	if rot.Hash != "" {
		seq := rot.Seq
		out.Seq = &seq
	}
	writeJSON(w, http.StatusOK, out)
}
