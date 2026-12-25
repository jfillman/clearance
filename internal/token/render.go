package token

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"
)

// The render statement: the core's signed word that a manifest tree is cleared for a target, for the one reader that
// renders the same tree again and again, the Argo CD plugin. A clearance token says a change may be applied, and ends at
// the change's horizon (7 days after it was cleared); a change that was applied stays cleared after that, and its app is
// still rendered on every refresh. A render statement lets a plugin with a trusted key go on rendering it.
//
// It is not a clearance token and is never accepted as one: its DSSE payloadType, which the signature covers, is another,
// so Verify refuses it, and it has no nonce, no objects and no JWT form. The core sends one only in a registration's
// answer, beside no token; it is not stored, and the signed grant feed never lists it, so no grant comes from it.

// RenderPayloadType is the statement's DSSE payloadType.
const RenderPayloadType = "application/vnd.clearance.render.v1+json"

// Render is the signed statement. Every field is required.
type Render struct {
	Issuer   string `json:"iss"`
	ChangeID string `json:"change_id"`
	TreeRoot string `json:"tree_root"`
	App      string `json:"app"`
	Env      string `json:"env"`
	Cluster  string `json:"cluster"`
	Repo     string `json:"repo"`
	Tier     int    `json:"tier"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

// Check is what SignRender and VerifyRender require of the statement itself.
func (r *Render) Check() error {
	switch {
	case r.Issuer == "" || r.ChangeID == "" || r.TreeRoot == "" || r.App == "" || r.Env == "" || r.Cluster == "" || r.Repo == "":
		return fmt.Errorf("%w: iss, change_id, tree_root, app, env, cluster and repo are required", ErrMalformed)
	case r.Tier < 0 || r.Tier > 3:
		return fmt.Errorf("%w: tier is %d", ErrMalformed, r.Tier)
	case r.IssuedAt <= 0 || r.Expires <= r.IssuedAt:
		return fmt.Errorf("%w: exp must follow iat", ErrMalformed)
	case time.Duration(r.Expires-r.IssuedAt)*time.Second > MaxLifetime:
		return fmt.Errorf("%w: a render statement lives at most %s", ErrMalformed, MaxLifetime)
	}
	return nil
}

// SignRender signs r as a DSSE envelope.
func SignRender(ctx context.Context, s Signer, r Render) (Envelope, error) {
	if err := r.Check(); err != nil {
		return Envelope{}, err
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return Envelope{}, err
	}
	return signDSSE(ctx, s, RenderPayloadType, payload)
}

// VerifyRender checks a render statement's envelope (its JSON) against keys, the issuer and the validity at now, with
// DefaultLeeway, and returns the statement. What it is for is the caller's to compare.
func VerifyRender(raw []byte, keys KeySet, issuer string, now time.Time) (*Render, error) {
	env, err := parseEnvelope(raw, RenderPayloadType)
	if err != nil {
		return nil, err
	}
	payload, err := decodeB64(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: payload is not base64", ErrMalformed)
	}
	d := sha256.Sum256(PAE(env.PayloadType, payload))
	if err := keys.verifyAny(env.Signatures, d[:]); err != nil {
		return nil, err
	}
	var r Render
	if err := strictJSON(payload, &r); err != nil {
		return nil, fmt.Errorf("%w: render statement: %v", ErrMalformed, err)
	}
	if err := r.Check(); err != nil {
		return nil, err
	}
	if issuer == "" || r.Issuer != issuer {
		return nil, fmt.Errorf("%w: %q", ErrIssuer, r.Issuer)
	}
	if !now.Before(time.Unix(r.Expires, 0).Add(DefaultLeeway)) {
		return nil, ErrExpired
	}
	if now.Add(DefaultLeeway).Before(time.Unix(r.IssuedAt, 0)) {
		return nil, ErrNotYetValid
	}
	return &r, nil
}
