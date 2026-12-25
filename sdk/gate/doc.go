// Package gate is the Go gate SDK (SDK-3): what a deployment gate needs to put a change through Clearance, so a gate
// author writes only what is particular to the gate. The author implements Gate (Describe and Provenance, and
// optionally Applier); the package owns everything protocol-shaped:
//
//   - the change description and its canonical hashing (the merkle/1 root, item inclusion proofs), the reference
//     implementation itself and not a copy, held to the golden vectors in schemas/vectors;
//   - registering the change (POST /v1/clearances) and waiting on it (the resumable long-poll), where a timeout or a
//     lost connection is never a decision;
//   - verifying the clearance token against the core's keys (GET /v1/keys, cached and refetched once for an unknown
//     key id) and verifying a signed grant feed with the same keys;
//   - workload sign-in: a projected Kubernetes service-account token, GitHub Actions OIDC, GitLab CI OIDC;
//   - the outage rule: the client's outage policy, then the gate's action for a known tier and hold for an unknown one,
//     or for every tier when the gate pins the core's key or requires a token, unless it already holds a valid signed
//     token for that exact change;
//   - a durable outbox for the gate's reports (deploy.outcome, deploy.readback, deploy.exception, deploy.degraded): one fsynced file per report,
//     replayed in order, never disabled.
//
// A gate, end to end:
//
//	r, err := gate.New(gate.Config{
//		Core:      gate.ClientOptions{BaseURL: url, Token: gate.ServiceAccountToken(""), Provider: "db-gate"},
//		OutboxDir: "/var/lib/db-gate/outbox",
//	})
//	if err != nil {
//		return err // no outbox, a bad URL, a looser outage table
//	}
//	res, err := r.Run(ctx, myGate) // flush the outbox, describe, register, wait, verify, Apply
//	switch {
//	case errors.Is(err, gate.ErrNoDecision): // ctx ended first: nothing was decided, nothing may land
//	case err != nil:                         // refused, malformed, or the token did not verify: nothing may land
//	case res.Proceed:                        // cleared (res.Grant.Claims), or allowed under the outage rule (res.Grant.Degraded)
//	default:                                 // decided, and not cleared: res.State says how
//	}
//
// The change description's types are aliases of the core's (internal/describe), and the client's types are aliases
// of package client's, so a value means the same thing on both sides. A description of manifest-tree or
// terraform-plan is registered through those kinds' own request shapes; a description of any other kind (one the
// core loads from a signed pack, SDK-2) is registered as the description itself. Outcome reports what an apply did
// (deploy.outcome, through the outbox) and Readback what a check of the target after it found (deploy.readback). docs/gate-sdk.md is the guide; `clearance gate` (docs/cli-gate.md) is a gate
// built on this package. Config.TrustedKeys and TrustedThumbprints pin the core's token key
// (docs/gate/trust-model.md).
//
// Stability: Beta (docs/consumers.md): usable and kept working, but the exported API may change in a minor release
// with a CHANGELOG entry and no deprecation period.
package gate
