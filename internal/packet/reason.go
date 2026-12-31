package packet

import "errors"

// Reason is why no packet was made, in one word: what `clearance packet --reason-file` writes (docs/packet.md).
type Reason string

// The reasons, the whole list. A reader takes a word it does not know as ReasonFailed, so a later release can add one.
const (
	ReasonNotRegistered Reason = "stream_not_registered" // the database has no stream of this name
	ReasonAnchored      Reason = "stream_anchored"       // the stream does not start at its first record
	ReasonDiverged      Reason = "stream_diverged"       // a checkpoint of the sender's contradicts the records held
	ReasonKeyUnlisted   Reason = "stream_key_unlisted"   // notes signed by keys not registered now, and nothing that was checked failed
	ReasonNotVerified   Reason = "stream_not_verified"   // any other problem of the stream
	ReasonFailed        Reason = "failed"                // everything else
)

// Reasons lists every reason, in the order the docs give them.
var Reasons = []Reason{ReasonNotRegistered, ReasonAnchored, ReasonDiverged, ReasonKeyUnlisted, ReasonNotVerified, ReasonFailed}

// refusal is an error that says why a stream makes no packet. Its text is the error's own.
type refusal struct {
	error
	reason Reason
}

func (r refusal) Unwrap() error { return r.error }

// recordError is a problem of a record that was read, and not of reading it.
type recordError struct{ error }

func (r recordError) Unwrap() error { return r.error }

// ReasonOf is the reason of an error of BuildStream, and ReasonFailed for any other.
func ReasonOf(err error) Reason {
	var r refusal
	if errors.As(err, &r) {
		return r.reason
	}
	return ReasonFailed
}
