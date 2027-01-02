package receiver

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// maxIDText is how much of the audit id an event id shows. With the separator and the hash an id stays under the 256
// printable characters the core takes for source.event_id.
const maxIDText = 200

// EventID is the identity of one audit event: the audit id, "~", and a hash of what one delivery of the event has in
// common with every other and two events do not. Everything that refers to an observation uses it: the receiver's
// memory, the collector's held events, source.event_id.
//
// The audit id alone is not an identity: two requests can share it, each stage of a request is an event with the same id,
// and an aggregated API server reports the request it was passed under the id it was passed with.
//
// The hash covers the audit id as sent, the stage, both timestamps, the user and the one impersonated, the verb, the
// request URI, the response code and the object reference. It leaves the bodies out (Sanitize cuts some) and reads
// values, not bytes: a relay that writes the JSON anew, or a time with another number of zeros, gives the same id.
func EventID(item []byte) string {
	type user struct {
		Username string `json:"username"`
	}
	var e struct {
		AuditID          string `json:"auditID"`
		Stage            string `json:"stage"`
		Received         string `json:"requestReceivedTimestamp"`
		StageTimestamp   string `json:"stageTimestamp"`
		User             user   `json:"user"`
		ImpersonatedUser user   `json:"impersonatedUser"`
		Verb             string `json:"verb"`
		RequestURI       string `json:"requestURI"`
		ResponseStatus   struct {
			Code json.Number `json:"code"`
		} `json:"responseStatus"`
		ObjectRef struct {
			Resource        string `json:"resource"`
			Namespace       string `json:"namespace"`
			Name            string `json:"name"`
			UID             string `json:"uid"`
			APIGroup        string `json:"apiGroup"`
			APIVersion      string `json:"apiVersion"`
			ResourceVersion string `json:"resourceVersion"`
			Subresource     string `json:"subresource"`
		} `json:"objectRef"`
	}
	_ = json.Unmarshal(item, &e) // a field of another type is left empty; the audit id is checked before (SanitizeItems)
	o := e.ObjectRef
	// a JSON array of strings: no two different lists of values are the same bytes
	b, _ := json.Marshal([]string{e.AuditID, e.Stage, instant(e.Received), instant(e.StageTimestamp), e.User.Username,
		e.ImpersonatedUser.Username, e.Verb, e.RequestURI, e.ResponseStatus.Code.String(),
		o.Resource, o.Namespace, o.Name, o.UID, o.APIGroup, o.APIVersion, o.ResourceVersion, o.Subresource})
	return identifier(e.AuditID, b)
}

// Identifier is s when the core takes it for source.event_id (1 to 256 printable characters without spaces), and else
// its cleaned start with a hash of all of it.
func Identifier(s string) string {
	if s != "" && len(s) <= 256 && printable(s, len(s)) == s {
		return s
	}
	return identifier(s, []byte(s))
}

func identifier(text string, hashed []byte) string {
	sum := sha256.Sum256(hashed)
	return printable(text, maxIDText) + "~" + hex.EncodeToString(sum[:16])
}

// printable is at most the first n bytes of s, with "_" for each byte that is not a printable ASCII character.
func printable(s string, n int) string {
	s = s[:min(n, len(s))]
	var b strings.Builder
	for i := range len(s) {
		if c := s[i]; c > ' ' && c < 0x7f {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// instant is a timestamp in one form, whatever zone and number of digits it was written with.
func instant(s string) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	return s
}
