package server

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/jfillman/clearance/internal/correlation"
)

// Trace and business correlation (OC-1, ADR 0009 decision 10). A gateway that sits in front of an agent has a trace of
// the call; the core reads its W3C `traceparent` header and, when core.correlation.businessKey names one, that one key
// of the `baggage` header, and writes them on the decision's record as the claimed fields trace_id, span_id and
// business_ref. They are the caller's word, never checked, and they are read back only by a person following a trace to a
// record: nothing here is an input of a rule, a control assertion or the engine (the engine is called before this runs
// and never sees the request's headers). A malformed header is ignored and noted in the log, never an error.

const (
	// maxBaggage bounds the baggage header the core reads (W3C Baggage: at most 8192 bytes in all).
	maxBaggage = 8192
)

// Correlation is what a request said about its trace and the business object it concerns.
type Correlation struct {
	TraceID, SpanID string
	// BusinessRef is the value recorded: the HMAC-SHA-256 (hex) of the business value, or the value itself when the
	// caller is a provider whose intent_capture is "full".
	BusinessRef string
	// BusinessRefKey is the id of the key BusinessRef was hashed with; "" when the value is kept as it is.
	BusinessRefKey string
	// Noted lists the headers that were present and ignored, for the log: "traceparent", "baggage".
	Noted []string
}

// correlationOf reads the request's correlation headers. key is core.correlation.businessKey ("" reads no baggage);
// hmacKey hashes the value (with none, no hashed value is recorded); full is whether the caller's provider records
// with intent_capture "full" (the business value itself, not its hash).
func correlationOf(h http.Header, key string, hmacKey []byte, full bool) Correlation {
	var c Correlation
	if vs := h.Values("Traceparent"); len(vs) > 0 {
		if len(vs) == 1 {
			c.TraceID, c.SpanID = parseTraceparent(vs[0])
		}
		if c.TraceID == "" {
			c.Noted = append(c.Noted, "traceparent")
		}
	}
	if key != "" {
		if vs := h.Values("Baggage"); len(vs) > 0 {
			v, ok := baggageValue(strings.Join(vs, ","), key)
			switch {
			case !ok:
			case full:
				c.BusinessRef = v
			case len(hmacKey) > 0:
				c.BusinessRef, c.BusinessRefKey = correlation.Ref(hmacKey, v), correlation.KeyID(hmacKey)
			}
			if !ok && baggageNames(vs, key) {
				c.Noted = append(c.Noted, "baggage")
			}
		}
	}
	return c
}

// fields are the record fields the correlation sets: only those the request carried.
func (c Correlation) fields(ev map[string]any) {
	if c.TraceID != "" {
		ev["trace_id"], ev["span_id"] = c.TraceID, c.SpanID
	}
	if c.BusinessRef != "" {
		ev["business_ref"] = c.BusinessRef
	}
	if c.BusinessRefKey != "" {
		ev["business_ref_key"] = c.BusinessRefKey
	}
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// parseTraceparent is W3C Trace Context level 1: version-trace_id-parent_id-flags, lowercase hex, version ff and an
// all-zero trace or span id invalid. A version above 00 may carry more fields after a further "-". "" "" when malformed.
func parseTraceparent(v string) (traceID, spanID string) {
	if len(v) < 55 || v[2] != '-' || v[35] != '-' || v[52] != '-' {
		return "", ""
	}
	ver, tid, sid, flags := v[:2], v[3:35], v[36:52], v[53:55]
	if !isLowerHex(ver, 2) || ver == "ff" || !isLowerHex(tid, 32) || !isLowerHex(sid, 16) || !isLowerHex(flags, 2) {
		return "", ""
	}
	if ver == "00" && len(v) != 55 || len(v) > 55 && v[55] != '-' {
		return "", ""
	}
	if tid == strings.Repeat("0", 32) || sid == strings.Repeat("0", 16) {
		return "", ""
	}
	return tid, sid
}

// baggageNames reports whether the header carries the key at all, so a present but unusable value is noted and an
// absent key is not.
func baggageNames(vs []string, key string) bool {
	for _, v := range vs {
		for _, m := range strings.Split(v, ",") {
			if k, _, _ := strings.Cut(m, "="); strings.TrimSpace(k) == key {
				return true
			}
		}
	}
	return false
}

// baggageValue is the value of key in a W3C baggage header: list-members "key=value;properties" split on commas, the value
// percent-decoded. False when the key is absent, the header is over 8192 bytes, or the value is empty, over 256 bytes,
// not UTF-8 or holds a control character. The first listing of the key wins.
func baggageValue(header, key string) (string, bool) {
	if len(header) > maxBaggage {
		return "", false
	}
	for _, m := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(m, "=")
		if !ok || strings.TrimSpace(k) != key {
			continue
		}
		v, _, _ = strings.Cut(v, ";") // drop the member's properties
		v, err := url.PathUnescape(strings.TrimSpace(v))
		if err != nil || !correlation.Usable(v) {
			return "", false
		}
		return v, true
	}
	return "", false
}

// correlate reads the correlation of a request from provider prov, and logs what it ignored.
func (s *Server) correlate(r *http.Request, prov *Provider) Correlation {
	c := correlationOf(r.Header, s.opt.CorrelationBusinessKey, s.opt.CorrelationHMACKey, prov != nil && prov.IntentCapture == "full")
	if len(c.Noted) > 0 {
		s.log.InfoContext(r.Context(), "evaluation: a correlation header was malformed and is ignored", "headers", c.Noted)
	}
	return c
}
