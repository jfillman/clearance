package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/vocab"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/httpjson"
	"github.com/jfillman/clearance/internal/pycompat"
)

// Body caps: server.py's MAX_BODY for a registration, _body's 64 KiB for a person's call.
const (
	MaxRegisterBody = 4 << 20
	MaxPersonBody   = 64 << 10
)

// Handler serves the gate's write routes: the check's registration and people's clear and deny.
type Handler struct {
	Svc *Service
	Log *slog.Logger
}

// Routes registers POST /v1/clearances, POST /v1/clearances/{change_id}/clear and .../deny, and a plan's
// .../outcome (G-TF-2).
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/clearances/{change_id}/outcome", h.outcome)
	mux.HandleFunc("POST /v1/clearances", h.register)
	mux.HandleFunc("POST /v1/clearances/{change_id}/clear", h.clear)
	mux.HandleFunc("POST /v1/clearances/{change_id}/deny", h.deny)
	mux.HandleFunc("POST /v1/breakglass", h.openBreakglass)
	mux.HandleFunc("POST /v1/breakglass/{id}/close", h.closeBreakglass)
	mux.HandleFunc("POST /v1/observations/{seq}/resolution", h.setResolution)
	mux.HandleFunc("POST /v1/observations/resolutions", h.setResolutions)
	mux.HandleFunc("POST /v1/clearance-policy/explain", h.explain)
}

// explain is POST /v1/clearance-policy/explain (SDK-9): a change description in, its tier and every rule that set one
// out. A person, or a delegate naming one, as for the policy read; stateless, nothing is registered or recorded.
func (h *Handler) explain(w http.ResponseWriter, r *http.Request) {
	p, ok := authn.From(r.Context())
	if !ok {
		httpjson.Write(w, http.StatusUnauthorized, map[string]any{"error": "a bearer token is required"})
		return
	}
	if !p.IsPerson() && !(r.Header.Get(vocab.Get().OnBehalfOfHeader) != "" && pycompat.MatchAny(p.ID, h.Svc.Config.Delegates)) {
		httpjson.Write(w, http.StatusForbidden, map[string]any{"error": p.ID + " is neither a person nor a delegate acting for one"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxRegisterBody+1))
	if err != nil {
		httpjson.Write(w, http.StatusBadRequest, ErrorBody{Error: "the body could not be read", Rule: "DG-DESCRIPTION"})
		return
	}
	if len(raw) > MaxRegisterBody {
		httpjson.Write(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "body too large"})
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		httpjson.Write(w, http.StatusBadRequest, ErrorBody{Error: "the body is one JSON change description", Rule: "DG-DESCRIPTION", Hint: "send one clearance.change-description/v1 JSON document"})
		return
	}
	d, err := describe.Parse(doc)
	if err != nil {
		httpjson.Write(w, http.StatusBadRequest, ErrorBody{Error: err.Error(), Rule: "DG-DESCRIPTION", Hint: "the body is a clearance.change-description/v1 (docs/change-description.md)"})
		return
	}
	out, err := h.Svc.Explain(d)
	if err != nil {
		h.fail(w, err)
		return
	}
	httpjson.Write(w, http.StatusOK, out)
}

func (h *Handler) openBreakglass(w http.ResponseWriter, r *http.Request) {
	p, ok := authn.From(r.Context())
	if !ok {
		httpjson.Write(w, http.StatusUnauthorized, map[string]any{"error": "a bearer token is required"})
		return
	}
	ctx, ok := h.withMeta(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBreakglassBody+1))
	if err != nil {
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "the body could not be read"})
		return
	}
	if len(raw) > MaxBreakglassBody {
		httpjson.Write(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "body too large"})
		return
	}
	var req BreakglassRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		msg := "the body is {reason, ttl, cluster, env, app?}"
		if err != nil {
			msg += ": " + err.Error()
		}
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": msg})
		return
	}
	out, err := h.Svc.OpenBreakglass(ctx, p, req, r.Header.Get(vocab.Get().OnBehalfOfHeader))
	if err != nil {
		h.fail(w, err)
		return
	}
	httpjson.Write(w, http.StatusOK, out)
}

func (h *Handler) closeBreakglass(w http.ResponseWriter, r *http.Request) {
	p, ok := authn.From(r.Context())
	if !ok {
		httpjson.Write(w, http.StatusUnauthorized, map[string]any{"error": "a bearer token is required"})
		return
	}
	ctx, ok := h.withMeta(w, r)
	if !ok {
		return
	}
	out, err := h.Svc.CloseBreakglass(ctx, p, r.PathValue("id"), r.Header.Get(vocab.Get().OnBehalfOfHeader))
	if err != nil {
		h.fail(w, err)
		return
	}
	httpjson.Write(w, http.StatusOK, out)
}

func (h *Handler) register(w http.ResponseWriter, r *http.Request) {
	p, ok := authn.From(r.Context())
	if !ok {
		httpjson.Write(w, http.StatusUnauthorized, map[string]any{"error": "a bearer token is required"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxRegisterBody+1))
	if err != nil {
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "the body could not be read"})
		return
	}
	if len(raw) > MaxRegisterBody {
		httpjson.Write(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "body too large"})
		return
	}
	body, err := pycompat.Decode(bytes.NewReader(raw))
	if err != nil {
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "the body is not JSON"})
		return
	}
	out, err := h.Svc.Register(r.Context(), p, body)
	if err != nil {
		h.fail(w, err)
		return
	}
	httpjson.Write(w, http.StatusOK, out)
}

func (h *Handler) clear(w http.ResponseWriter, r *http.Request) {
	p, ok := authn.From(r.Context())
	if !ok {
		httpjson.Write(w, http.StatusUnauthorized, map[string]any{"error": "a bearer token is required"})
		return
	}
	ctx, ok := h.withMeta(w, r)
	if !ok {
		return
	}
	body, status, msg := PersonBody(r)
	if status != 0 {
		httpjson.Write(w, status, map[string]any{"error": msg})
		return
	}
	// Other fields are ignored, as they were before reason existed: a delegate may send any body on a clear.
	if reason, ok := body["reason"]; ok && reason != nil {
		text, err := CheckReason(reason)
		if err != nil {
			h.fail(w, err)
			return
		}
		m := metaFrom(ctx)
		m.Reason = text
		ctx = WithCallMeta(ctx, m)
	}
	out, err := h.Svc.Clear(ctx, p, r.PathValue("change_id"), r.Header.Get(vocab.Get().OnBehalfOfHeader))
	if err != nil {
		h.fail(w, err)
		return
	}
	httpjson.Write(w, http.StatusOK, out)
}

func (h *Handler) deny(w http.ResponseWriter, r *http.Request) {
	p, ok := authn.From(r.Context())
	if !ok {
		httpjson.Write(w, http.StatusUnauthorized, map[string]any{"error": "a bearer token is required"})
		return
	}
	ctx, ok := h.withMeta(w, r)
	if !ok {
		return
	}
	body, status, msg := PersonBody(r)
	if status != 0 {
		httpjson.Write(w, status, map[string]any{"error": msg})
		return
	}
	for k := range body {
		if k != "reason" {
			httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": "unknown field " + pycompat.Repr(k)})
			return
		}
	}
	out, err := h.Svc.Deny(ctx, p, r.PathValue("change_id"), body["reason"], r.Header.Get(vocab.Get().OnBehalfOfHeader))
	if err != nil {
		h.fail(w, err)
		return
	}
	httpjson.Write(w, http.StatusOK, out)
}

func (h *Handler) fail(w http.ResponseWriter, err error) {
	var ge *Error
	var bc *BadChange
	var nv *NotVerifier
	var br *BadReport
	var fa *FreshAuthError
	switch {
	case errors.As(err, &nv):
		httpjson.Write(w, http.StatusForbidden, map[string]any{"error": nv.Message})
	case errors.As(err, &bc):
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": bc.Message})
	case errors.As(err, &br):
		httpjson.Write(w, http.StatusBadRequest, map[string]any{"error": br.Message})
	case errors.As(err, &ge):
		httpjson.Write(w, ge.Status, ErrorBody{Error: ge.Message, Rule: ge.Rule, Hint: ge.Hint})
	case errors.As(err, &fa):
		body := ErrorBody{Error: fa.Error(), Rule: RuleAuthNotFresh, MaxAge: fa.MaxAge.String(),
			Hint: "Sign in again (clearance login), then repeat the action."}
		if !fa.Missing {
			body.Age = fa.Age.Round(time.Second).String()
		}
		httpjson.Write(w, http.StatusUnauthorized, body)
	case errors.Is(err, store.ErrChainSuspect):
		if h.Log != nil {
			h.Log.Error("gate: the chain is suspect, so nothing is recorded", "error", err.Error())
		}
		httpjson.Write(w, http.StatusServiceUnavailable, map[string]any{"error": "the evidence chain failed a verification: the core records nothing; a restart does not clear this"})
	default:
		if h.Log != nil {
			h.Log.Error("gate: operation failed", "error", err.Error())
		}
		httpjson.Write(w, http.StatusInternalServerError, map[string]any{"error": "internal error"})
	}
}

// ErrorBody is a gate refusal's JSON: {"error", "rule", "hint"}.
type ErrorBody struct {
	Error string `json:"error"`
	Rule  string `json:"rule"`
	Hint  string `json:"hint"`
	// MaxAge and Age (Go durations) are on a DG-AUTH-NOT-FRESH refusal: the limit and the sign-in's age ("" when none was sent).
	MaxAge string `json:"max_age,omitempty"`
	Age    string `json:"age,omitempty"`
}

// PersonBody is server.py _body: at most 64 KiB (413), empty is {}, not JSON is 400, a non-object is {}.
func PersonBody(r *http.Request) (map[string]any, int, string) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxPersonBody+1))
	if err != nil {
		return nil, http.StatusBadRequest, "the body could not be read"
	}
	if len(raw) > MaxPersonBody {
		return nil, http.StatusRequestEntityTooLarge, "body too large"
	}
	if len(raw) == 0 {
		return map[string]any{}, 0, ""
	}
	v, err := pycompat.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, http.StatusBadRequest, "the body is not JSON"
	}
	m, ok := v.(map[string]any)
	if !ok {
		return map[string]any{}, 0, ""
	}
	return m, 0, ""
}

// withMeta is the request's context carrying what the call says about itself (CallMeta), or the 400 for a malformed
// header (false).
func (h *Handler) withMeta(w http.ResponseWriter, r *http.Request) (context.Context, bool) {
	m, err := ParseCallMeta(r.Header, h.Svc.Config.ExtraVias...)
	if err != nil {
		h.fail(w, err)
		return nil, false
	}
	return WithCallMeta(r.Context(), m), true
}
