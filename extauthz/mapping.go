package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
)

// What the adapter sends the core is a plain AuthZEN 1.0 access evaluation (the foreign profile, docs/core.md). The
// adapter only maps; every decision is the core's.

// The names the adapter gives the foreign request when the gateway's request is not one it can read. The core refuses
// each by its own rule and records the refusal.
const (
	unidentifiedSubject = "unidentified"
	unknownAction       = "unknown"
	unknownResource     = "unknown"
)

// The actions the adapter maps to.
const (
	actionToolsCall = "tools/call"
	actionModelCall = "model.call"
)

// partialBodyHeader is the header Envoy's ext_authz filter adds to the CheckRequest when the body it sent is cut at
// the filter's max_request_bytes.
const partialBodyHeader = "x-envoy-auth-partial-body"

// maxBody is the most of a body the adapter reads. A longer one is treated as truncated. It is below maxRecvMsgSize, so
// a body a little over it still arrives, and its denial is recorded at the core.
const maxBody = 1 << 20

// Evaluation is the foreign request the core is asked, and what the adapter claims about the gateway.
type Evaluation struct {
	Subject  Entity  `json:"subject"`
	Action   Action  `json:"action"`
	Resource Entity  `json:"resource"`
	Context  Context `json:"context"`

	// notUTF8 marks a tool or model call whose body is not UTF-8: it was not read, and is denied whatever the core says.
	notUTF8 bool
}

// Entity is a subject or a resource.
type Entity struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Action is the action and, for a tool call, its arguments.
type Action struct {
	Name       string     `json:"name"`
	Properties Properties `json:"properties"`
}

// Properties are the call's arguments (a JSON object, absent when the gateway sent none or only part) and whether
// they are all there. Both are the gateway's statement: the core cannot verify them.
type Properties struct {
	Args          json.RawMessage `json:"args,omitempty"`
	ArgsTruncated bool            `json:"args_truncated"`
}

// Context carries what the gateway asserts about the call. The core ignores a field it does not know.
type Context struct {
	// Gateway is the calling gateway's certificate identity when it connected over mTLS: claimed, never verified by the
	// core, and never an input to a rule.
	Gateway string `json:"gateway,omitempty"`
	// Method and Path are the HTTP request's, for the record's reader.
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
}

// Settings are the parts of the adapter's configuration the mapping reads.
type Settings struct {
	// AgentExtension is the name of the context extension (the ext_authz filter's per-route
	// check_settings.context_extensions) that names the agent. The gateway's own configuration sets it, so a client
	// cannot.
	AgentExtension string
	// AgentHeader, when set, is a request header that names the agent, for a gateway that sets it from a token it
	// verified. Empty: no header is read, since a client can send any header.
	AgentHeader string
	// ModelPaths are the path prefixes of a model call.
	ModelPaths []string
}

// DefaultModelPaths are the model APIs' paths the adapter knows.
var DefaultModelPaths = []string{"/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/messages", "/v1/responses"}

// Map turns a CheckRequest into the foreign request. gateway is the calling gateway's certificate identity ("" when it
// did not connect over mTLS). It never fails: what it cannot read becomes a request the core refuses by name.
func Map(req *authv3.CheckRequest, gateway string, s Settings) Evaluation {
	attrs := req.GetAttributes()
	httpReq := attrs.GetRequest().GetHttp()
	headers := lowerHeaders(httpReq.GetHeaders())
	ev := Evaluation{
		Subject:  Entity{Type: "identity", ID: agentOf(attrs, headers, s)},
		Action:   Action{Name: unknownAction},
		Resource: Entity{Type: "tool", ID: unknownResource},
		Context:  Context{Gateway: gateway, Method: httpReq.GetMethod(), Path: pathOnly(httpReq.GetPath())},
	}
	body := bodyOf(httpReq)
	truncated := headers[partialBodyHeader] == "true" || len(body) > maxBody || shorterThanDeclared(headers, body) ||
		cutWithoutASign(httpReq.GetSize(), body)
	if len(body) > maxBody {
		body = body[:maxBody]
	}
	ev.Action.Properties.ArgsTruncated = truncated // whatever the body is, the core is told it was cut
	// The route decides first: a body sent to a model path is a model call whatever its shape, so a JSON-RPC body cannot
	// pass a model call off as a tool call.
	// JSON is UTF-8. The decoder would replace each other byte with a three-byte U+FFFD, so the name sent to the core
	// would not be the one the server reads, and would cost three times its size while the call is held (callMemory).
	// Such a tool or model call is not read. Any other body, and a cut one, is mapped as ever. Only a gateway that sends
	// raw_body can deliver these bytes.
	invalid := !truncated && !utf8.Valid(body)
	switch {
	case isModelPath(ev.Context.Path, s.ModelPaths):
		if invalid {
			ev.notUTF8 = true
			mapModel(&ev, nil, truncated)
		} else {
			mapModel(&ev, body, truncated)
		}
	case looksLikeJSONRPC(body, truncated):
		if invalid {
			ev.notUTF8 = true
		} else {
			mapMCP(&ev, body, truncated)
		}
	}
	return ev
}

// mapMCP maps a JSON-RPC request of the Model Context Protocol: method tools/call is the action, params.name the tool
// and params.arguments the arguments. Any other method keeps its name as the action, which the core refuses
// (unsupported-action) and records.
func mapMCP(ev *Evaluation, body []byte, truncated bool) {
	if !truncated {
		top, ok := exactObject(body)
		if !ok {
			return // unparsable, or keys that repeat or differ only in case: the unknown action stands
		}
		method, ok := stringField(top, "method")
		if !ok || method == "" {
			return
		}
		ev.Action.Name = method
		if method != actionToolsCall {
			return
		}
		params, ok := exactObject(top["params"])
		if !ok {
			ev.Action.Name = unknownAction
			return
		}
		name, ok := stringField(params, "name")
		if !ok || name == "" {
			ev.Action.Name = unknownAction
			return
		}
		a := bytes.TrimSpace(params["arguments"])
		if len(a) > 0 && !noRepeatedKeys(a) {
			ev.Action.Name = unknownAction // unparsable: a repeated key in the arguments could be read either way
			return
		}
		ev.Resource.ID = name
		if len(a) > 0 && string(a) != "null" {
			ev.Action.Properties.Args = a
		}
		return
	}
	// A partial body is never mapped to its method or tool. What follows the cut can repeat "method" or "name" with
	// another value that the server reads (the last of a repeated key wins in most JSON readers), so the part that
	// arrived does not show what will run: the call maps to the unknown action, which the core refuses, and says the
	// body was cut. Fail closed: raise the filter's max_request_bytes (up to maxBody) for a route whose calls are larger.
	ev.Action.Properties.ArgsTruncated = true
}

// mapModel maps a call to a model API. The action is the vocabulary's model call, the resource the model the body
// names, and the arguments the path and the body's model name. The prompt is never sent: the core digests what it is
// given and a prompt is not an argument of a decision.
func mapModel(ev *Evaluation, body []byte, truncated bool) {
	ev.Action.Name = actionModelCall
	ev.Resource = Entity{Type: "model", ID: unknownResource}
	if !truncated {
		if top, ok := exactObject(body); ok {
			if model, ok := stringField(top, "model"); ok && model != "" {
				ev.Resource.ID = model
			}
		}
	} else {
		// A cut body's model stays unknown: what follows the cut can repeat "model" with another value that the model
		// API reads, as for an MCP call.
		ev.Action.Properties.ArgsTruncated = true
	}
	args, _ := json.Marshal(map[string]string{"path": ev.Context.Path})
	ev.Action.Properties.Args = args
}

func agentOf(attrs *authv3.AttributeContext, headers map[string]string, s Settings) string {
	if v := attrs.GetContextExtensions()[s.AgentExtension]; v != "" && s.AgentExtension != "" {
		return v
	}
	if v := attrs.GetSource().GetPrincipal(); v != "" {
		return v
	}
	if s.AgentHeader != "" {
		if v := headers[strings.ToLower(s.AgentHeader)]; v != "" {
			return v
		}
	}
	return unidentifiedSubject
}

func bodyOf(h interface {
	GetRawBody() []byte
	GetBody() string
}) []byte {
	if b := h.GetRawBody(); len(b) > 0 {
		return b
	}
	return []byte(h.GetBody())
}

func lowerHeaders(h map[string]string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[strings.ToLower(k)] = v
	}
	return out
}

// shorterThanDeclared is a second sign of a cut body: the request said it was longer than what arrived.
func shorterThanDeclared(headers map[string]string, body []byte) bool {
	n, err := strconv.Atoi(headers["content-length"])
	return err == nil && n > len(body)
}

// cutWithoutASign is a cut body with no partial-body header and no content-length to show it: some gateways
// (agentgateway over gRPC) send the size -1 (unknown), others may leave it unset (0), and a chunked request has no
// content-length. A known size longer than the body is a cut. With the size unknown (not above 0), a body that reaches
// maxBody, or a JSON object or array that ends before it is complete, is taken as cut. A gateway limit below maxBody
// that happens to cut right after a complete value cannot be seen.
func cutWithoutASign(size int64, body []byte) bool {
	if size > 0 {
		return size > int64(len(body))
	}
	if len(body) >= maxBody {
		return true
	}
	b := bytes.TrimSpace(body)
	if len(b) == 0 || (b[0] != '{' && b[0] != '[') {
		return false
	}
	var v json.RawMessage
	return errors.Is(json.NewDecoder(bytes.NewReader(b)).Decode(&v), io.ErrUnexpectedEOF)
}

func pathOnly(p string) string {
	if u, err := url.ParseRequestURI(p); err == nil {
		return u.Path
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return p[:i]
	}
	return p
}

func isModelPath(p string, prefixes []string) bool {
	for _, x := range prefixes {
		if p == x || strings.HasPrefix(p, strings.TrimSuffix(x, "/")+"/") {
			return true
		}
	}
	return false
}

// looksLikeJSONRPC reports whether the body is a JSON-RPC object. A whole body is read by its decoded member names, so
// an escaped name ("\u006asonrpc") counts; a cut body cannot be decoded, so its bytes are searched.
func looksLikeJSONRPC(b []byte, truncated bool) bool {
	if !truncated {
		o, ok := exactObject(b)
		_, has := o["jsonrpc"]
		return ok && has
	}
	b = bytes.TrimSpace(b)
	return len(b) > 0 && b[0] == '{' && bytes.Contains(b, []byte(`"jsonrpc"`))
}

// exactObject reads one JSON object, and nothing after it, into its members by their exact keys. encoding/json matches
// a struct's keys without regard to case and lets the last of a repeated key win, while the server behind the gateway
// may read the first, or only the exact key: `"name":"repo.delete","Name":"catalog.read"` would be judged as one tool
// and run as another. So an object whose keys repeat, or differ only in case, is not read (ok false).
func exactObject(b []byte) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	folded := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, _ := tok.(string)
		f, ok := foldKey(key)
		if !ok || folded[f] {
			return nil, false
		}
		folded[f] = true
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		out[key] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false // trailing data
	}
	return out, true
}

// foldKey is a key compared without regard to case. encoding/json folds keys by Unicode rules (U+017F "ſ" matches "s",
// U+212A "K" matches "k"), which strings.ToLower does not, so a key with any non-ASCII character is refused (ok false)
// rather than folded one way here and another in the server.
func foldKey(k string) (string, bool) {
	for i := 0; i < len(k); i++ {
		if k[i] >= 0x80 {
			return "", false
		}
	}
	return strings.ToLower(k), true
}

// noRepeatedKeys reports whether no object anywhere in the JSON value b names the same key twice, comparing keys by
// Unicode simple case folding (strings.EqualFold): a Go server whose field is tagged "q" reads "Q" too, and the last
// wins, so {"q":"safe","Q":"evil"} could pass a check on "q" while the server uses "evil". Non-ASCII keys are allowed
// here; they are folded, not refused.
func noRepeatedKeys(b []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	type frame struct {
		inObject  bool
		expectKey bool
		seen      map[string]bool
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return len(stack) == 0
		}
		if err != nil {
			return false
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if n := len(stack); n > 0 && stack[n-1].inObject {
					stack[n-1].expectKey = true
				}
				stack = append(stack, frame{inObject: d == '{', expectKey: d == '{', seen: map[string]bool{}})
			default:
				stack = stack[:len(stack)-1]
			}
			continue
		}
		n := len(stack)
		if n == 0 || !stack[n-1].inObject {
			continue
		}
		top := &stack[n-1]
		if top.expectKey {
			k, _ := tok.(string)
			k = unicodeFold(k)
			if top.seen[k] {
				return false
			}
			top.seen[k] = true
			top.expectKey = false
			continue
		}
		top.expectKey = true
	}
}

// unicodeFold maps each rune of k to the least rune of its simple case-folding orbit, so two keys fold to the same
// string exactly when strings.EqualFold says they match.
func unicodeFold(k string) string {
	var b strings.Builder
	for _, r := range k {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < least {
				least = f
			}
		}
		b.WriteRune(least)
	}
	return b.String()
}

// stringField is the string member key of an object read by exactObject. A member that is there but not a string is
// not ok.
func stringField(o map[string]json.RawMessage, key string) (string, bool) {
	raw, there := o[key]
	if !there {
		return "", true
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", false
	}
	return v, true
}
