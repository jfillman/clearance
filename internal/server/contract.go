package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/schemas"
)

//go:generate go run ../../tools/contract -o ../../contract/clearance-core.json

// ContractVersion is the contract's info.version, an API revision (docs/consumers.md, "Version policy"): bumped by
// hand, the minor for each additive change (a new route, a new optional field) and the major for a breaking one.
// internal/tools/contractcheck holds a pull request to it.
const ContractVersion = "1.10.0"

// PublishedSchema is a type the contract carries as a component although no route takes it yet, because it is a
// published schema (schemas/, by its $id) that providers and SDKs build against. Its components are strict, as a
// request body's are, and TestPublishedSchemasMatchTheContract holds them equal to the schema file.
type PublishedSchema struct {
	Type   any
	Schema []byte // the schema file's bytes (package schemas)
}

// ID is the schema file's $id.
func (p PublishedSchema) ID() (string, error) {
	var s struct {
		ID string `json:"$id"`
	}
	if err := json.Unmarshal(p.Schema, &s); err != nil || s.ID == "" {
		return "", fmt.Errorf("contract: a published schema has no $id: %v", err)
	}
	return s.ID, nil
}

// PublishedSchemas: the generic change description (SDK-1). SDK-9's explain route will take it as its body.
var PublishedSchemas = []PublishedSchema{
	{describe.Description{}, schemas.ChangeDescriptionV1},
}

// ContractPath is the committed contract, relative to the module root.
const ContractPath = "contract/clearance-core.json"

// Contract is the OpenAPI 3.1 document of the core's HTTP API, generated from the route table (Routes) and, by
// reflection, the Go request and response types: a struct's JSON-tagged fields, the strictness of request bodies
// (additionalProperties false; required from a `contract:"required"` tag) and the always-present fields of
// responses (required: no omitempty).
// PlainText as a Response's Body says the answer is text/plain (a string), not JSON.
type PlainText string

func Contract() ([]byte, error) {
	g := &schemaGen{defs: map[string]any{}, strict: map[reflect.Type]bool{}, open: map[reflect.Type]bool{}}
	// Request types first: a type reachable from a request body is decoded strictly wherever it appears.
	for _, rt := range Routes() {
		if rt.Request != nil {
			g.markStrict(reflect.TypeOf(rt.Request))
		}
		for _, also := range rt.RequestAlso {
			g.markOpen(reflect.TypeOf(also))
		}
	}
	for _, p := range PublishedSchemas {
		g.markStrict(reflect.TypeOf(p.Type))
	}
	paths := map[string]any{}
	for _, rt := range Routes() {
		op := map[string]any{"operationId": rt.OperationID, "summary": rt.Summary,
			"x-clearance-auth": rt.Auth, "x-clearance-max-body": rt.MaxBody}
		switch rt.Auth {
		case AuthCredential:
			op["security"] = []any{map[string]any{"bearer": []any{}}}
			op["x-clearance-credential"] = "a packet access credential, minted by POST /v1/packets/{id}/deliveries (not an authenticator token)"
		case AuthBearer, AuthProvider:
			op["security"] = []any{map[string]any{"bearer": []any{}}}
		default:
			op["security"] = []any{}
		}
		var params []any
		for _, seg := range strings.Split(rt.Path, "/") {
			if strings.HasPrefix(seg, "{") {
				params = append(params, map[string]any{"name": strings.Trim(seg, "{}"), "in": "path", "required": true,
					"schema": map[string]any{"type": "string"}})
			}
		}
		for _, qp := range rt.Query {
			typ := "string"
			if qp.Integer {
				typ = "integer"
			}
			params = append(params, map[string]any{"name": qp.Name, "in": "query", "required": false,
				"description": qp.Description, "schema": map[string]any{"type": typ}})
		}
		if params != nil {
			op["parameters"] = params
		}
		if rt.LongPoll {
			op["x-clearance-long-poll"] = true
		}
		switch {
		case rt.Request != nil:
			body := g.schema(reflect.TypeOf(rt.Request))
			if len(rt.RequestAlso) > 0 {
				alts := []any{body}
				for _, also := range rt.RequestAlso {
					alts = append(alts, g.schema(reflect.TypeOf(also)))
				}
				body = map[string]any{"anyOf": alts, "description": rt.RequestAlsoNote}
			}
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{
				"application/json": map[string]any{"schema": body}}}
		case rt.RequestNote != "":
			op["requestBody"] = map[string]any{"required": rt.Method == "POST" && rt.RequestNote != `{"reason": string}`,
				"content": map[string]any{"application/json": map[string]any{
					"schema": map[string]any{"type": "object", "description": rt.RequestNote}}}}
		}
		resps := map[string]any{}
		for _, r := range rt.Responses {
			resp := map[string]any{"description": r.Description}
			if _, text := r.Body.(PlainText); text {
				resp["content"] = map[string]any{"text/plain": map[string]any{"schema": map[string]any{"type": "string"}}}
			} else if of, ok := r.Body.(OneOf); ok {
				alts := make([]any, 0, len(of))
				for _, b := range of {
					alts = append(alts, g.schema(reflect.TypeOf(b)))
				}
				resp["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": alts}}}
			} else if r.Body != nil {
				resp["content"] = map[string]any{"application/json": map[string]any{"schema": g.schema(reflect.TypeOf(r.Body))}}
			}
			resps[strconv.Itoa(r.Status)] = resp
		}
		if _, has := resps["501"]; rt.Decides && !has {
			resps["501"] = map[string]any{"description": "hosted-recorder mode: the core records and makes no decisions (code not-in-this-mode)",
				"content": map[string]any{"application/json": map[string]any{"schema": g.schema(reflect.TypeOf(ErrorResponse{}))}}}
		}
		op["responses"] = resps
		item, _ := paths[rt.Path].(map[string]any)
		if item == nil {
			item = map[string]any{}
			paths[rt.Path] = item
		}
		item[strings.ToLower(rt.Method)] = op
	}
	published := map[string]any{}
	for _, p := range PublishedSchemas {
		ref := g.schema(reflect.TypeOf(p.Type))["$ref"].(string)
		id, err := p.ID()
		if err != nil {
			return nil, err
		}
		published[strings.TrimPrefix(ref, "#/components/schemas/")] = id
	}
	if g.err != nil {
		return nil, g.err
	}
	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{"title": "Clearance core", "version": ContractVersion,
			"description": "The Go core's HTTP API (internal/server). Generated by tools/contract from the route table " +
				"and the Go types; do not edit. Decision ids are evidence seqs; CLEARANCE_PROVIDERS registers the " +
				"providers that may evaluate and record."},
		"paths": paths,
		"components": map[string]any{
			"schemas":         g.defs,
			"securitySchemes": map[string]any{"bearer": map[string]any{"type": "http", "scheme": "bearer"}},
		},
		"x-clearance-record-kinds": RecordKinds,
		// The components that are a published schema of schemas/, by its $id; the drift test holds them equal.
		"x-clearance-published-schemas": published,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type schemaGen struct {
	defs   map[string]any
	strict map[reflect.Type]bool
	// open are the types of a body that is read leniently (Route.RequestAlso): an object that takes members it does
	// not name, whose required members come from `contract` tags like a strict one's, and whose other members may be null.
	open map[reflect.Type]bool
	err  error
}

var (
	tTime      = reflect.TypeOf(time.Time{})
	tPyTime    = reflect.TypeOf(gate.PyTime{})
	tInt       = reflect.TypeOf(decide.Int{})
	tNumber    = reflect.TypeOf(json.Number(""))
	tRaw       = reflect.TypeOf(json.RawMessage(nil))
	tDecided   = reflect.TypeOf(gate.Decided{})
	tMarshaler = reflect.TypeOf((*json.Marshaler)(nil)).Elem()

	tForeignRequest = reflect.TypeOf(decide.ForeignRequest{})
)

// special are the types whose JSON is not their Go shape.
func (g *schemaGen) special(t reflect.Type) (map[string]any, bool) {
	switch t {
	case tTime:
		return map[string]any{"type": "string", "format": "date-time"}, true
	case tPyTime:
		return map[string]any{"type": "string", "description": "Python datetime.isoformat() of an aware time"}, true
	case tInt:
		return map[string]any{"type": "integer", "description": "exact at any size"}, true
	case tNumber:
		return map[string]any{"type": "number"}, true
	case tRaw:
		return map[string]any{}, true
	case tDecided:
		return map[string]any{"allOf": []any{g.schema(reflect.TypeOf(gate.Change{})),
			map[string]any{"type": "object", "properties": map[string]any{"audit_seq": map[string]any{"type": "integer"}},
				"required": []any{"audit_seq"}}}}, true
	}
	return nil, false
}

func (g *schemaGen) markStrict(t reflect.Type) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || g.strict[t] {
		return
	}
	if _, sp := g.special(t); sp {
		return
	}
	g.strict[t] = true
	for i := 0; i < t.NumField(); i++ {
		if f := t.Field(i); f.IsExported() {
			g.markStrict(f.Type)
		}
	}
}

// markOpen marks t and the structs reachable from it as read leniently.
func (g *schemaGen) markOpen(t reflect.Type) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || g.open[t] {
		return
	}
	if _, sp := g.special(t); sp {
		return
	}
	g.open[t] = true
	for i := 0; i < t.NumField(); i++ {
		if f := t.Field(i); f.IsExported() && f.Tag.Get("json") != "-" {
			g.markOpen(f.Type)
		}
	}
}

// nullable makes a member's schema take null too.
func nullable(s map[string]any) map[string]any {
	if len(s) == 0 {
		return s // any value
	}
	if typ, ok := s["type"].(string); ok && len(s) == 1 {
		return map[string]any{"type": []any{typ, "null"}}
	}
	if typ, ok := s["type"].([]any); ok && len(s) == 1 && slices.Contains(typ, any("null")) {
		return s
	}
	if _, ok := s["oneOf"]; ok && len(s) == 1 {
		return s // a pointer's: already one of [schema, null]
	}
	return map[string]any{"oneOf": []any{s, map[string]any{"type": "null"}}}
}

// contractTags are a field's `contract` tag, a comma list: required (a member the body must have), nonempty (a string
// that is not "") and object (a raw JSON member that is an object, or null).
func contractTags(f reflect.StructField) (required, nonEmpty, object bool) {
	for _, tag := range strings.Split(f.Tag.Get("contract"), ",") {
		switch tag {
		case "required":
			required = true
		case "nonempty":
			nonEmpty = true
		case "object":
			object = true
		}
	}
	return
}

func defName(t reflect.Type) string {
	pkg := t.PkgPath()
	if i := strings.LastIndex(pkg, "/"); i >= 0 {
		pkg = pkg[i+1:]
	}
	if pkg == "server" {
		return t.Name()
	}
	return strings.ToUpper(pkg[:1]) + pkg[1:] + t.Name()
}

func (g *schemaGen) schema(t reflect.Type) map[string]any {
	if s, ok := g.special(t); ok {
		return s
	}
	switch t.Kind() {
	case reflect.Pointer:
		inner := g.schema(t.Elem())
		if typ, ok := inner["type"].(string); ok && len(inner) == 1 {
			return map[string]any{"type": []any{typ, "null"}}
		}
		return map[string]any{"oneOf": []any{inner, map[string]any{"type": "null"}}}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.Interface:
		return map[string]any{}
	case reflect.Slice, reflect.Array:
		return map[string]any{"type": "array", "items": g.schema(t.Elem())}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": g.schema(t.Elem())}
	case reflect.Struct:
		name := defName(t)
		ref := map[string]any{"$ref": "#/components/schemas/" + name}
		if _, done := g.defs[name]; done {
			return ref
		}
		if t.Implements(tMarshaler) || reflect.PointerTo(t).Implements(tMarshaler) {
			g.fail(fmt.Errorf("contract: %s has its own MarshalJSON: describe it in schemaGen.special", t))
			return ref
		}
		g.defs[name] = map[string]any{} // a placeholder for recursion
		props := map[string]any{}
		var required []string
		g.fields(t, props, &required)
		def := map[string]any{"type": "object", "properties": props}
		if g.strict[t] {
			def["additionalProperties"] = false
		}
		if g.open[t] {
			def["additionalProperties"] = true // said, not left to the default: the core ignores a member it does not know
		}
		if t == tForeignRequest {
			// DecodeForeign: resource.id is required unless the action is an MCP protocol method (decide.ProtocolMethod).
			def["anyOf"] = []any{
				map[string]any{"required": []any{"resource"}, "properties": map[string]any{"resource": map[string]any{"type": "object",
					"required": []any{"id"}, "properties": map[string]any{"id": map[string]any{"type": "string", "minLength": 1}}}}},
				map[string]any{"properties": map[string]any{"action": map[string]any{"properties": map[string]any{"name": map[string]any{
					"type": "string", "pattern": decide.ProtocolMethodPattern, "maxLength": decide.MaxProtocolMethod}}}}},
			}
		}
		if len(required) > 0 {
			sort.Strings(required)
			def["required"] = required
		}
		g.defs[name] = def
		return ref
	}
	g.fail(fmt.Errorf("contract: no schema for %s", t))
	return map[string]any{}
}

// fields adds t's JSON fields (embedded structs flattened, as encoding/json does).
func (g *schemaGen) fields(t reflect.Type, props map[string]any, required *[]string) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			et := f.Type
			if et.Kind() == reflect.Pointer {
				et = et.Elem()
			}
			g.fields(et, props, required)
			continue
		}
		if name == "" {
			g.fail(fmt.Errorf("contract: %s.%s has no json tag", t, f.Name))
			continue
		}
		props[name] = g.schema(f.Type)
		req, nonEmpty, object := contractTags(f)
		if object {
			props[name] = map[string]any{"type": []any{"object", "null"}}
		}
		if nonEmpty {
			props[name] = map[string]any{"type": "string", "minLength": 1}
		}
		if g.open[t] && !req {
			props[name] = nullable(props[name].(map[string]any))
		}
		if e := f.Tag.Get("enum"); e != "" {
			// enum:"a,b" on a string field: the only values it takes (a oneOf can then tell its members apart by them).
			if f.Type.Kind() != reflect.String {
				g.fail(fmt.Errorf("contract: %s.%s has an enum tag but is not a string", t, f.Name))
				continue
			}
			vals := []any{}
			for _, v := range strings.Split(e, ",") {
				vals = append(vals, v)
			}
			props[name] = map[string]any{"type": "string", "enum": vals}
		}
		if m := f.Tag.Get("maxbytes"); m != "" {
			// maxbytes:"N" on a string (or *string) field: the parser refuses a value over N bytes of UTF-8. It is said in the
			// description and not as maxLength: that counts characters, and a narrower request is a breaking revision.
			n, err := strconv.Atoi(m)
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if err != nil || n < 1 || ft.Kind() != reflect.String {
				g.fail(fmt.Errorf("contract: %s.%s has a maxbytes tag that is not a length of a string", t, f.Name))
				continue
			}
			props[name].(map[string]any)["description"] = fmt.Sprintf("At most %d bytes of UTF-8; a longer value is refused.", n)
		}
		omit := strings.Contains(opts, "omitempty")
		if g.strict[t] || g.open[t] {
			if req {
				*required = append(*required, name)
			}
		} else if !omit {
			*required = append(*required, name)
		}
	}
}

func (g *schemaGen) fail(err error) {
	if g.err == nil {
		g.err = err
	}
}
