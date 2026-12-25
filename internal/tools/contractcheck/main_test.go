package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fixture is testdata/base.json with one edit: the value at path (keys joined by "|", a number indexes a list) is
// set to the JSON value, or deleted when value is "".
func fixture(t *testing.T, edits ...[2]string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/base.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, _, err := parse(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range edits {
		steps := strings.Split(e[0], "|")
		var at any = doc
		for _, s := range steps[:len(steps)-1] {
			if list, ok := at.([]any); ok {
				at = list[int(s[0]-'0')]
			} else {
				at = object(at)[s]
			}
		}
		m, ok := at.(map[string]any)
		if !ok {
			t.Fatalf("%s: no object there", e[0])
		}
		last := steps[len(steps)-1]
		if e[1] == "" {
			if _, has := m[last]; !has {
				t.Fatalf("%s: nothing to delete", e[0])
			}
			delete(m, last)
			continue
		}
		var v any
		dec := json.NewDecoder(strings.NewReader(e[1]))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s: %v", e[0], err)
		}
		m[last] = v
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const (
	op     = "paths|/v1/things/{id}|post|"
	ask    = "components|schemas|Ask|"
	answer = "components|schemas|Answer|"
	body   = op + "requestBody|content|application/json|schema"
)

func TestClassification(t *testing.T) {
	const none, additive, breaking = "none", "additive", "breaking"
	cases := []struct {
		name, path, value, want string
	}{
		{"nothing", "info|title", `"fixture"`, none},
		{"a description", op + "summary", `"put one thing"`, none},
		{"a schema description", ask + "properties|name|description", `"its name"`, none},

		{"a route added", "paths|/v1/other", `{"get": {}}`, additive},
		{"a method added", "paths|/v1/things/{id}|get", `{}`, additive},
		{"a route removed", "paths|/v1/things/{id}", "", breaking},
		{"a method removed", "paths|/v1/things/{id}|post", "", breaking},
		{"an operationId", op + "operationId", `"other"`, breaking},
		{"the auth", op + "x-clearance-auth", `"provider"`, breaking},
		{"a higher body cap", op + "x-clearance-max-body", `2048`, additive},
		{"a lower body cap", op + "x-clearance-max-body", `512`, breaking},
		{"a role added", op + "x-clearance-roles", `["person", "auditor", "feed"]`, additive},
		{"a role removed", op + "x-clearance-roles", `["person"]`, breaking},
		{"an unknown operation key", op + "x-new", `true`, breaking},
		{"an unknown document key", "x-new", `true`, breaking},

		{"an optional parameter", op + "parameters", `[{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}, {"name": "dry", "in": "query", "required": false, "schema": {"type": "string"}}, {"name": "q", "in": "query", "required": false, "schema": {"type": "string"}}]`, additive},
		{"a required parameter", op + "parameters", `[{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}, {"name": "dry", "in": "query", "required": false, "schema": {"type": "string"}}, {"name": "q", "in": "query", "required": true, "schema": {"type": "string"}}]`, breaking},
		{"a parameter removed", op + "parameters", `[{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}]`, breaking},
		{"a parameter now required", op + "parameters|1|required", `true`, breaking},
		{"a parameter's type", op + "parameters|1|schema", `{"type": "integer"}`, breaking},

		{"an error status added", op + "responses|409", `{"description": "conflict"}`, additive},
		{"a success status added", op + "responses|202", `{"description": "later"}`, breaking},
		{"a status removed", op + "responses|400", "", breaking},
		{"a response content type", op + "responses|200|content|text/plain", `{"schema": {"type": "string"}}`, breaking},

		{"an optional request field", ask + "properties|size", `{"type": "integer"}`, additive},
		{"a required request field", ask + "required", `["name", "note"]`, breaking},
		{"a request field now optional", ask + "required", `[]`, additive},
		{"a request field removed", ask + "properties|note", "", breaking},
		{"a field named description removed", ask + "properties|description", "", breaking},
		{"a request type widened", ask + "properties|name|type", `["string", "null"]`, additive},
		{"a request type narrowed", ask + "properties|note|type", `"string"`, breaking},
		{"a request type changed", ask + "properties|name|type", `"integer"`, breaking},
		{"a request enum widened", ask + "properties|mode|enum", `["fast", "slow", "idle"]`, additive},
		{"a request enum narrowed", ask + "properties|mode|enum", `["fast"]`, breaking},
		{"a request enum dropped", ask + "properties|mode|enum", "", additive},
		{"a request enum added", ask + "properties|name|enum", `["a"]`, breaking},
		{"a request opened", ask + "additionalProperties", `true`, additive},
		{"a request bound", ask + "properties|name|maxLength", `8`, breaking},
		{"a request body widened by anyOf", body, `{"description": "either", "anyOf": [{"$ref": "#/components/schemas/Ask"}, {"$ref": "#/components/schemas/Extra"}]}`, additive},
		{"a request body widened by oneOf", body, `{"oneOf": [{"$ref": "#/components/schemas/Ask"}, {"$ref": "#/components/schemas/Extra"}]}`, breaking},
		{"an anyOf without what it was", body, `{"anyOf": [{"$ref": "#/components/schemas/Extra"}]}`, breaking},
		{"a request body's ref", body, `{"$ref": "#/components/schemas/Extra"}`, breaking},

		{"a response field", answer + "properties|more", `{"type": "string"}`, additive},
		{"a response field removed", answer + "properties|hint", "", breaking},
		{"a response field now always present", answer + "required", `["id", "state", "hint"]`, additive},
		{"a response field now optional", answer + "required", `["id"]`, breaking},
		{"a response type changed", answer + "properties|id|type", `"string"`, breaking},
		{"a response type widened", answer + "properties|hint|type", `["string", "null"]`, breaking},
		{"a response enum narrowed", answer + "properties|state|enum", `["open"]`, breaking},
		{"a response enum widened", answer + "properties|state|enum", `["open", "closed", "lost"]`, breaking},
		{"a response item type", answer + "properties|tags|items|type", `"integer"`, breaking},
		{"a response anyOf member", answer + "properties|extra|oneOf", `[{"$ref": "#/components/schemas/Extra"}, {"$ref": "#/components/schemas/Error"}, {"type": "null"}]`, breaking},
		{"an allOf member's new field", answer + "properties|both|allOf|1|properties|at", `{"type": "string"}`, additive},
		{"an allOf member's field removed", answer + "properties|both|allOf|1|properties|seq", "", breaking},
		{"a map's value type", "components|schemas|Extra|additionalProperties", `{"type": "integer"}`, breaking},

		{"a component added", "components|schemas|New", `{"type": "object"}`, additive},
		{"a component removed", "components|schemas|Error", "", breaking},
		{"a security scheme", "components|securitySchemes|bearer|scheme", `"basic"`, breaking},
		{"a record kind added", "x-clearance-record-kinds", `["a.one", "a.two", "a.three"]`, additive},
		{"a record kind removed", "x-clearance-record-kinds", `["a.one"]`, breaking},
	}
	base, _, err := parse(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			edited, _, err := parse(fixture(t, [2]string{c.path, c.value}))
			if err != nil {
				t.Fatal(err)
			}
			changes := compare(base, edited)
			got := none
			for _, ch := range changes {
				if ch.breaking {
					got = breaking
					break
				}
				got = additive
			}
			if got != c.want {
				t.Fatalf("got %s, want %s: %+v", got, c.want, changes)
			}
		})
	}
}

// A response may name another component when that one promises all that the old one did.
func TestAResponseRefToAnotherComponent(t *testing.T) {
	const (
		at      = op + "responses|200|content|application/json|schema"
		wider   = "components|schemas|Wider"
		schema  = `{"type": "object", "required": ["id", "state"], "properties": {"id": {"type": "integer"}, "state": {"type": "string", "enum": ["open", "closed"]}, "hint": {"type": "string"}, "tags": {"type": "array", "items": {"type": "string"}}, "extra": {"oneOf": [{"$ref": "#/components/schemas/Extra"}, {"type": "null"}]}, "both": {"allOf": [{"$ref": "#/components/schemas/Extra"}, {"type": "object", "required": ["seq"], "properties": {"seq": {"type": "integer"}}}]}, "more": {"type": "string"}}}`
		toWider = `{"$ref": "#/components/schemas/Wider"}`
	)
	without := func(s, part string) string {
		if !strings.Contains(schema, part) {
			t.Fatalf("the schema has no %s", part)
		}
		return strings.Replace(s, part, "", 1)
	}
	base, _, err := parse(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		edits    [][2]string
		breaking bool
	}{
		{"every field and one more", [][2]string{{wider, schema}, {at, toWider}}, false},
		{"a field missing", [][2]string{{wider, without(schema, `"hint": {"type": "string"}, `)}, {at, toWider}}, true},
		{"a field no longer always there", [][2]string{{wider, strings.Replace(schema, `["id", "state"]`, `["id"]`, 1)}, {at, toWider}}, true},
		{"a field of another type", [][2]string{{wider, strings.Replace(schema, `"integer"`, `"string"`, 1)}, {at, toWider}}, true},
		{"the old component gone", [][2]string{{wider, schema}, {at, toWider}, {"components|schemas|Answer", ""}}, true},
		{"a component that is not there", [][2]string{{at, toWider}}, true},
		{"in a request", [][2]string{{"components|schemas|Wide", `{"type": "object", "additionalProperties": false, "required": ["name"], "properties": {"name": {"type": "string"}, "mode": {"type": "string", "enum": ["fast", "slow"]}, "note": {"type": ["string", "null"]}, "description": {"type": "string"}, "size": {"type": "integer"}}}`}, {body, `{"$ref": "#/components/schemas/Wide"}`}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			edited, _, err := parse(fixture(t, c.edits...))
			if err != nil {
				t.Fatal(err)
			}
			changes := compare(base, edited)
			got := false
			for _, ch := range changes {
				got = got || ch.breaking
			}
			if len(changes) == 0 || got != c.breaking {
				t.Fatalf("breaking %v, want %v: %+v", got, c.breaking, changes)
			}
		})
	}
}

// A component both a request and a response carry is held to both.
func TestASharedComponentIsHeldToBothDirections(t *testing.T) {
	shared := [2]string{op + "responses|400|content|application/json|schema", `{"$ref": "#/components/schemas/Ask"}`}
	for _, edit := range [][2]string{
		{ask + "properties|mode|enum", `["fast", "slow", "idle"]`},
		{ask + "required", `[]`},
		{ask + "required", `["name", "note"]`},
	} {
		old, _, _ := parse(fixture(t, shared))
		new, _, _ := parse(fixture(t, shared, edit))
		changes := compare(old, new)
		if len(changes) == 0 || !changes[0].breaking {
			t.Errorf("%v: %+v, want breaking", edit, changes)
		}
	}
}

func TestJudge(t *testing.T) {
	add := []change{{}}
	brk := []change{{}, {breaking: true}}
	for _, c := range []struct {
		old, new revision
		changes  []change
		ok       bool
	}{
		{revision{1, 1, 0}, revision{1, 1, 0}, nil, true},
		{revision{1, 1, 0}, revision{1, 2, 0}, nil, true},
		{revision{1, 1, 0}, revision{1, 0, 0}, nil, false},
		{revision{1, 1, 0}, revision{1, 1, 0}, add, false},
		{revision{1, 1, 0}, revision{1, 1, 1}, add, false},
		{revision{1, 1, 0}, revision{1, 2, 0}, add, true},
		{revision{1, 1, 0}, revision{2, 0, 0}, add, true},
		{revision{1, 1, 0}, revision{1, 9, 0}, brk, false},
		{revision{1, 1, 0}, revision{2, 0, 0}, brk, true},
	} {
		if got := judge(c.old, c.new, c.changes); (got == "") != c.ok {
			t.Errorf("%s -> %s, %d changes: %q", c.old, c.new, len(c.changes), got)
		}
	}
}

// run against a real repository: equal passes, a change needs the bump, and a base it cannot read is an error.
func TestRunComparesWithTheBaseRevision(t *testing.T) {
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.com",
			"-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	write := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, contracts[0].path), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	if err := os.Mkdir(filepath.Join(root, "contract"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(fixture(t))
	git("add", ".")
	git("commit", "-qm", "base")

	check := func(want bool, says string) {
		t.Helper()
		var out bytes.Buffer
		ok, err := run(&out, root, "HEAD")
		if err != nil || ok != want || !strings.Contains(out.String(), says) {
			t.Fatalf("ok=%v err=%v, want ok=%v with %q:\n%s", ok, err, want, says, out.String())
		}
	}
	check(true, "0 change(s)")
	added := [2]string{ask + "properties|size", `{"type": "integer"}`}
	write(fixture(t, added))
	check(false, "needs a new minor revision")
	write(fixture(t, added, [2]string{"info|version", `"1.3.0"`}))
	check(true, "1.2.3 -> 1.3.0")
	write(fixture(t, [2]string{answer + "properties|hint", ""}, [2]string{"info|version", `"1.3.0"`}))
	check(false, "needs a new major revision")
	if err := os.Remove(filepath.Join(root, contracts[0].path)); err != nil {
		t.Fatal(err)
	}
	check(false, "removed")
	if _, err := run(&bytes.Buffer{}, root, "no-such-rev"); err == nil {
		t.Fatal("a base that is not there passed")
	}
}

// Each committed contract reads, and has no difference from itself.
func TestTheCommittedContractsRead(t *testing.T) {
	for _, c := range contracts {
		b, err := os.ReadFile(filepath.Join("../../..", c.path))
		if err != nil {
			t.Fatal(err)
		}
		doc, _, err := parse(b)
		if err != nil {
			t.Fatalf("%s: %v", c.path, err)
		}
		if changes := compare(doc, doc); len(changes) != 0 {
			t.Fatalf("%s: %+v", c.path, changes)
		}
	}
}
