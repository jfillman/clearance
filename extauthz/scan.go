package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// scanPrefix reads the JSON-RPC method and params.name from the front of a body that was cut: it walks the tokens until
// they run out, so what arrived before the cut is read and nothing after it is guessed. conflict is true when a key of
// the top level or of params repeats or differs from another only in case (see exactObject): the body is then not read.
func scanPrefix(b []byte) (method, name string, conflict bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	type frame struct {
		key       string // the key this object or array is the value of
		inObject  bool
		expectKey bool
		curKey    string
		seen      map[string]bool // the case-folded keys so far, at the top level and in params
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return method, name, conflict
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				key := ""
				if n := len(stack); n > 0 && stack[n-1].inObject {
					key = stack[n-1].curKey
					stack[n-1].expectKey = true
				}
				stack = append(stack, frame{key: key, inObject: d == '{', expectKey: d == '{'})
			default:
				stack = stack[:len(stack)-1]
			}
			continue
		}
		n := len(stack)
		if n == 0 {
			return method, name, conflict
		}
		top := &stack[n-1]
		if !top.inObject {
			continue
		}
		if top.expectKey {
			top.curKey, _ = tok.(string)
			top.expectKey = false
			if n == 1 || (n == 2 && top.key == "params") {
				if top.seen == nil {
					top.seen = map[string]bool{}
				}
				f := strings.ToLower(top.curKey)
				if top.seen[f] {
					return "", "", true
				}
				top.seen[f] = true
			}
			continue
		}
		top.expectKey = true
		s, isStr := tok.(string)
		if !isStr {
			continue
		}
		switch {
		case n == 1 && top.curKey == "method" && method == "":
			method = s
		case n == 2 && top.key == "params" && top.curKey == "name" && name == "":
			name = s
		}
	}
}

// scanTopString is the string value of a top-level key in a body that was cut, or "". It is "" too when a top-level key
// repeats or differs from another only in case, up to where the body was cut (see exactObject).
func scanTopString(b []byte, key string) string {
	dec := json.NewDecoder(bytes.NewReader(b))
	depth := 0
	expectKey, cur := false, ""
	seen, found := map[string]bool{}, ""
	for {
		tok, err := dec.Token()
		if err != nil || errors.Is(err, io.EOF) {
			return found
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if depth == 1 {
					expectKey = true
				}
				depth++
				if depth == 1 {
					expectKey = true
				}
			default:
				depth--
			}
			continue
		}
		if depth != 1 {
			continue
		}
		if expectKey {
			cur, _ = tok.(string)
			expectKey = false
			f := strings.ToLower(cur)
			if seen[f] {
				return ""
			}
			seen[f] = true
			continue
		}
		expectKey = true
		if s, ok := tok.(string); ok && cur == key {
			found = s
		}
	}
}
