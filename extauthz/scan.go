package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

var errTrailing = errors.New("trailing data")

// scanPrefix reads the JSON-RPC method and params.name from the front of a body that was cut: it walks the tokens until
// they run out, so what arrived before the cut is read and nothing after it is guessed.
func scanPrefix(b []byte) (method, name string) {
	dec := json.NewDecoder(bytes.NewReader(b))
	type frame struct {
		key       string // the key this object or array is the value of
		inObject  bool
		expectKey bool
		curKey    string
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return method, name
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
			return method, name
		}
		top := &stack[n-1]
		if !top.inObject {
			continue
		}
		if top.expectKey {
			top.curKey, _ = tok.(string)
			top.expectKey = false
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

// scanTopString is the string value of a top-level key in a body that was cut, or "".
func scanTopString(b []byte, key string) string {
	dec := json.NewDecoder(bytes.NewReader(b))
	depth := 0
	expectKey, cur := false, ""
	for {
		tok, err := dec.Token()
		if err != nil || errors.Is(err, io.EOF) {
			return ""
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
			continue
		}
		expectKey = true
		if s, ok := tok.(string); ok && cur == key {
			return s
		}
	}
}
