package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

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
			f, ok := foldKey(cur)
			if !ok || seen[f] {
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
