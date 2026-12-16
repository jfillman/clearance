package api

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/jfillman/clearance/internal/gate/render"
)

// redactChangeJSON is a stored change row as it is shown. A row stored before the core redacted objects[].values may
// hold a URL's login or signed query in a value; render.RedactURL hides them here, at the one place the API
// reads a change row as text. A row with no values, or whose values need no change, is returned as it is (the same
// bytes); a row that does change keeps its key order and every other byte, only the value strings are replaced. The
// stored row is not touched.
func redactChangeJSON(raw []byte) []byte {
	// Cheap skip, for every row of a page: a row with neither values nor a model-change reason, or with neither "@" nor
	// "?" (the JSON text of "&" is not looked at: the scan below reads the strings), has nothing to redact.
	hasReason := bytes.Contains(raw, []byte(`model-change`))
	if (!hasReason && !bytes.Contains(raw, []byte(`"values"`))) || (bytes.IndexByte(raw, '@') < 0 && bytes.IndexByte(raw, '?') < 0) {
		return raw
	}
	var modelReason []bool // reasons[i].rule is model-change
	if hasReason {
		var rs struct {
			Reasons []struct {
				Rule string `json:"rule"`
			} `json:"reasons"`
		}
		if json.Unmarshal(raw, &rs) == nil {
			for _, r := range rs.Reasons {
				modelReason = append(modelReason, r.Rule == "model-change")
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		arr    bool
		n      int // an array's elements begun
		key    string
		isKey  bool // an object frame that expects a key next
		hasKey bool
	}
	var stack []frame
	var out []byte
	last := 0 // raw[:last] is copied to out
	for {
		prev := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return raw // not a change row we can read: shown as stored
		}
		end := int(dec.InputOffset())
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if n := len(stack); n > 0 && stack[n-1].arr {
					stack[n-1].n++
				}
				stack = append(stack, frame{arr: t == '[', isKey: t == '{'})
			default:
				stack = stack[:len(stack)-1]
				if n := len(stack); n > 0 && !stack[n-1].arr {
					stack[n-1].isKey = true
				}
			}
			continue
		case string:
			n := len(stack)
			if n > 0 && !stack[n-1].arr && stack[n-1].isKey {
				stack[n-1].key, stack[n-1].isKey = t, false // a key
				continue
			}
			// a string value: reasons[].subject of a model-change reason
			if n == 3 && !stack[0].arr && stack[0].key == "reasons" && stack[1].arr && !stack[2].arr && stack[2].key == "subject" {
				if i := stack[1].n - 1; i >= 0 && i < len(modelReason) && modelReason[i] {
					if red := render.RedactQuoted(t); red != t {
						q := bytes.IndexByte(raw[prev:end], '"')
						enc, _ := json.Marshal(red)
						out = append(out, raw[last:prev+q]...)
						out = append(out, enc...)
						last = end
					}
				}
			}
			// a string value: objects[].values[].from or .to
			if n == 5 && !stack[0].arr && stack[0].key == "objects" && stack[1].arr && !stack[2].arr && stack[2].key == "values" &&
				stack[3].arr && !stack[4].arr && (stack[4].key == "from" || stack[4].key == "to") {
				if red := render.RedactURL(t); red != t {
					q := bytes.IndexByte(raw[prev:end], '"') // after the ":" and any space that precede the value
					enc, _ := json.Marshal(red)
					out = append(out, raw[last:prev+q]...)
					out = append(out, enc...)
					last = end
				}
			}
		}
		if n := len(stack); n > 0 && !stack[n-1].arr {
			stack[n-1].isKey = true
		}
	}
	if last == 0 {
		return raw
	}
	return append(out, raw[last:]...)
}

// redactChangeRaw is redactChangeJSON for a json.RawMessage.
func redactChangeRaw(m json.RawMessage) json.RawMessage { return json.RawMessage(redactChangeJSON(m)) }
