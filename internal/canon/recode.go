package canon

import (
	"bytes"
	"io"
	"sort"
)

// recodeWhole is the size up to which Recode parses a value whole.
const recodeWhole = 64 << 10

// Recode writes to w the bytes Canonical gives for what Parse reads from data, without holding the parsed value: a large
// object or list is taken apart, and only a part of at most 64 KiB (or one long string) is parsed at a time. It writes
// in small pieces, so w should be buffered. After an error w may hold part of the output.
func Recode(w io.Writer, data []byte) error { return recodeAll(w, data, recodeWhole) }

func recodeAll(w io.Writer, data []byte, whole int) error {
	p := parser{s: data}
	p.ws()
	start := p.i
	if err := p.skip(); err != nil {
		return err
	}
	end := p.i
	p.ws()
	if p.i != len(p.s) {
		return p.errf("extra data")
	}
	return recode(w, data[start:end], 0, whole)
}

// skip moves past one value. In an object or a list it looks at brackets and strings only: recode reads the rest.
func (p *parser) skip() error {
	open := 0
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case '{', '[':
			open++
			p.i++
		case '}', ']':
			if open == 0 {
				return p.errf("unexpected character %q", p.s[p.i])
			}
			open--
			p.i++
		case '"':
			p.i++
			for p.i < len(p.s) && p.s[p.i] != '"' {
				if p.s[p.i] == '\\' {
					p.i++
				}
				p.i++
			}
			if p.i >= len(p.s) {
				p.i = len(p.s)
				return p.errf("unterminated string")
			}
			p.i++
		default:
			if open == 0 {
				_, err := p.value(0)
				return err
			}
			p.i++
			continue
		}
		if open == 0 {
			return nil
		}
	}
	return p.errf("unexpected end of input")
}

// recode writes the value v, which is depth deep in the document and has no space around it.
func recode(w io.Writer, v []byte, depth, whole int) error {
	p := parser{s: v}
	if len(v) <= whole || v[0] != '{' && v[0] != '[' {
		x, err := p.value(depth)
		if err != nil {
			return err
		}
		if p.i != len(v) {
			return p.errf("extra data")
		}
		var b bytes.Buffer
		if err := write(&b, x, depth); err != nil {
			return err
		}
		_, err = w.Write(b.Bytes())
		return err
	}
	if depth > MaxDepth {
		return p.errf("nesting deeper than %d", MaxDepth)
	}
	type member struct {
		key string
		val []byte
	}
	var members []member // of an object, which is written in the order of its keys
	object := v[0] == '{'
	first, last := byte('['), byte(']')
	if object {
		first, last = '{', '}'
	}
	if _, err := w.Write([]byte{first}); err != nil {
		return err
	}
	p.i++
	for n := 0; ; n++ {
		p.ws()
		if n == 0 && p.i < len(v) && p.s[p.i] == last {
			p.i++
			break
		}
		key := ""
		if object {
			if p.i >= len(v) || p.s[p.i] != '"' {
				return p.errf("expected a key")
			}
			k, err := p.str()
			if err != nil {
				return err
			}
			key = k.(string)
			p.ws()
			if p.i >= len(v) || p.s[p.i] != ':' {
				return p.errf("expected ':'")
			}
			p.i++
			p.ws()
		}
		start := p.i
		if err := p.skip(); err != nil {
			return err
		}
		val := v[start:p.i]
		if object {
			members = append(members, member{key, val})
		} else {
			if n > 0 {
				if _, err := w.Write([]byte{','}); err != nil {
					return err
				}
			}
			if err := recode(w, val, depth+1, whole); err != nil {
				return err
			}
		}
		p.ws()
		if p.i < len(v) && p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.i < len(v) && p.s[p.i] == last {
			p.i++
			break
		}
		return p.errf("expected ',' or '%c'", last)
	}
	if p.i != len(v) {
		return p.errf("extra data")
	}
	sort.SliceStable(members, func(i, j int) bool { return members[i].key < members[j].key })
	written := false
	for i, m := range members {
		if i+1 < len(members) && members[i+1].key == m.key {
			// Parse keeps the last of a key given twice, and refuses the others too when they are not JSON.
			if err := recode(io.Discard, m.val, depth+1, whole); err != nil {
				return err
			}
			continue
		}
		var b bytes.Buffer
		if written {
			b.WriteByte(',')
		}
		if err := writeString(&b, m.key); err != nil {
			return err
		}
		b.WriteByte(':')
		if _, err := w.Write(b.Bytes()); err != nil {
			return err
		}
		if err := recode(w, m.val, depth+1, whole); err != nil {
			return err
		}
		written = true
	}
	_, err := w.Write([]byte{last})
	return err
}
