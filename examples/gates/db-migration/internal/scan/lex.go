package scan

import "strings"

// The lexer follows PostgreSQL's lexical rules closely enough to never lose a statement: what hides a `;` or a keyword
// from PostgreSQL hides it here, and nothing else does. Where it cannot be sure (an unterminated quote or comment, a
// backslash that only a server with standard_conforming_strings off would read as an escape, a psql backslash
// command), the statement and everything after it becomes one opaque statement, which the pack holds at tier 3.
//
// Flyway also cuts a file into statements, before PostgreSQL sees it, and this package does not rely on its doing so
// the same way. Where a splitter that read a form more simply would cut at a `;` that PostgreSQL does not (a nested
// comment, an E'...' or dollar-quoted string), the statement is held: a nested comment holding `;` is opaque, and such a
// string keeps the statement from being tier 1 or 2.

type kind int

const (
	word   kind = iota // a keyword or unquoted identifier, ASCII letters upper-cased
	quoted             // a "quoted identifier"
	str                // a string: '...', E'...', $tag$...$tag$ and the other forms
	number
	punct // one character
)

type token struct {
	k kind
	v string
}

type statement struct {
	toks    []token
	opaque  bool // the lexer could not read it, or will not trust how it is cut
	fragile bool // an E'...' or dollar-quoted string holds a `;`
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 0x80 || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// isIdentPart: PostgreSQL identifiers may hold $ after their first character, so a$b$ is one name and opens no quote.
func isIdentPart(c byte) bool { return isIdentStart(c) || isDigit(c) || c == '$' }

// upperASCII upper-cases ASCII only: a non-ASCII letter that Unicode folds to an ASCII one stays part of a name.
func upperASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

// dollarTag is the dollar-quote delimiter s starts with ($$, $tag$, $a1$), or "". A tag does not start with a digit
// ($1 is a parameter) and holds no $.
func dollarTag(s string) string {
	if len(s) < 2 || s[0] != '$' {
		return ""
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '$':
			return s[:i+1]
		case isIdentStart(c), isDigit(c) && i > 1:
		default:
			return ""
		}
	}
	return ""
}

// quotedEnd is the index just after the closing quote of the text opening at s[0], or -1 when it is not closed. A
// doubled quote is a quote; with escapes, a backslash takes the next character with it.
func quotedEnd(s string, escapes bool) int {
	q := s[0]
	for i := 1; i < len(s); i++ {
		switch {
		case escapes && s[i] == '\\':
			i++
		case s[i] == q:
			if i+1 < len(s) && s[i+1] == q {
				i++
				continue
			}
			return i + 1
		}
	}
	return -1
}

// lex cuts sql into statements at the semicolons that are outside comments and quotes.
func lex(sql string) []statement {
	sql = strings.TrimPrefix(sql, "\ufeff")
	var out []statement
	var cur statement
	flush := func() {
		if len(cur.toks) > 0 || cur.opaque {
			out = append(out, cur)
		}
		cur = statement{}
	}
	add := func(k kind, v string) { cur.toks = append(cur.toks, token{k, v}) }
	giveUp := func() {
		cur.opaque = true
		flush()
	}
	for i := 0; i < len(sql); {
		c := sql[i]
		rest := sql[i:]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case strings.HasPrefix(rest, "--"):
			for i < len(sql) && sql[i] != '\n' && sql[i] != '\r' {
				i++
			}
		case strings.HasPrefix(rest, "/*"): // block comments nest
			depth, start, nested := 0, i, false
			for i < len(sql) {
				switch {
				case strings.HasPrefix(sql[i:], "/*"):
					depth++
					nested = nested || depth > 1
					i += 2
				case strings.HasPrefix(sql[i:], "*/"):
					depth--
					i += 2
				default:
					i++
				}
				if depth == 0 {
					break
				}
			}
			if depth != 0 {
				giveUp()
				return out
			}
			if nested && strings.Contains(sql[start:i], ";") {
				cur.opaque = true
			}
		case c == '\'' || c == '"':
			n := quotedEnd(rest, false)
			// With standard_conforming_strings off, \' would not close a plain string: the two readings differ.
			if n < 0 || (c == '\'' && strings.Contains(rest[:n], `\'`)) {
				giveUp()
				return out
			}
			if c == '"' {
				add(quoted, rest[:n])
			} else {
				add(str, rest[:n])
			}
			i += n
		case (c == 'e' || c == 'E') && len(rest) > 1 && rest[1] == '\'':
			n := quotedEnd(rest[1:], true)
			if n < 0 {
				giveUp()
				return out
			}
			add(str, rest[:n+1])
			cur.fragile = cur.fragile || strings.Contains(rest[:n+1], ";")
			i += n + 1
		case isIdentStart(c):
			j := i + 1
			for j < len(sql) && isIdentPart(sql[j]) {
				j++
			}
			add(word, upperASCII(sql[i:j]))
			i = j
		case isDigit(c):
			j := i + 1
			for j < len(sql) && (isDigit(sql[j]) || sql[j] == '.' || isIdentStart(sql[j])) {
				j++
			}
			add(number, sql[i:j])
			i = j
		case c == '$':
			if tag := dollarTag(rest); tag != "" {
				end := strings.Index(rest[len(tag):], tag)
				if end < 0 {
					giveUp()
					return out
				}
				n := len(tag) + end + len(tag)
				add(str, rest[:n])
				cur.fragile = cur.fragile || strings.Contains(rest[:n], ";")
				i += n
				continue
			}
			add(punct, "$")
			i++
		case c == ';':
			flush()
			i++
		case c == '\\' || c == 0:
			giveUp()
			return out
		default:
			add(punct, string(c))
			i++
		}
	}
	flush()
	return out
}
