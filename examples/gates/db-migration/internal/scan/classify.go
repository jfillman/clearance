package scan

// The classifier. It holds a statement at tier 1 only when it recognises the whole of it as harmless (the list in
// harmless below); an index statement is an index; what it recognises as destructive is named; everything else is
// "unknown", which the pack holds at tier 3. A new kind of statement is therefore held until a person adds it here.

// Item types of the pack.
const (
	TypeTable   = "table"
	TypeData    = "data"
	TypeIndex   = "index"
	TypeRole    = "role"
	TypeGrant   = "grant"
	TypeOther   = "other"   // recognised as harmless
	TypeUnknown = "unknown" // not recognised

	ChangeDropColumn    = "drop-column"
	ChangeRewriteColumn = "rewrite-column"
	ChangeRewriteTable  = "rewrite-table"
	ChangeOpaque        = "opaque"
	ChangeUnrecognised  = "unrecognised"
)

// Classify splits sql into statements and says what each one does. The statements' ids and migration are the
// caller's to fill.
func Classify(sql string) []Statement {
	var out []Statement
	for _, s := range lex(sql) {
		opaque := Statement{Type: TypeUnknown, Op: "update", Change: ChangeOpaque}
		if s.opaque {
			out = append(out, opaque)
			continue
		}
		st := classify(s.toks)
		if s.fragile && belowTier3(st) {
			st = opaque
		}
		out = append(out, st)
	}
	return out
}

// belowTier3 says whether the pack would hold the statement below tier 3.
func belowTier3(s Statement) bool {
	switch s.Type {
	case TypeOther, TypeIndex:
		return true
	case TypeData:
		return s.Op == "create"
	case TypeTable:
		return s.Change == "create-table" || s.Change == "add-column"
	}
	return false
}

// cursor reads a statement's tokens in order.
type cursor struct {
	t []token
	i int
}

func (c *cursor) done() bool { return c.i >= len(c.t) }

// eat consumes the given keywords or punctuation, all or none.
func (c *cursor) eat(seq ...string) bool {
	if c.i+len(seq) > len(c.t) {
		return false
	}
	for j, s := range seq {
		if t := c.t[c.i+j]; (t.k != word && t.k != punct) || t.v != s {
			return false
		}
	}
	c.i += len(seq)
	return true
}

func (c *cursor) name() bool {
	if c.done() || (c.t[c.i].k != word && c.t[c.i].k != quoted) {
		return false
	}
	c.i++
	for c.eat(".") {
		if c.done() || (c.t[c.i].k != word && c.t[c.i].k != quoted) {
			return false
		}
		c.i++
	}
	return true
}

// parens consumes one balanced parenthesised group.
func (c *cursor) parens() bool {
	if !c.eat("(") {
		return false
	}
	for depth := 1; !c.done(); c.i++ {
		if t := c.t[c.i]; t.k == punct {
			switch t.v {
			case "(":
				depth++
			case ")":
				if depth--; depth == 0 {
					c.i++
					return true
				}
			}
		}
	}
	return false
}

// literal consumes a constant: a string, a number, TRUE, FALSE or NULL. Never a function call or a cast.
func (c *cursor) literal() bool {
	c.eat("-")
	if c.done() {
		return false
	}
	if t := c.t[c.i]; t.k == str || t.k == number {
		c.i++
		return true
	}
	return c.eat("TRUE") || c.eat("FALSE") || c.eat("NULL")
}

// builtinTypes are the column types whose ADD COLUMN neither rewrites the table nor runs code. serial types are not
// here (they fill every row from a sequence), nor is any user type (a domain can carry a volatile default).
var builtinTypes = map[string]bool{"INT": true, "INTEGER": true, "BIGINT": true, "SMALLINT": true, "TEXT": true, "BOOLEAN": true,
	"BOOL": true, "TIMESTAMPTZ": true, "TIMESTAMP": true, "DATE": true, "TIME": true, "INTERVAL": true, "UUID": true, "NUMERIC": true,
	"DECIMAL": true, "VARCHAR": true, "CHAR": true, "JSONB": true, "JSON": true, "BYTEA": true, "REAL": true, "INET": true}

// addColumn: ADD [COLUMN] [IF NOT EXISTS] name type, with nothing but NULL, NOT NULL and a constant DEFAULT.
func addColumn(c *cursor) bool {
	if !c.eat("ADD") {
		return false
	}
	c.eat("COLUMN")
	c.eat("IF", "NOT", "EXISTS")
	if c.eat("CONSTRAINT") || !c.name() || c.done() || c.t[c.i].k != word || !builtinTypes[c.t[c.i].v] {
		return false
	}
	c.i++
	c.parens()
	for c.eat("[", "]") {
	}
	_ = c.eat("WITH", "TIME", "ZONE") || c.eat("WITHOUT", "TIME", "ZONE")
	for c.eat("NULL") || c.eat("NOT", "NULL") || (c.eat("DEFAULT") && c.literal()) {
	}
	return true
}

// harmless says whether the whole statement is one of the recognised harmless ones, and what it is.
func harmless(t []token) (Statement, bool) {
	c := &cursor{t: t}
	ok := func(typ, change string) (Statement, bool) {
		return Statement{Type: typ, Op: "create", Change: change}, c.done()
	}
	switch {
	case c.eat("CREATE", "TABLE"), c.eat("CREATE", "UNLOGGED", "TABLE"), c.eat("CREATE", "TEMP", "TABLE"), c.eat("CREATE", "TEMPORARY", "TABLE"):
		c.eat("IF", "NOT", "EXISTS")
		if !c.name() || !c.parens() { // AS SELECT, PARTITION OF, OF type: not recognised
			return Statement{}, false
		}
		return ok(TypeTable, "create-table")
	case c.eat("CREATE", "VIEW"): // not OR REPLACE, which changes what an existing view shows
		if !c.name() {
			return Statement{}, false
		}
		c.parens()
		if c.eat("WITH") && !c.parens() {
			return Statement{}, false
		}
		if !c.eat("AS") || c.done() {
			return Statement{}, false
		}
		c.i = len(c.t) // the query is stored, not run
		return ok(TypeOther, "create-view")
	case c.eat("INSERT", "INTO"):
		if !c.name() {
			return Statement{}, false
		}
		c.parens()
		if !c.eat("VALUES") {
			return Statement{}, false
		}
		for {
			if !c.eat("(") {
				return Statement{}, false
			}
			for c.literal() && c.eat(",") {
			}
			if !c.eat(")") {
				return Statement{}, false
			}
			if !c.eat(",") {
				break
			}
		}
		return ok(TypeData, "insert")
	case c.eat("COMMENT", "ON"):
		n := len(t)
		if n < 4 || t[n-2].k != word || t[n-2].v != "IS" || !(&cursor{t: t[n-1:]}).literal() {
			return Statement{}, false
		}
		c.i = n
		return ok(TypeOther, "comment")
	case c.eat("CREATE", "SEQUENCE"):
		c.eat("IF", "NOT", "EXISTS")
		if !c.name() {
			return Statement{}, false
		}
		for !c.done() && (c.t[c.i].k == word || c.t[c.i].k == number || c.t[c.i].v == "-" || c.t[c.i].v == ".") {
			c.i++
		}
		return ok(TypeOther, "create-sequence")
	case c.eat("CREATE", "SCHEMA"):
		c.eat("IF", "NOT", "EXISTS")
		if !c.name() {
			return Statement{}, false
		}
		return ok(TypeOther, "create-schema")
	}
	return Statement{}, false
}

func has(t []token, seq ...string) bool {
	for i := 0; i+len(seq) <= len(t); i++ {
		if (&cursor{t: t[i:]}).eat(seq...) {
			return true
		}
	}
	return false
}

func first(t []token, words ...string) bool { return (&cursor{t: t}).eat(words...) }

// dropsColumn: ALTER TABLE ... DROP [COLUMN] name. DROP CONSTRAINT, DROP DEFAULT, DROP NOT NULL, DROP EXPRESSION and
// DROP IDENTITY are not column drops.
func dropsColumn(t []token) bool {
	for i := range t {
		c := &cursor{t: t, i: i}
		if c.eat("DROP") && !c.done() && !c.eat("CONSTRAINT") && !c.eat("DEFAULT") && !c.eat("NOT") && !c.eat("EXPRESSION") && !c.eat("IDENTITY") {
			return true
		}
	}
	return false
}

// rewritesColumn: ALTER [COLUMN] name [SET DATA] TYPE ..., which rewrites the column's values.
func rewritesColumn(t []token) bool {
	for i := 2; i < len(t); i++ { // t[0:2] is ALTER TABLE
		c := &cursor{t: t, i: i}
		if !c.eat("ALTER") {
			continue
		}
		c.eat("COLUMN")
		if c.name() && (c.eat("TYPE") || c.eat("SET", "DATA", "TYPE")) {
			return true
		}
	}
	return false
}

// addsColumnsOnly: ALTER TABLE name ADD ..., ADD ..., every action a harmless one.
func addsColumnsOnly(t []token) bool {
	c := &cursor{t: t}
	if !c.eat("ALTER", "TABLE") {
		return false
	}
	c.eat("IF", "EXISTS")
	c.eat("ONLY")
	if !c.name() {
		return false
	}
	c.eat("*")
	for {
		if !addColumn(c) {
			return false
		}
		if !c.eat(",") {
			return c.done()
		}
	}
}

func classify(t []token) Statement {
	s := func(typ, op, change string) Statement { return Statement{Type: typ, Op: op, Change: change} }
	unknown := s(TypeUnknown, "update", ChangeUnrecognised)
	switch {
	// ---- destructive or privileged: named ----
	case first(t, "DROP", "TABLE"):
		return s(TypeTable, "delete", "drop-table")
	case first(t, "DROP", "SCHEMA"):
		return s(TypeTable, "delete", "drop-schema")
	case first(t, "DROP", "DATABASE"):
		return s(TypeTable, "delete", "drop-database")
	case first(t, "TRUNCATE"):
		return s(TypeData, "delete", "truncate")
	case first(t, "DELETE"):
		return s(TypeData, "delete", "delete")
	case first(t, "UPDATE"):
		return s(TypeData, "update", "update")
	case first(t, "DO"):
		return s(TypeData, "update", ChangeOpaque) // code the gate cannot read
	case first(t, "VACUUM") && has(t, "FULL"), first(t, "CLUSTER"):
		return s(TypeTable, "update", ChangeRewriteTable)
	case first(t, "CREATE", "ROLE"), first(t, "CREATE", "USER"), first(t, "CREATE", "GROUP"):
		return s(TypeRole, "create", "create-role")
	case first(t, "ALTER", "ROLE"), first(t, "ALTER", "USER"), first(t, "ALTER", "GROUP"):
		return s(TypeRole, "update", "alter-role")
	case first(t, "DROP", "ROLE"), first(t, "DROP", "USER"), first(t, "DROP", "GROUP"):
		return s(TypeRole, "delete", "drop-role")
	case first(t, "GRANT"), first(t, "ALTER", "DEFAULT", "PRIVILEGES"):
		return s(TypeGrant, "create", "grant")
	case first(t, "REVOKE"):
		return s(TypeGrant, "delete", "revoke")
	case first(t, "ALTER", "TABLE"):
		switch {
		case dropsColumn(t):
			return s(TypeTable, "update", ChangeDropColumn)
		case rewritesColumn(t):
			return s(TypeTable, "update", ChangeRewriteColumn)
		case has(t, "OWNER", "TO"):
			return s(TypeGrant, "update", "change-owner")
		case has(t, "DISABLE", "ROW", "LEVEL", "SECURITY"), has(t, "NO", "FORCE", "ROW", "LEVEL", "SECURITY"):
			return s(TypeGrant, "update", "disable-row-security")
		case has(t, "SET", "LOGGED"), has(t, "SET", "UNLOGGED"):
			return s(TypeTable, "update", ChangeRewriteTable)
		case addsColumnsOnly(t):
			return s(TypeTable, "update", "add-column")
		case has(t, "DEFAULT"): // a volatile default, or anything this does not read as a constant, rewrites the table
			return s(TypeTable, "update", ChangeRewriteTable)
		}
		return unknown
	case first(t, "ALTER") && has(t, "OWNER", "TO"):
		return s(TypeGrant, "update", "change-owner")

	// ---- indexes ----
	case has(t, "CASCADE") && (first(t, "DROP") || first(t, "ALTER")):
		return unknown
	case first(t, "CREATE", "INDEX"), first(t, "CREATE", "UNIQUE", "INDEX"):
		return s(TypeIndex, "create", "create-index")
	case first(t, "DROP", "INDEX"):
		return s(TypeIndex, "delete", "drop-index")
	case first(t, "REINDEX"), first(t, "ALTER", "INDEX"):
		return s(TypeIndex, "update", "alter-index")
	}
	if st, ok := harmless(t); ok {
		return st
	}
	return unknown
}
