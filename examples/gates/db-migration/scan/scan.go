// Package scan reads what a Flyway run would apply: the pending migrations `flyway info -outputType=json` lists, and
// for each the kind of change its SQL makes. Both gates of this example (the CLI gate's describe command and the Go
// gate) use it, so they describe a change the same way. It decides nothing about tiers: the signed pack
// com.example.db-migration does, from the kind of each statement.
//
// The classifier is deliberately small and conservative. It reads statements, not meaning: a statement it does not
// recognise is "other" (tier 1 in the pack), and a DO block, which can run anything, is "data" updated (tier 3). A real
// gate for a team's own migrations would tighten it to what that team writes.
package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Item types of the pack, and the changes a table statement can be.
const (
	TypeTable = "table"
	TypeData  = "data"
	TypeIndex = "index"
	TypeRole  = "role"
	TypeGrant = "grant"
	TypeOther = "other"

	ChangeDropColumn    = "drop-column"
	ChangeRewriteColumn = "rewrite-column"
)

// Statement is one statement of a pending migration: the kind of item it is and what it does to it.
type Statement struct {
	// ID is unique in a change: the migration's label and the statement's place in it ("V3:2").
	ID string `json:"id"`
	// Type is the item type: table, data, index, role, grant or other.
	Type string `json:"type"`
	// Op is create, update or delete.
	Op string `json:"op"`
	// Change says what the statement does: "drop-table", "drop-column", "rewrite-column", "update", "delete", "truncate",
	// "opaque", "create-index" and so on.
	Change string `json:"change"`
	// Migration is the migration's label: "V3" for version 3, "R__accounts_view" for a repeatable one.
	Migration string `json:"migration"`
}

// Output is what the scan prints: only the statements, never the connection details Flyway reports.
type Output struct {
	Statements []Statement `json:"statements"`
}

// Runner runs a command and returns its standard output.
type Runner func(ctx context.Context, name string, args []string) ([]byte, error)

// Exec runs the command with this process's environment (Flyway reads FLYWAY_URL, FLYWAY_USER and FLYWAY_PASSWORD from
// it) and its standard error passed through.
func Exec(ctx context.Context, name string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return out.Bytes(), nil
}

// info is the part of `flyway info -outputType=json` the scan reads.
type info struct {
	Migrations []struct {
		Category    string `json:"category"`
		Version     string `json:"version"`
		Description string `json:"description"`
		State       string `json:"state"`
		Filepath    string `json:"filepath"`
	} `json:"migrations"`
}

// Pending reads `flyway info` output (as the JSON Flyway printed) and the SQL of every pending migration from dir,
// found by the file's name: Flyway prints the path as the machine that ran it sees it. A pending migration whose file is
// not in dir is an error, never a migration with no statements.
func Pending(infoJSON []byte, dir string) (*Output, error) {
	var in info
	if err := json.Unmarshal(infoJSON, &in); err != nil {
		return nil, fmt.Errorf("flyway info is not JSON: %w", err)
	}
	out := &Output{Statements: []Statement{}}
	for _, m := range in.Migrations {
		if m.State != "Pending" {
			continue
		}
		label := "V" + m.Version
		if m.Category == "Repeatable" {
			label = "R__" + strings.ReplaceAll(m.Description, " ", "_")
		}
		if m.Filepath == "" {
			return nil, fmt.Errorf("migration %s: flyway info gives no filepath", label)
		}
		sql, err := os.ReadFile(filepath.Join(dir, filepath.Base(m.Filepath)))
		if err != nil {
			return nil, fmt.Errorf("migration %s: %w", label, err)
		}
		for i, s := range Classify(string(sql)) {
			s.ID = fmt.Sprintf("%s:%d", label, i+1)
			s.Migration = label
			out.Statements = append(out.Statements, s)
		}
	}
	return out, nil
}

// Describe runs `flyway info -outputType=json` with run and scans the pending migrations in dir.
func Describe(ctx context.Context, run Runner, flyway, dir string) (*Output, error) {
	if run == nil {
		run = Exec
	}
	raw, err := run(ctx, flyway, []string{"info", "-outputType=json"})
	if err != nil {
		return nil, err
	}
	return Pending(raw, dir)
}

// Write prints the output as one JSON document.
func (o *Output) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(o)
}

// ---- the classifier ----

// Classify splits sql into statements and says what each one does. Comments and the contents of quoted strings are
// ignored. The statements' ids and migration are the caller's to fill.
func Classify(sql string) []Statement {
	var out []Statement
	for _, stmt := range split(sql) {
		out = append(out, classify(tokens(stmt)))
	}
	return out
}

// split cuts sql at semicolons outside comments, quotes and dollar quotes, and drops the comments. An unterminated
// quote or comment keeps the rest as one statement.
func split(sql string) []string {
	var stmts []string
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			stmts = append(stmts, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(sql); {
		c := sql[i]
		switch {
		case strings.HasPrefix(sql[i:], "--"):
			for i < len(sql) && sql[i] != '\n' {
				i++
			}
			cur.WriteByte(' ')
		case strings.HasPrefix(sql[i:], "/*"): // nests in PostgreSQL
			depth := 0
			for i < len(sql) {
				switch {
				case strings.HasPrefix(sql[i:], "/*"):
					depth++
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
			cur.WriteByte(' ')
		case c == '\'' || c == '"':
			end := i + 1
			for end < len(sql) {
				if sql[end] == c {
					if end+1 < len(sql) && sql[end+1] == c { // a doubled quote is a quote
						end += 2
						continue
					}
					break
				}
				end++
			}
			if c == '"' { // an identifier: keep its name as a word
				cur.WriteString(" ident ")
			} else {
				cur.WriteString(" '' ")
			}
			i = min(end+1, len(sql))
		case c == '$':
			if tag := dollarTag(sql[i:]); tag != "" {
				end := strings.Index(sql[i+len(tag):], tag)
				cur.WriteString(" $$ ")
				if end < 0 {
					i = len(sql)
				} else {
					i += len(tag) + end + len(tag)
				}
				continue
			}
			cur.WriteByte(c)
			i++
		case c == ';':
			flush()
			i++
		default:
			cur.WriteByte(c)
			i++
		}
	}
	flush()
	return stmts
}

var dollarRE = regexp.MustCompile(`^\$[A-Za-z_]*\$`)

func dollarTag(s string) string { return dollarRE.FindString(s) }

var wordRE = regexp.MustCompile(`[A-Za-z_][A-Za-z_0-9]*|\$\$|[^\sA-Za-z_0-9]`)

// tokens are the statement's words in upper case, and its punctuation one character each.
func tokens(stmt string) []string {
	ws := wordRE.FindAllString(stmt, -1)
	for i := range ws {
		ws[i] = strings.ToUpper(ws[i])
	}
	return ws
}

func has(ts []string, seq ...string) bool {
	for i := 0; i+len(seq) <= len(ts); i++ {
		ok := true
		for j, s := range seq {
			if ts[i+j] != s {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func first(ts []string, words ...string) bool {
	if len(ts) < len(words) {
		return false
	}
	for i, w := range words {
		if ts[i] != w {
			return false
		}
	}
	return true
}

// dropsColumn: ALTER TABLE ... DROP [COLUMN] name. DROP CONSTRAINT, DROP DEFAULT, DROP NOT NULL, DROP EXPRESSION and
// DROP IDENTITY (of a column) are not column drops.
func dropsColumn(ts []string) bool {
	for i, t := range ts {
		if t != "DROP" || i+1 >= len(ts) {
			continue
		}
		switch ts[i+1] {
		case "CONSTRAINT", "DEFAULT", "NOT", "EXPRESSION", "IDENTITY":
		default:
			return true
		}
	}
	return false
}

// rewritesColumn: ALTER [COLUMN] name [SET DATA] TYPE ..., which rewrites the column's values.
func rewritesColumn(ts []string) bool {
	for i := 2; i < len(ts); i++ { // ts[0:2] is ALTER TABLE
		if ts[i] != "ALTER" {
			continue
		}
		j := i + 1
		if j < len(ts) && ts[j] == "COLUMN" {
			j++
		}
		j++ // the column's name
		if j < len(ts) && (ts[j] == "TYPE" || (j+2 < len(ts) && ts[j] == "SET" && ts[j+1] == "DATA" && ts[j+2] == "TYPE")) {
			return true
		}
	}
	return false
}

func classify(ts []string) Statement {
	s := func(typ, op, change string) Statement { return Statement{Type: typ, Op: op, Change: change} }
	switch {
	case first(ts, "DROP", "TABLE"), first(ts, "DROP", "SCHEMA"), first(ts, "DROP", "DATABASE"):
		return s(TypeTable, "delete", "drop-"+strings.ToLower(ts[1]))
	case first(ts, "ALTER", "TABLE"):
		switch {
		case dropsColumn(ts):
			return s(TypeTable, "update", ChangeDropColumn)
		case rewritesColumn(ts):
			return s(TypeTable, "update", ChangeRewriteColumn)
		}
		return s(TypeTable, "update", "alter-table")
	case first(ts, "CREATE", "TABLE"), first(ts, "CREATE", "UNLOGGED", "TABLE"), first(ts, "CREATE", "TEMPORARY", "TABLE"):
		return s(TypeTable, "create", "create-table")
	case first(ts, "TRUNCATE"):
		return s(TypeData, "delete", "truncate")
	case first(ts, "DELETE"):
		return s(TypeData, "delete", "delete")
	case first(ts, "UPDATE"):
		return s(TypeData, "update", "update")
	case first(ts, "INSERT"), first(ts, "COPY"):
		return s(TypeData, "create", "insert")
	case first(ts, "DO"):
		return s(TypeData, "update", "opaque") // code Flyway cannot read: treated as a rewrite of data
	case first(ts, "CREATE", "INDEX"), first(ts, "CREATE", "UNIQUE", "INDEX"):
		return s(TypeIndex, "create", "create-index")
	case first(ts, "DROP", "INDEX"):
		return s(TypeIndex, "delete", "drop-index")
	case first(ts, "REINDEX"), first(ts, "ALTER", "INDEX"):
		return s(TypeIndex, "update", "alter-index")
	case first(ts, "CREATE", "ROLE"), first(ts, "CREATE", "USER"), first(ts, "CREATE", "GROUP"):
		return s(TypeRole, "create", "create-role")
	case first(ts, "ALTER", "ROLE"), first(ts, "ALTER", "USER"), first(ts, "ALTER", "GROUP"):
		return s(TypeRole, "update", "alter-role")
	case first(ts, "DROP", "ROLE"), first(ts, "DROP", "USER"), first(ts, "DROP", "GROUP"):
		return s(TypeRole, "delete", "drop-role")
	case first(ts, "GRANT"), first(ts, "ALTER", "DEFAULT", "PRIVILEGES"):
		return s(TypeGrant, "create", "grant")
	case first(ts, "REVOKE"):
		return s(TypeGrant, "delete", "revoke")
	}
	return s(TypeOther, "create", "statement")
}
