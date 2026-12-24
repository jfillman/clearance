// Package scan reads what a Flyway run would apply: the pending migrations `flyway info -outputType=json` lists, and
// for each the kind of change its SQL makes. Both gates of this example (the CLI gate's describe command and the Go
// gate) use it, so they describe a change the same way and run Flyway the same way. It decides nothing about tiers:
// the signed pack com.example.db-migration does, from the kind of each statement.
//
// It fails toward the higher tier. Only statements it recognises as harmless are tier 1 (classify.go). What Flyway
// could run besides the migrations it scans (callbacks, placeholders, initSql, its own configuration) is refused
// (flyway.go), and Flyway is only ever given a snapshot of the files that were checked.
package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Statement is one statement of a pending migration: the kind of item it is and what it does to it.
type Statement struct {
	// ID is unique in a change: the migration's label and the statement's place in it ("V3:2").
	ID string `json:"id"`
	// Type is the item type: table, data, index, role, grant, other (recognised as harmless) or unknown.
	Type string `json:"type"`
	// Op is create, update or delete.
	Op string `json:"op"`
	// Change says what the statement does: "drop-table", "drop-column", "rewrite-table", "delete", "opaque",
	// "create-index", "unrecognised" and so on.
	Change string `json:"change"`
	// Migration is the migration's label: "V3" for version 3, "R__accounts_view" for a repeatable one.
	Migration string `json:"migration"`
}

// Output is what the scan prints: only the statements, never the connection details Flyway reports.
type Output struct {
	Statements []Statement `json:"statements"`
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

// notToApply are the states of a migration `flyway migrate` will not run now. A state that is neither one of these nor
// Pending is refused: the gate would not know whether Flyway runs it. (A changed repeatable migration has an Outdated
// row for what was applied and a Pending row for what will be.)
var notToApply = map[string]bool{"Success": true, "Out of Order": true, "Baseline": true, "Below Baseline": true, "Superseded": true,
	"Outdated": true}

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
		label := "V" + m.Version
		if m.Category == "Repeatable" {
			label = "R__" + strings.ReplaceAll(m.Description, " ", "_")
		}
		if notToApply[m.State] {
			continue
		}
		if m.State != "Pending" {
			return nil, fmt.Errorf("migration %s: flyway info says %q: resolve it before migrating through this gate", label, m.State)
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

// Write prints the output as one JSON document.
func (o *Output) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(o)
}
