package pg

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// SQLSTATE 54000 is an id too long to index only when it names an index over an id, or an index row.
func TestIDTooLong(t *testing.T) {
	for name, c := range map[string]struct {
		code, constraint, file, message, want string
	}{
		"a named index":       {"54000", "clearance_evidence_event", "nbtutils.c", "index row size 4200 exceeds btree version 4 maximum 2704", "source.event_id is too long to index"},
		"no index named":      {"54000", "", "indextuple.c", "index row requires 100016 bytes, maximum size is 8191", "an identifier is too long to index"},
		"no index, in German": {"54000", "", "indextuple.c", "Indexzeile benötigt 100016 Bytes, Maximalgröße ist 8191", "an identifier is too long to index"},
		"another limit":       {"54000", "", "jsonb_util.c", "total size of jsonb object elements exceeds the maximum", ""},
		"another code":        {"23505", "clearance_evidence_session", "nbtinsert.c", "duplicate key", ""},
		"another code, a row": {"53200", "", "indextuple.c", "index row out of memory", ""},
	} {
		err := fmt.Errorf("wrapped: %w", &pgconn.PgError{Code: c.code, ConstraintName: c.constraint, File: c.file, Message: c.message})
		got := ""
		if long := idTooLong(err); long != nil {
			got = long.Error()
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if idTooLong(errors.New("54000")) != nil {
		t.Error("an error that is not the database's")
	}
}

// Every index of MapIndexes over a session or task id gives the field its name, so a new one cannot be forgotten.
func TestEveryIDIndexNamesItsField(t *testing.T) {
	seen := 0
	for _, ix := range MapIndexes {
		_, keys, _ := strings.Cut(ix.DDL, " ON clearance_evidence ")
		keys, _, _ = strings.Cut(keys, "WHERE")
		for _, id := range []string{"session", "task_id"} {
			if strings.Contains(keys, "(record->>'"+id+"')") {
				seen++
				if indexedIDs[ix.Name] != id {
					t.Errorf("%s: field %q, want %q", ix.Name, indexedIDs[ix.Name], id)
				}
			}
		}
	}
	if seen < 3 {
		t.Errorf("%d indexes over a session or task id found, want at least 3", seen)
	}
}
