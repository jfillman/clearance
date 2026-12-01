package pg

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The records, checkpoints and attestations of a mirrored stream are immutable: no statement in the repository's code updates or
// deletes a row of those tables (docs/sync.md, What the receiver stores). Only the stream row moves.
func TestNoStatementUpdatesOrDeletesAMirroredRecordCheckpointOrAttestation(t *testing.T) {
	immutable := regexp.MustCompile(`(?is)\b(UPDATE|DELETE\s+FROM|TRUNCATE(\s+TABLE)?)\s+(ONLY\s+)?clearance_sync_(records|checkpoints|attestations)\b`)
	conflict := regexp.MustCompile(`(?is)INSERT\s+INTO\s+clearance_sync_(records|checkpoints|attestations)\b[^;]*\bON\s+CONFLICT\b[^;]*\bDO\s+UPDATE\b`)
	var scanned, withSync int
	err := filepath.Walk("../../..", func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() && (info.Name() == ".git" || info.Name() == "node_modules" || info.Name() == "web") {
			return filepath.SkipDir
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		src := string(raw)
		if strings.Contains(src, "clearance_sync_") {
			withSync++
		}
		if m := immutable.FindString(src); m != "" {
			t.Errorf("%s: %q changes a row that is immutable", path, m)
		}
		if m := conflict.FindString(src); m != "" {
			t.Errorf("%s: an insert that updates on conflict: %q", path, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 100 || withSync == 0 {
		t.Fatalf("the scan is vacuous: %d files, %d name the tables", scanned, withSync)
	}
}
