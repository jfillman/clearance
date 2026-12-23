package docsmcp

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Generate's archive is reproducible (ADR 0014): the same tree gives the same corpus.tar.gz, byte for byte, even when
// the files' times and modes change between the runs.
func TestGenerateIsReproducible(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"docs/index.md":              "# Clearance\n",
		"docs/operate/upgrade.md":    "# Upgrade\n",
		"docs/errors.yaml":           "codes: []\n",
		"schemas/change.schema.json": "{}\n",
		"VERSION":                    "v0.0.0\n",
	}
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gen := func() []byte {
		dst := t.TempDir()
		if _, err := Generate(root, dst); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dst, ArchiveName))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	first := gen()
	later := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for name := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.Chtimes(p, later, later); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if second := gen(); !bytes.Equal(first, second) {
		t.Fatalf("two runs over the same tree differ: %d and %d bytes", len(first), len(second))
	}
}
