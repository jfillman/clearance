package docsmcp

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// CorpusFiles lists the repository files `clearance docs mcp` serves, relative to root: every page under docs/, the
// error codes and the published schemas, and VERSION (the release the docs are cut for).
func CorpusFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".md") {
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	schemas, err := filepath.Glob(filepath.Join(root, "schemas", "*.schema.json"))
	if err != nil {
		return nil, err
	}
	for _, s := range schemas {
		files = append(files, "schemas/"+filepath.Base(s))
	}
	return append(files, "docs/errors.yaml", "VERSION"), nil
}

// Generate writes the corpus under dst (internal/docsmcp/corpus): it removes the docs/, schemas/ and VERSION a previous
// run left, then copies CorpusFiles(root). The committed placeholder stays.
func Generate(root, dst string) (int, error) {
	for _, old := range []string{"docs", "schemas", "VERSION"} {
		if err := os.RemoveAll(filepath.Join(dst, old)); err != nil {
			return 0, err
		}
	}
	files, err := CorpusFiles(root)
	if err != nil {
		return 0, err
	}
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if err != nil {
			return 0, err
		}
		out := filepath.Join(dst, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return 0, err
		}
		if err := os.WriteFile(out, raw, 0o644); err != nil {
			return 0, fmt.Errorf("%s: %w", out, err)
		}
	}
	return len(files), nil
}
