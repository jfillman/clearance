package docsmcp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing/fstest"
)

// CorpusFiles lists the repository files `clearance-docs mcp` serves, relative to root: every page under docs/, the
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

// ArchiveName is the compressed corpus Generate writes under the corpus directory and Embedded reads back.
const ArchiveName = "corpus.tar.gz"

// Generate writes the corpus as one gzip-compressed tar, dst/corpus.tar.gz (ADR 0014): it removes what a previous run
// left (the archive and the plain docs/, schemas/ and VERSION an older generator wrote), then archives CorpusFiles(root).
// The output is reproducible: entries are sorted, with fixed times, modes and owners, and the gzip header carries no
// name or time. The committed placeholder stays.
func Generate(root, dst string) (int, error) {
	for _, old := range []string{"docs", "schemas", "VERSION", ArchiveName} {
		if err := os.RemoveAll(filepath.Join(dst, old)); err != nil {
			return 0, err
		}
	}
	files, err := CorpusFiles(root)
	if err != nil {
		return 0, err
	}
	sort.Strings(files)
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return 0, err
	}
	tw := tar.NewWriter(zw)
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if err != nil {
			return 0, err
		}
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: f, Size: int64(len(raw)), Mode: 0o644, Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil {
			return 0, err
		}
		if _, err := tw.Write(raw); err != nil {
			return 0, err
		}
	}
	if err := tw.Close(); err != nil {
		return 0, err
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return 0, err
	}
	out := filepath.Join(dst, ArchiveName)
	if err := os.WriteFile(out, buf.Bytes(), 0o644); err != nil {
		return 0, fmt.Errorf("%s: %w", out, err)
	}
	return len(files), nil
}

// ReadArchive decompresses the corpus archive in dir of fsys into memory, laid out as the repository is. It reports
// false, with no error, when dir holds no archive (the placeholder build).
func ReadArchive(fsys fs.FS, dir string) (fs.FS, bool, error) {
	f, err := fsys.Open(path.Join(dir, ArchiveName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, false, err
	}
	defer zr.Close()
	mem := fstest.MapFS{}
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			// The tar ends before the gzip stream does: read the stream to its end, so a bad checksum or a cut trailer
			// is an error and not a corpus.
			if _, err := io.Copy(io.Discard, zr); err != nil {
				return nil, false, err
			}
			return mem, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			return nil, false, err
		}
		mem[hdr.Name] = &fstest.MapFile{Data: raw, Mode: 0o644}
	}
}
