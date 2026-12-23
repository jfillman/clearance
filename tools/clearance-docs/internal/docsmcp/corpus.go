package docsmcp

import (
	"embed"
	"io/fs"
	"testing/fstest"
)

// The docs, compressed, that a release-style build puts in before `go build` (tools/clearance-docs/gen, ADR 0014). go:embed cannot reach
// docs/ and schemas/ from here, and a copy committed next to the docs would have to change in every docs PR, so the
// archive is made at build time, as the web UI's bundle is (internal/web). A plain `go build` embeds only the committed
// placeholder.
//
//go:embed all:corpus
var embedded embed.FS

// siteURL is the docs site. (The core's error pages' base, gate.DocsBase, is its /e/; this module imports nothing from the
// core, so the address is written out here.)
const siteURL = "https://docs.clearancehq.dev/"

// Embedded returns the docs built into this binary, laid out as the repository is (docs/, schemas/, VERSION), and
// false when the build embedded only the placeholder. The docs are embedded as one gzip-compressed tar (ADR 0014) and
// decompressed into memory here, once, at start.
func Embedded() (fs.FS, bool) {
	mem, ok, err := ReadArchive(embedded, "corpus")
	if err != nil || !ok {
		return fstest.MapFS{}, false
	}
	if _, err := fs.Stat(mem, "docs/index.md"); err != nil {
		return mem, false
	}
	return mem, true
}
