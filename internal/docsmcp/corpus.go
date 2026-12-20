package docsmcp

import (
	"embed"
	"io/fs"
	"strings"

	"github.com/jfillman/clearance/internal/gate"
)

// The docs a release-style build copies in before `go build` (tools/docscorpus, ADR 0014). go:embed cannot reach
// docs/ and schemas/ from here, and a copy committed next to the docs would have to change in every docs PR, so the
// copy is made at build time, as the web UI's bundle is (internal/web). A plain `go build` embeds only the committed
// placeholder.
//
//go:embed all:corpus
var embedded embed.FS

// siteURL is the docs site; the error pages' base (gate.DocsBase) is its /e/.
var siteURL = strings.TrimSuffix(gate.DocsBase, "e/")

// Embedded returns the docs built into this binary, laid out as the repository is (docs/, schemas/, VERSION), and
// false when the build embedded only the placeholder.
func Embedded() (fs.FS, bool) {
	sub, err := fs.Sub(embedded, "corpus")
	if err != nil {
		return nil, false
	}
	if _, err := fs.Stat(sub, "docs/index.md"); err != nil {
		return sub, false
	}
	return sub, true
}
