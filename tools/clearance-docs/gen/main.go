// Command gen copies the docs `clearance-docs mcp` serves (docs/**/*.md, docs/errors.yaml, schemas/*.schema.json,
// VERSION) into one corpus.tar.gz in internal/docsmcp/corpus of this module, where the next `go build` embeds it (ADR 0014). Run it from
// tools/clearance-docs before a release-style build: `go run ./gen` (the repository root defaults to ../..), or
// `make docs-corpus` from the root. The Dockerfile and CI's release-style job do. The archive is ignored by git.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jfillman/clearance/tools/clearance-docs/internal/docsmcp"
)

func main() {
	root := flag.String("root", "../..", "the repository root")
	dst := flag.String("out", filepath.Join("internal", "docsmcp", "corpus"), "the corpus directory")
	flag.Parse()
	n, err := docsmcp.Generate(*root, *dst)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
	fmt.Printf("gen: %d files into %s\n", n, *dst)
}
