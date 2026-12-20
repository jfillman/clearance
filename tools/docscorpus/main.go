// Command docscorpus copies the docs `clearance docs mcp` serves (docs/**/*.md, docs/errors.yaml,
// schemas/*.schema.json, VERSION) into internal/docsmcp/corpus, where the next `go build ./cmd/clearance` embeds them
// (ADR 0014). Run it from the repository root before a release-style build: `make docs-corpus`, the Dockerfile and
// CI's release-style job do. The copy is ignored by git.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/jfillman/clearance/internal/docsmcp"
)

func main() {
	root := flag.String("root", ".", "the repository root")
	flag.Parse()
	n, err := docsmcp.Generate(*root, filepath.Join(*root, "internal", "docsmcp", "corpus"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "docscorpus:", err)
		os.Exit(1)
	}
	fmt.Printf("docscorpus: %d files into internal/docsmcp/corpus\n", n)
}
