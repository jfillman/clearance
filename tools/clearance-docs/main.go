package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"os/signal"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jfillman/clearance/tools/clearance-docs/internal/docsmcp"
)

// clearance-docs (DOC-11, experimental): the docs of this binary's release as an MCP server on stdio, for an AI
// assistant. Read-only and offline: the docs are embedded at build time (internal/docsmcp, ADR 0014). This is its own
// Go module and binary so the core imports no MCP SDK (internal/boundary).

// version is set at link time by the release build (-ldflags "-X main.version=vX.Y.Z").
var version = ""

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	args := os.Args[1:]
	if len(args) == 0 || args[0] != "mcp" {
		fmt.Fprintln(os.Stderr, "usage: clearance-docs mcp [--print-config]   (experimental)")
		os.Exit(2)
	}
	os.Exit(runDocsMCP(ctx, args[1:], os.Stdout, os.Stderr))
}

func runDocsMCP(ctx context.Context, args []string, out, errw io.Writer) int {
	flags := flag.NewFlagSet("clearance-docs mcp", flag.ContinueOnError)
	flags.SetOutput(errw)
	printConfig := flags.Bool("print-config", false, "print the JSON to add this server to an assistant's MCP configuration, then exit")
	flags.Usage = func() {
		fmt.Fprintln(errw, "usage: clearance-docs mcp [--print-config]   (experimental)")
		fmt.Fprintln(errw, "Serves the docs built into this binary to an AI assistant over MCP on stdio: search_docs, get_page,")
		fmt.Fprintln(errw, "get_schema, explain_code. Read-only; no network.")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() > 0 {
		flags.Usage()
		return 2
	}
	if *printConfig {
		return printDocsMCPConfig(out, errw)
	}
	corpus, ok := docsmcp.Embedded()
	if !ok {
		fmt.Fprintln(errw, "clearance-docs mcp: this binary was built without the docs (a plain go build). Use a release binary or image,")
		fmt.Fprintln(errw, "or run `make docs-corpus` before `go build` (see tools/clearance-docs/README.md).")
		return 1
	}
	return serveDocsMCP(ctx, corpus, &mcp.StdioTransport{}, errw)
}

// serveDocsMCP loads the docs and serves them on t until the client closes the session or ctx ends.
func serveDocsMCP(ctx context.Context, corpus iofs.FS, t mcp.Transport, errw io.Writer) int {
	idx, err := docsmcp.Load(corpus, version)
	if err != nil {
		fmt.Fprintln(errw, "clearance-docs mcp: the embedded docs do not load:", err)
		return 1
	}
	fmt.Fprintf(errw, "clearance-docs mcp (experimental): %d pages, %d codes, %d schemas of %s on stdio\n",
		len(idx.Pages), len(idx.Codes), len(idx.Schemas), idx.Tag)
	if err := docsmcp.NewServer(idx, version).Run(ctx, t); err != nil && ctx.Err() == nil {
		fmt.Fprintln(errw, "clearance-docs mcp:", err)
		return 1
	}
	return 0
}

func printDocsMCPConfig(out, errw io.Writer) int {
	exe, err := os.Executable()
	if err != nil {
		exe = "clearance-docs"
	}
	cfg := map[string]any{"mcpServers": map[string]any{docsmcp.ServerName: map[string]any{"command": exe, "args": []string{"mcp"}}}}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		fmt.Fprintln(errw, "clearance-docs mcp:", err)
		return 1
	}
	fmt.Fprintln(out, string(raw))
	return 0
}
