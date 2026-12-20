package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jfillman/clearance/tools/clearance-docs/internal/docsmcp"
)

func TestDocsMCPPrintConfig(t *testing.T) {
	var out, errw bytes.Buffer
	if code := runDocsMCP(context.Background(), []string{"--print-config"}, &out, &errw); code != 0 {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	var cfg struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(out.Bytes(), &cfg); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	s, ok := cfg.MCPServers[docsmcp.ServerName]
	if !ok || s.Command == "" || strings.Join(s.Args, " ") != "mcp" {
		t.Fatalf("config: %s", out.String())
	}
	if code := runDocsMCP(context.Background(), []string{"extra"}, &out, &errw); code != 2 {
		t.Errorf("an argument: exit %d, want 2", code)
	}
}

// A plain `go build` (this test binary included, unless tools/clearance-docs/gen ran) has only the placeholder: the command says
// so and exits 1 instead of serving nothing.
func TestDocsMCPWithoutTheCorpus(t *testing.T) {
	if _, ok := docsmcp.Embedded(); ok {
		t.Skip("this build embeds the docs corpus")
	}
	var out, errw bytes.Buffer
	if code := runDocsMCP(context.Background(), nil, &out, &errw); code != 1 || !strings.Contains(errw.String(), "built without the docs") {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
}

// serveDocsMCP over the repository's docs answers a client until the client closes.
func TestDocsMCPServes(t *testing.T) {
	st, ct := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var errw bytes.Buffer
	done := make(chan int)
	go func() { done <- serveDocsMCP(ctx, os.DirFS("../.."), st, &errw) }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "v0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "explain_code", Arguments: map[string]any{"code": "DG-PROTECTED"}})
	if err != nil || res.IsError {
		t.Fatalf("%v %+v", err, res)
	}
	cs.Close()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	if !strings.Contains(errw.String(), "(experimental)") {
		t.Errorf("stderr: %s", errw.String())
	}
}
