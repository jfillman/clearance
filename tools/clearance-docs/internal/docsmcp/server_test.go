package docsmcp

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const repoRoot = "../../../.."

// loadRepo reads the docs straight from the repository: the same files tools/clearance-docs/gen copies into a release build.
func loadRepo(t *testing.T) *Index {
	t.Helper()
	idx, err := Load(os.DirFS(repoRoot), "")
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

// connect runs the server over an in-memory transport and returns a client session, as an assistant would hold.
func connect(t *testing.T, s *mcp.Server) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	if _, err := s.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "v0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

func text(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func structured[T any](t *testing.T, res *mcp.CallToolResult) T {
	t.Helper()
	var out T
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// exercise is DOC-11's Done-when 1, against any client session: the four tools are listed, and a page, a schema and a
// code come back; "protected environments" finds the protection page first.
func exercise(t *testing.T, cs *mcp.ClientSession) {
	t.Helper()
	ctx := context.Background()
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint {
			t.Errorf("%s: not marked read-only and closed-world: %+v", tool.Name, tool.Annotations)
		}
	}
	sort.Strings(names)
	if got := strings.Join(names, " "); got != "explain_code get_page get_schema search_docs" {
		t.Fatalf("tools: %s", got)
	}
	t.Logf("tools/list: %s", strings.Join(names, ", "))

	res := call(t, cs, "search_docs", map[string]any{"query": "protected environments"})
	found := structured[SearchOut](t, res)
	if res.IsError || len(found.Results) == 0 || found.Results[0].Path != "gate/exceptions.md" {
		t.Fatalf("search_docs(protected environments): %s", text(res))
	}
	for i, h := range found.Results[:min(3, len(found.Results))] {
		t.Logf("search_docs(protected environments) #%d: %s [%s] score %.1f", i+1, h.Path, h.Heading, h.Score)
	}

	res = call(t, cs, "get_page", map[string]any{"path": found.Results[0].Path})
	page := structured[PageOut](t, res)
	if res.IsError || !strings.Contains(page.Title, "protected environments") || !strings.Contains(text(res), "## ") {
		t.Fatalf("get_page: %.300s", text(res))
	}
	t.Logf("get_page(%s): %q, %d bytes of Markdown, %s", page.Path, page.Title, len(page.Markdown), page.URL)
	res = call(t, cs, "get_page", map[string]any{"path": "/gate/exceptions/", "depth": 1})
	if p := structured[PageOut](t, res); res.IsError || p.Markdown != "" || p.Brief != "" || p.Summary == "" {
		t.Fatalf("get_page depth 1: %s", text(res))
	}
	res = call(t, cs, "get_page", map[string]any{"path": "gate/exceptions", "depth": 2})
	if p := structured[PageOut](t, res); res.IsError || p.Markdown != "" || p.Brief == "" || len(p.Headings) == 0 {
		t.Fatalf("get_page depth 2: %s", text(res))
	}

	res = call(t, cs, "get_schema", map[string]any{"name": "evidence"})
	var schema map[string]any
	if res.IsError || json.Unmarshal([]byte(text(res)), &schema) != nil || schema["$id"] == nil {
		t.Fatalf("get_schema(evidence): %.300s", text(res))
	}
	t.Logf("get_schema(evidence): $id %v, %d bytes", schema["$id"], len(text(res)))

	res = call(t, cs, "explain_code", map[string]any{"code": "dg-protected"})
	code := structured[CodeOut](t, res)
	if res.IsError || code.Code != "DG-PROTECTED" || code.Fix == "" || !strings.HasSuffix(code.URL, "/e/DG-PROTECTED/") {
		t.Fatalf("explain_code(DG-PROTECTED): %s", text(res))
	}
	t.Logf("explain_code(DG-PROTECTED): %s", code.Meaning)

	// Misses are tool errors that say what exists, not protocol errors.
	for _, miss := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"get_page", map[string]any{"path": "no/such-page"}, "no page"},
		{"get_page", map[string]any{"path": "index.md", "depth": 4}, "depth is 1, 2 or 3"},
		{"get_schema", map[string]any{"name": "nope"}, "evidence"},
		{"explain_code", map[string]any{"code": "DG-NOPE"}, "no code"},
	} {
		if res := call(t, cs, miss.tool, miss.args); !res.IsError || !strings.Contains(text(res), miss.want) {
			t.Errorf("%s(%v): want an error with %q, got %s", miss.tool, miss.args, miss.want, text(res))
		}
	}
}

// TestDocsMCPClient: DOC-11 Done-when 1 over the repository's docs.
func TestDocsMCPClient(t *testing.T) {
	exercise(t, connect(t, NewServer(loadRepo(t), "v0.0.0-test")))
}

// TestEveryPageLoads: every page has a title and its DOC-1 summary, every schema an $id, and errors.yaml its codes,
// so a docs change that breaks the server's reading fails here and not in a release binary.
func TestEveryPageLoads(t *testing.T) {
	idx := loadRepo(t)
	for _, p := range idx.Pages {
		if p.Summary == "" || p.Depth == 0 || len(p.Sections) == 0 {
			t.Errorf("%s: summary %q depth %d sections %d", p.Path, p.Summary, p.Depth, len(p.Sections))
		}
		if got, ok := idx.Page(p.Path); !ok || got != p {
			t.Errorf("%s: not found by its own path", p.Path)
		}
	}
	if len(idx.Codes) < 50 || len(idx.Schemas) < 5 {
		t.Errorf("%d codes, %d schemas", len(idx.Codes), len(idx.Schemas))
	}
	for _, s := range idx.Schemas {
		if s.ID == "" {
			t.Errorf("%s: no $id", s.File)
		}
	}
	if strings.Contains(idx.byPath["ai/install-prompt.md"].Body, "{{ clearance_") {
		t.Error("ai/install-prompt.md: release placeholders left unfilled")
	}
}

func TestPageAddresses(t *testing.T) {
	idx := loadRepo(t)
	for in, want := range map[string]string{
		"":                           "index.md",
		"/":                          "index.md",
		"gate/exceptions.md":         "gate/exceptions.md",
		"docs/gate/exceptions.md":    "gate/exceptions.md",
		"gate/exceptions":            "gate/exceptions.md",
		"/gate/exceptions/#x":        "gate/exceptions.md",
		siteURL + "gate/exceptions/": "gate/exceptions.md",
		"adr":                        "adr/README.md",
	} {
		p, ok := idx.Page(in)
		if want == "adr/README.md" {
			// README.md is not an index page on the site; an address of the directory does not find it.
			if ok {
				t.Errorf("%q: found %s", in, p.Path)
			}
			continue
		}
		if !ok || p.Path != want {
			t.Errorf("%q: got %v, want %s", in, p, want)
		}
	}
	if u := idx.byPath["gate/exceptions.md"].URL(); u != siteURL+"gate/exceptions/" {
		t.Errorf("url %s", u)
	}
	if u := idx.byPath["index.md"].URL(); u != siteURL {
		t.Errorf("url %s", u)
	}
}

// TestGenerateCopiesTheCorpus: the copy tools/clearance-docs/gen makes loads to the same index as the repository.
func TestGenerateCopiesTheCorpus(t *testing.T) {
	dst := t.TempDir()
	n, err := Generate(repoRoot, dst)
	if err != nil {
		t.Fatal(err)
	}
	mem, ok, err := ReadArchive(os.DirFS(dst), ".")
	if err != nil || !ok {
		t.Fatalf("archive: %v %v", ok, err)
	}
	copied, err := Load(mem, "")
	if err != nil {
		t.Fatal(err)
	}
	repo := loadRepo(t)
	if len(copied.Pages) != len(repo.Pages) || len(copied.Codes) != len(repo.Codes) || len(copied.Schemas) != len(repo.Schemas) || copied.Tag != repo.Tag {
		t.Fatalf("copy: %d files, %d pages %d codes %d schemas %s; repo %d %d %d %s", n, len(copied.Pages), len(copied.Codes),
			len(copied.Schemas), copied.Tag, len(repo.Pages), len(repo.Codes), len(repo.Schemas), repo.Tag)
	}
}

// TestEmbeddedCorpus: with CLEARANCE_REQUIRE_DOCS_CORPUS=1 (the Dockerfile and CI's release-style job, after
// tools/clearance-docs/gen), the corpus built into this test binary is the docs and not the placeholder.
func TestEmbeddedCorpus(t *testing.T) {
	fsys, ok := Embedded()
	if os.Getenv("CLEARANCE_REQUIRE_DOCS_CORPUS") == "" {
		if fsys == nil {
			t.Fatal("no corpus directory embedded")
		}
		t.Skipf("set CLEARANCE_REQUIRE_DOCS_CORPUS=1 after go run ./gen (embedded: %v)", ok)
	}
	if !ok {
		t.Fatal("the embedded corpus is the placeholder: run go run ./gen before building")
	}
	idx, err := Load(fsys, "")
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, connect(t, NewServer(idx, "")))
}

// TestBinaryOverStdio: DOC-11 Done-when 1 and 3 against a built binary, as an assistant runs it. Set
// CLEARANCE_DOCS_MCP_BINARY to a clearance-docs binary built after go run ./gen; run it with the network off (on Linux
// `unshare -rn`, on macOS sandbox-exec with (deny network*)) to show every tool answers offline.
func TestBinaryOverStdio(t *testing.T) {
	bin := os.Getenv("CLEARANCE_DOCS_MCP_BINARY")
	if bin == "" {
		t.Skip("set CLEARANCE_DOCS_MCP_BINARY to a release-style clearance-docs binary")
	}
	bin, err := filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "mcp")
	cmd.Stderr = os.Stderr
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "v0"}, nil).
		Connect(context.Background(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	t.Logf("server: %s %s", cs.InitializeResult().ServerInfo.Name, cs.InitializeResult().ServerInfo.Version)
	exercise(t, cs)
}
