package docsmcp

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ServerName is the name the server gives itself in the MCP handshake and the key --print-config uses.
const ServerName = "clearance-docs"

const instructions = `Clearance's documentation for release %s, served from the clearance binary (experimental). ` +
	`Read-only: these tools only read the docs built into the binary; they cannot call a Clearance core or change anything. ` +
	`Start with search_docs, then get_page on a result (depth 1 the summary, 2 the five-minute brief and headings, 3 the full page). ` +
	`explain_code explains an error or refusal code such as DG-PROTECTED; get_schema returns a published JSON schema. ` +
	`Cite the page's url in answers.`

// SearchIn, PageIn, SchemaIn and CodeIn are the tools' arguments.
type SearchIn struct {
	Query string `json:"query" jsonschema:"keywords, such as protected environments or outage policy"`
	Limit int    `json:"limit,omitempty" jsonschema:"the most results to return, 1 to 25 (default 8)"`
}

type PageIn struct {
	Path  string `json:"path" jsonschema:"the page path from search_docs (gate/exceptions.md), or its site address"`
	Depth int    `json:"depth,omitempty" jsonschema:"1 the summary, 2 the summary, brief and headings, 3 the full page (default 3)"`
}

type SchemaIn struct {
	Name string `json:"name" jsonschema:"the schema's name, such as evidence or policy; an unknown name lists them"`
}

type CodeIn struct {
	Code string `json:"code" jsonschema:"an error or refusal code, such as DG-PROTECTED or R007"`
}

// SearchOut, PageOut and CodeOut are the structured results.
type SearchOut struct {
	Release string `json:"release"`
	Results []Hit  `json:"results"`
}

type PageOut struct {
	Path      string   `json:"path"`
	Title     string   `json:"title"`
	URL       string   `json:"url"`
	Summary   string   `json:"summary"`
	Brief     string   `json:"brief,omitempty"`
	Audience  []string `json:"audience,omitempty"`
	PageDepth int      `json:"page_depth" jsonschema:"the page's own depth: 1 a card, 2 a five-minute page, 3 the full reference"`
	Component string   `json:"component,omitempty"`
	Headings  []string `json:"headings,omitempty"`
	Markdown  string   `json:"markdown,omitempty" jsonschema:"the page's Markdown, at depth 3"`
	Release   string   `json:"release"`
}

type CodeOut struct {
	Code      string `json:"code"`
	Component string `json:"component"`
	Where     string `json:"where" jsonschema:"what the caller sees: an HTTP status, or the record or tool that carries the code"`
	Meaning   string `json:"meaning"`
	Cause     string `json:"cause"`
	Fix       string `json:"fix"`
	URL       string `json:"url"`
	Release   string `json:"release"`
}

// NewServer returns the MCP server over idx. version is the binary's version, shown in the handshake.
func NewServer(idx *Index, version string) *mcp.Server {
	if version == "" {
		version = idx.Tag
	}
	s := mcp.NewServer(&mcp.Implementation{Name: ServerName, Title: "Clearance docs (experimental)", Version: version},
		&mcp.ServerOptions{Instructions: fmt.Sprintf(instructions, idx.Tag)})
	closed := false
	ro := func(title string) *mcp.ToolAnnotations {
		return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &closed}
	}

	mcp.AddTool(s, &mcp.Tool{
		Name:        "search_docs",
		Description: "Keyword search over the Clearance docs (page titles, summaries, briefs and text). Returns pages, best first, each with the matching heading and a snippet.",
		Annotations: ro("Search the Clearance docs"),
	}, func(_ context.Context, _ *mcp.CallToolRequest, in SearchIn) (*mcp.CallToolResult, SearchOut, error) {
		limit := in.Limit
		if limit <= 0 {
			limit = 8
		}
		limit = min(limit, 25)
		hits := idx.Search(in.Query, limit)
		if hits == nil {
			hits = []Hit{}
		}
		return nil, SearchOut{Release: idx.Tag, Results: hits}, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_page",
		Description: "One page of the Clearance docs by its path: depth 1 the one-sentence summary, 2 the five-minute brief and the headings, 3 (the default) the full Markdown.",
		Annotations: ro("Read a docs page"),
	}, func(_ context.Context, _ *mcp.CallToolRequest, in PageIn) (*mcp.CallToolResult, PageOut, error) {
		p, ok := idx.Page(in.Path)
		if !ok {
			msg := fmt.Sprintf("no page %q in the docs of %s", in.Path, idx.Tag)
			if hits := idx.Search(strings.NewReplacer("/", " ", "-", " ", ".md", "").Replace(in.Path), 3); len(hits) > 0 {
				var paths []string
				for _, h := range hits {
					paths = append(paths, h.Path)
				}
				msg += "; did you mean " + strings.Join(paths, ", ")
			}
			return nil, PageOut{}, fmt.Errorf("%s", msg)
		}
		depth := in.Depth
		if depth == 0 {
			depth = 3
		}
		if depth < 1 || depth > 3 {
			return nil, PageOut{}, fmt.Errorf("depth is 1, 2 or 3, not %d", in.Depth)
		}
		out := PageOut{Path: p.Path, Title: p.Title, URL: p.URL(), Summary: p.Summary, Audience: p.Audience,
			PageDepth: p.Depth, Component: p.Component, Release: idx.Tag}
		var text strings.Builder
		fmt.Fprintf(&text, "# %s\n\n%s\n%s\n", p.Title, p.URL(), p.Summary)
		if depth >= 2 {
			out.Brief = p.Brief
			for _, s := range p.Sections {
				if s.Heading != p.Title {
					out.Headings = append(out.Headings, s.Heading)
				}
			}
			if depth == 2 {
				fmt.Fprintf(&text, "\n%s\n", p.Brief)
				if len(out.Headings) > 0 {
					fmt.Fprintf(&text, "\nSections:\n- %s\n", strings.Join(out.Headings, "\n- "))
				}
			}
		}
		if depth == 3 {
			out.Markdown = p.Body
			text.Reset()
			fmt.Fprintf(&text, "<!-- %s (docs for %s) -->\n\n%s", p.URL(), idx.Tag, p.Body)
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text.String()}}}, out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_schema",
		Description: "A published Clearance JSON schema (evidence, policy, clearance-yaml, change-request, ...) as JSON text. An unknown name returns the list.",
		Annotations: ro("Read a JSON schema"),
	}, func(_ context.Context, _ *mcp.CallToolRequest, in SchemaIn) (*mcp.CallToolResult, any, error) {
		name := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(in.Name), "schemas/"), ".json"), ".schema")
		sc, ok := idx.Schemas[name]
		if !ok {
			names := make([]string, 0, len(idx.Schemas))
			for n := range idx.Schemas {
				names = append(names, n)
			}
			sort.Strings(names)
			return nil, nil, fmt.Errorf("no schema %q; the schemas are: %s", in.Name, strings.Join(names, ", "))
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(sc.Raw)}}}, nil, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "explain_code",
		Description: "What a Clearance error or refusal code means, its usual cause and the fix (the docs' /e/<CODE>/ page).",
		Annotations: ro("Explain an error code"),
	}, func(_ context.Context, _ *mcp.CallToolRequest, in CodeIn) (*mcp.CallToolResult, CodeOut, error) {
		code := strings.ToUpper(strings.TrimSpace(in.Code))
		c, ok := idx.Codes[code]
		if !ok {
			var near []string
			for k := range idx.Codes {
				if code != "" && strings.HasPrefix(k, code) {
					near = append(near, k)
				}
			}
			sort.Strings(near)
			msg := fmt.Sprintf("no code %q in the docs of %s", in.Code, idx.Tag)
			if len(near) > 0 {
				msg += "; codes starting so: " + strings.Join(near[:min(len(near), 10)], ", ")
			}
			return nil, CodeOut{}, fmt.Errorf("%s", msg)
		}
		return nil, CodeOut{Code: c.Code, Component: c.Component, Where: c.Where, Meaning: c.Meaning, Cause: c.Cause, Fix: c.Fix, URL: siteURL + "e/" + c.Code + "/", Release: idx.Tag}, nil
	})
	return s
}
