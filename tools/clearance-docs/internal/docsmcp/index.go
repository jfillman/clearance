// Package docsmcp is `clearance-docs mcp` (DOC-11, experimental): the docs of the binary's own release, served to an
// AI assistant as an MCP server on stdio. Read-only: the tools search and return pages, schemas and error codes held in
// memory, and nothing here calls the core, a cluster or the network.
//
// The docs come from an fs.FS laid out like the repository: docs/**/*.md (each page with its DOC-1 front matter),
// docs/errors.yaml (DOC-8) and schemas/*.schema.json. A release binary embeds a copy of those files (corpus.go,
// tools/clearance-docs/gen); the tests read the repository itself.
package docsmcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Page is one docs page: its front matter, its title and its body split at the headings.
type Page struct {
	Path      string // relative to docs/, such as gate/exceptions.md
	Title     string // the first level-1 heading, or the path when there is none
	Summary   string
	Brief     string
	Audience  []string
	Depth     int
	Component string
	Body      string // the Markdown after the front matter, release placeholders filled
	Sections  []Section
}

// Section is the text under one heading (the first section, before any heading, has the page title as its heading).
type Section struct {
	Heading string
	Text    string
}

// Code is one entry of docs/errors.yaml. The `source` field (where the code is raised) is left out, as on the site.
type Code struct {
	Code      string `yaml:"code" json:"code"`
	Component string `yaml:"component" json:"component"`
	Where     string `yaml:"where" json:"where"`
	Meaning   string `yaml:"meaning" json:"meaning"`
	Cause     string `yaml:"cause" json:"cause"`
	Fix       string `yaml:"fix" json:"fix"`
}

// Schema is one published JSON schema.
type Schema struct {
	Name string // the file name without .schema.json, such as evidence
	File string // schemas/<name>.schema.json
	ID   string // the schema's $id
	Raw  []byte
}

// Index is everything the server answers from, loaded once at start.
type Index struct {
	Pages   []*Page
	byPath  map[string]*Page
	Codes   map[string]Code
	Schemas map[string]Schema
	Tag     string // the release the docs are for, such as v0.75.0
}

type frontMatter struct {
	Summary   string   `yaml:"summary"`
	Brief     string   `yaml:"brief"`
	Audience  []string `yaml:"audience"`
	Depth     int      `yaml:"depth"`
	Component string   `yaml:"component"`
}

// Load reads the docs, the error codes and the schemas from fsys. tag is the release the binary was built as; when it
// is not a release tag (vX.Y.Z), the VERSION file in fsys decides, as the docs build does (tools/docs/hooks.py).
func Load(fsys fs.FS, tag string) (*Index, error) {
	idx := &Index{byPath: map[string]*Page{}, Codes: map[string]Code{}, Schemas: map[string]Schema{}, Tag: releaseTag(fsys, tag)}
	err := fs.WalkDir(fsys, "docs", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".md") {
			return nil
		}
		raw, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		page, err := parsePage(strings.TrimPrefix(p, "docs/"), raw, idx.Tag)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		idx.Pages = append(idx.Pages, page)
		idx.byPath[page.Path] = page
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(idx.Pages) == 0 {
		return nil, fmt.Errorf("no pages under docs/")
	}
	sort.Slice(idx.Pages, func(i, j int) bool { return idx.Pages[i].Path < idx.Pages[j].Path })

	raw, err := fs.ReadFile(fsys, "docs/errors.yaml")
	if err != nil {
		return nil, err
	}
	var codes struct {
		Codes []Code `yaml:"codes"`
	}
	if err := yaml.Unmarshal(raw, &codes); err != nil {
		return nil, fmt.Errorf("docs/errors.yaml: %w", err)
	}
	for _, c := range codes.Codes {
		idx.Codes[c.Code] = c
	}

	files, err := fs.Glob(fsys, "schemas/*.schema.json")
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		raw, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		var head struct {
			ID string `json:"$id"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		name := strings.TrimSuffix(path.Base(f), ".schema.json")
		idx.Schemas[name] = Schema{Name: name, File: f, ID: head.ID, Raw: raw}
	}
	return idx, nil
}

var releaseRx = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

func releaseTag(fsys fs.FS, tag string) string {
	if releaseRx.MatchString(tag) {
		return tag
	}
	if raw, err := fs.ReadFile(fsys, "VERSION"); err == nil {
		if v := strings.TrimSpace(string(raw)); v != "" {
			return "v" + strings.TrimPrefix(v, "v")
		}
	}
	return "main"
}

// The release placeholders a page may hold (DOC-9), filled as tools/docs/hooks.py fills them for the site.
const (
	registry = "ghcr.io/jfillman"
	repo     = "jfillman/clearance"
)

func fill(text, tag string) string {
	if !strings.Contains(text, "{{") {
		return text
	}
	return strings.NewReplacer(
		"{{ clearance_tag }}", tag,
		"{{ clearance_version }}", strings.TrimPrefix(tag, "v"),
		"{{ clearance_registry }}", registry,
		"{{ clearance_repo }}", repo,
	).Replace(text)
}

var headingRx = regexp.MustCompile(`^(#{1,6})\s+(.*?)\s*#*\s*$`)

func parsePage(p string, raw []byte, tag string) (*Page, error) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	page := &Page{Path: p}
	if rest, ok := strings.CutPrefix(text, "---\n"); ok {
		end := strings.Index(rest, "\n---\n")
		if end < 0 {
			return nil, fmt.Errorf("front matter is not closed")
		}
		var fm frontMatter
		dec := yaml.NewDecoder(bytes.NewReader([]byte(rest[:end])))
		if err := dec.Decode(&fm); err != nil {
			return nil, fmt.Errorf("front matter: %w", err)
		}
		page.Summary, page.Brief = fill(fm.Summary, tag), fill(fm.Brief, tag)
		page.Audience, page.Depth, page.Component = fm.Audience, fm.Depth, fm.Component
		text = rest[end+len("\n---\n"):]
	}
	page.Body = fill(strings.TrimLeft(text, "\n"), tag)

	cur := &Section{}
	var b strings.Builder
	fence := ""
	flush := func() {
		cur.Text = strings.TrimSpace(b.String())
		if cur.Heading != "" || cur.Text != "" {
			page.Sections = append(page.Sections, *cur)
		}
		b.Reset()
	}
	for _, line := range strings.Split(page.Body, "\n") {
		trimmed := strings.TrimSpace(line)
		if fence != "" {
			if strings.HasPrefix(trimmed, fence) {
				fence = ""
			}
			b.WriteString(line + "\n")
			continue
		}
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			fence = trimmed[:3]
			b.WriteString(line + "\n")
			continue
		}
		if m := headingRx.FindStringSubmatch(line); m != nil {
			h := cleanHeading(m[2])
			if len(m[1]) == 1 && page.Title == "" {
				page.Title = h
			}
			flush()
			cur = &Section{Heading: h}
			continue
		}
		b.WriteString(line + "\n")
	}
	flush()
	if page.Title == "" {
		page.Title = p
	}
	for i := range page.Sections {
		if page.Sections[i].Heading == "" {
			page.Sections[i].Heading = page.Title
		}
	}
	return page, nil
}

// cleanHeading drops an attribute list ({#id .class}) and Markdown code marks from a heading.
func cleanHeading(h string) string {
	if i := strings.Index(h, " {"); i >= 0 && strings.HasSuffix(h, "}") {
		h = h[:i]
	}
	return strings.ReplaceAll(h, "`", "")
}

// Page finds a page by any of the ways a person or an assistant writes its address: gate/exceptions.md,
// gate/exceptions, /gate/exceptions/, docs/gate/exceptions.md, the site URL, with or without an #anchor.
func (idx *Index) Page(p string) (*Page, bool) {
	p = strings.TrimSpace(p)
	if i := strings.Index(p, "#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.Index(p, "://"); i >= 0 {
		p = p[i+3:]
		if j := strings.Index(p, "/"); j >= 0 {
			p = p[j:]
		} else {
			p = ""
		}
	}
	p = strings.Trim(p, "/")
	p = strings.TrimPrefix(p, "docs/")
	candidates := []string{p}
	switch {
	case p == "":
		candidates = []string{"index.md"}
	case strings.HasSuffix(p, ".md"):
	default:
		candidates = []string{p + ".md", p + "/index.md"}
	}
	for _, c := range candidates {
		if page, ok := idx.byPath[c]; ok {
			return page, true
		}
	}
	return nil, false
}

// URL is the page's address on the docs site (directory URLs, as mkdocs.yml builds them).
func (p *Page) URL() string {
	u := strings.TrimSuffix(p.Path, ".md")
	switch {
	case u == "index":
		u = ""
	case strings.HasSuffix(u, "/index"):
		u = strings.TrimSuffix(u, "index")
	default:
		u += "/"
	}
	return siteURL + u
}
