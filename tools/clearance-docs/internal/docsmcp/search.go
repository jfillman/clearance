package docsmcp

import (
	"sort"
	"strings"
	"unicode"
)

// Hit is one search result: a page, the section that matched best and a snippet of it.
type Hit struct {
	Path    string  `json:"path" jsonschema:"the page's path, for get_page"`
	Title   string  `json:"title"`
	Heading string  `json:"heading" jsonschema:"the heading of the best-matching section"`
	Snippet string  `json:"snippet"`
	Summary string  `json:"summary"`
	Depth   int     `json:"depth" jsonschema:"1 a card, 2 a five-minute page, 3 the full reference"`
	URL     string  `json:"url"`
	Score   float64 `json:"score"`
}

var stopwords = map[string]bool{
	"a": true, "an": true, "and": true, "are": true, "as": true, "at": true, "be": true, "by": true, "can": true,
	"do": true, "does": true, "for": true, "from": true, "how": true, "i": true, "in": true, "is": true, "it": true,
	"my": true, "of": true, "on": true, "or": true, "the": true, "to": true, "what": true, "when": true, "which": true,
	"with": true, "why": true,
}

// terms lowercases the query, splits it into words (keeping - and _ inside a word, as in DG-PROTECTED or
// product_domain), drops stop words and a plural s, so "environments" also finds "environment".
func terms(q string) []string {
	var out []string
	seen := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' && r != '.'
	}) {
		w = strings.Trim(w, "-_.")
		if w == "" || stopwords[w] {
			continue
		}
		if len(w) > 4 && strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") {
			w = strings.TrimSuffix(w, "s")
		}
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// Search ranks pages for a keyword query. A page scores on its title, summary and brief, plus its best section
// (heading and text); a match in the title or summary counts most, the whole phrase more than its words, and a page
// is scaled by the share of the query's words it holds anywhere.
func (idx *Index) Search(query string, limit int) []Hit {
	ts := terms(query)
	if len(ts) == 0 {
		return nil
	}
	phrase := strings.Join(ts, " ")
	var hits []Hit
	for _, p := range idx.Pages {
		title, summary, brief := norm(p.Title), norm(p.Summary), norm(p.Brief)
		head := 0.0
		for _, t := range ts {
			head += weight(title, t, 8) + weight(summary, t, 5) + weight(brief, t, 2)
		}
		if len(ts) > 1 {
			head += weight(title, phrase, 15) + weight(summary, phrase, 8) + weight(brief, phrase, 3)
		}
		best, bestScore := -1, 0.0
		covered := map[string]bool{}
		for _, t := range ts {
			if strings.Contains(title, t) || strings.Contains(summary, t) || strings.Contains(brief, t) {
				covered[t] = true
			}
		}
		for i, s := range p.Sections {
			h, text := norm(s.Heading), norm(s.Text)
			score := 0.0
			for _, t := range ts {
				score += weight(h, t, 4)
				if n := strings.Count(text, t); n > 0 {
					covered[t] = true
					score += 0.5 * float64(min(n, 6))
				}
				if strings.Contains(h, t) {
					covered[t] = true
				}
			}
			if len(ts) > 1 {
				score += weight(h, phrase, 10) + 2*float64(min(strings.Count(text, phrase), 3))
			}
			if score > bestScore {
				best, bestScore = i, score
			}
		}
		total := (head + bestScore) * float64(len(covered)) / float64(len(ts))
		if total <= 0 {
			continue
		}
		hit := Hit{Path: p.Path, Title: p.Title, Heading: p.Title, Summary: p.Summary, Depth: p.Depth, URL: p.URL(), Score: total}
		if best >= 0 {
			hit.Heading = p.Sections[best].Heading
			hit.Snippet = snippet(p.Sections[best].Text, ts)
		}
		if hit.Snippet == "" {
			hit.Snippet = p.Summary
		}
		hits = append(hits, hit)
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].Path < hits[j].Path
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	for i := range hits {
		hits[i].Score = float64(int(hits[i].Score*10+0.5)) / 10
	}
	return hits
}

func norm(s string) string { return strings.Join(strings.Fields(strings.ToLower(s)), " ") }

func weight(field, t string, w float64) float64 {
	if strings.Contains(field, t) {
		return w
	}
	return 0
}

// snippet is about 240 characters of text around the first match of any term, on word boundaries.
func snippet(text string, ts []string) string {
	flat := strings.Join(strings.Fields(text), " ")
	lower := strings.ToLower(flat)
	at := -1
	for _, t := range ts {
		if i := strings.Index(lower, t); i >= 0 && (at < 0 || i < at) {
			at = i
		}
	}
	if at < 0 {
		at = 0
	}
	start, end := max(0, at-80), min(len(flat), at+160)
	for start > 0 && flat[start-1] != ' ' {
		start--
	}
	for end < len(flat) && flat[end] != ' ' {
		end++
	}
	out := flat[start:end]
	if start > 0 {
		out = "…" + out
	}
	if end < len(flat) {
		out += "…"
	}
	return out
}
