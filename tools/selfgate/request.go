package main

// The change request the self-gate registers: built from the facts and the base branch's policy file, never from the
// pull request's own checkout.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/vocab"
)

// author is who wrote the change and who looked at it, as the request records it. The report prints it and checks the
// evidence bundle against it.
type author struct {
	Kind      string   `json:"kind"`                // "agent", "human" or "bot"
	Login     string   `json:"login"`               // the pull request's opener
	Agent     string   `json:"agent,omitempty"`     // the request's agent name (a slug), when Kind is agent
	AgentName string   `json:"agentName,omitempty"` // as the trailer spells it, for the text
	Agents    []string `json:"agents,omitempty"`    // every agent the trailers name, as spelled
	Reviewers []string `json:"reviewers"`
	CI        string   `json:"ci"`
	Paths     int      `json:"paths"`
	Truncated bool     `json:"pathsTruncated,omitempty"`
}

var (
	principalOK = regexp.MustCompile(`^[A-Za-z0-9:/_.@\[\]-]{1,200}$`)
	notName     = regexp.MustCompile(`[^a-z0-9]+`)
)

// agentSlug is "Claude Opus 5.5" as the request's agent name: "claude-opus-5-5". "" when nothing is left.
func agentSlug(display string) string {
	s := strings.Trim(notName.ReplaceAllString(strings.ToLower(display), "-"), "-")
	if len(s) > 63 {
		s = strings.Trim(s[:63], "-")
	}
	return s
}

// cleanText keeps printable ASCII and a few more, at most n runes: a name taken from a commit trailer must not carry
// control characters or markup into the check's text.
func cleanText(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 0x20 && r < 0x7f && !strings.ContainsRune("<>`|\\[]*_#", r):
			b.WriteRune(r)
		case r == '\t':
			b.WriteRune(' ')
		}
		if b.Len() >= n {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// trailerAgents returns the agents a commit message's Co-Authored-By trailers name, as the trailers spell them. Only
// the last paragraph is a trailer block, as git reads it; only the AI coding agents internal/vocab knows count (a
// person's Co-Authored-By is not an agent).
func trailerAgents(message string) []string {
	message = strings.ReplaceAll(message, "\r\n", "\n")
	paras := strings.Split(strings.TrimSpace(message), "\n\n")
	last := paras[len(paras)-1]
	var out []string
	for _, line := range strings.Split(last, "\n") {
		if !vocab.MatchTrailer(vocab.DefaultAICoauthors(), line) {
			continue
		}
		_, value, _ := strings.Cut(line, ":")
		if i := strings.LastIndex(value, "<"); i >= 0 {
			value = value[:i]
		}
		if name := cleanText(value, 80); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// pickAgent is the agent most commits name (the first named wins a tie), the slug it is recorded under, and every
// agent named, as spelled.
func pickAgent(commits []commitDoc) (display, slug string, all []string) {
	counts := map[string]int{}
	var order []string
	for _, c := range commits {
		seen := map[string]bool{}
		for _, n := range trailerAgents(c.Commit.Message) {
			if seen[n] {
				continue
			}
			seen[n] = true
			if counts[n] == 0 {
				order = append(order, n)
			}
			counts[n]++
		}
	}
	for _, n := range order {
		if display == "" || counts[n] > counts[display] {
			display = n
		}
	}
	if display == "" {
		return "", "", nil
	}
	slug = agentSlug(display)
	if slug == "" {
		slug = "agent"
	}
	return display, slug, order
}

// reviewersOf is who approved the pull request (the last review of each person, when it approves, never the opener)
// and the bots whose checks passed (an app other than GitHub Actions: a review bot's, for one).
func reviewersOf(f *facts, ignoreChecks map[string]bool) []string {
	last := map[string]reviewDoc{}
	for _, r := range f.Reviews {
		if r.User.Login == "" || r.State == "COMMENTED" || r.State == "PENDING" {
			continue // a comment does not change what someone decided before
		}
		last[r.User.Login] = r
	}
	set := map[string]bool{}
	for login, r := range last {
		if r.State != "APPROVED" || strings.EqualFold(login, f.PR.User.Login) {
			continue
		}
		who := "user:" + login
		if r.User.Type == "Bot" {
			who = "bot:" + login
		}
		set[who] = true
	}
	for _, c := range f.Checks {
		if c.Conclusion == "success" && c.App.Slug != "" && c.App.Slug != "github-actions" && !ignoreChecks[c.Name] {
			set["bot:"+c.App.Slug] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		if principalOK.MatchString(k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// ciOf is the verdict of the pull request's other checks as they stand: pass (all finished, none failed), fail (one
// failed) or pending (some not finished, or none seen). The self-gate's own check is left out.
func ciOf(checks []checkRunDoc, ignore map[string]bool) string {
	seen, pending := 0, false
	for _, c := range checks {
		if ignore[c.Name] {
			continue
		}
		seen++
		if c.Status != "completed" {
			pending = true
			continue
		}
		switch c.Conclusion {
		case "success", "neutral", "skipped":
		default:
			return "fail"
		}
	}
	if seen == 0 || pending {
		return "pending"
	}
	return "pass"
}

var envNotName = regexp.MustCompile(`[^a-z0-9-]+`)

// envOf is the base branch as a Clearance environment name.
func envOf(ref string) string {
	s := strings.Trim(envNotName.ReplaceAllString(strings.ToLower(ref), "-"), "-")
	if len(s) > 63 {
		s = strings.Trim(s[:63], "-")
	}
	if s == "" {
		return "main"
	}
	return s
}

// treeDigest binds the request to the change's content: the sha256 of every changed file's status, name and blob.
func treeDigest(files []fileDoc, head string) string {
	lines := make([]string, 0, len(files))
	for _, f := range files {
		lines = append(lines, f.Status+"\t"+f.Filename+"\t"+f.SHA+"\n")
	}
	sort.Strings(lines)
	h := sha256.New()
	h.Write([]byte("clearance.selfgate/v1\n" + head + "\n"))
	for _, l := range lines {
		h.Write([]byte(l))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// policyOf reads the policy file: a repository's clearance.yaml (tighten-only, as the core applies it) plus one
// key of its own, agentWritten, with the same tiers.<n>.paths shape: paths that take that tier only when an agent
// wrote the change. agentWritten is applied here and never sent to the core.
func policyOf(raw []byte, agentWritten bool) (map[string]any, error) {
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("the policy file: %w", err)
	}
	top, ok := normalize(doc).(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the policy file is a mapping")
	}
	aw, has := top["agentWritten"]
	delete(top, "agentWritten")
	if !has || !agentWritten {
		return top, nil
	}
	awm, ok := aw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("agentWritten is a mapping with tiers")
	}
	for k := range awm {
		if k != "tiers" {
			return nil, fmt.Errorf("agentWritten takes tiers only, not %q", k)
		}
	}
	tiers, _ := top["tiers"].(map[string]any)
	if tiers == nil {
		tiers = map[string]any{}
	}
	awt, _ := awm["tiers"].(map[string]any)
	for t, spec := range awt {
		specm, ok := spec.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("agentWritten.tiers.%s is a mapping with paths", t)
		}
		add, _ := specm["paths"].([]any)
		cur, _ := tiers[t].(map[string]any)
		if cur == nil {
			cur = map[string]any{}
		}
		have, _ := cur["paths"].([]any)
		cur["paths"] = append(have, add...)
		tiers[t] = cur
	}
	top["tiers"] = tiers
	return top, nil
}

// normalize turns the YAML decoder's maps (whose keys may be ints) into string-keyed maps JSON can carry.
func normalize(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = normalize(e)
		}
		return x
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[fmt.Sprint(k)] = normalize(e)
		}
		return m
	case []any:
		for i, e := range x {
			x[i] = normalize(e)
		}
		return x
	}
	return v
}

// buildRequest is the body POSTed to /v1/clearances, and who it says wrote and reviewed the change.
func buildRequest(f *facts, policyRaw []byte, repo, selfCheck string) (map[string]any, *author, error) {
	if f.PR.Head.SHA == "" || f.PR.Base.SHA == "" || f.PR.Number <= 0 {
		return nil, nil, fmt.Errorf("pr.json has no number, head or base")
	}
	display, slug, all := pickAgent(f.Commits)
	ignore := map[string]bool{}
	for _, n := range strings.Split(selfCheck, ",") {
		if n = strings.TrimSpace(n); n != "" {
			ignore[n] = true
		}
	}
	login := f.PR.User.Login
	proposer := "user:" + login
	if !principalOK.MatchString(proposer) {
		proposer = "user:unknown"
	}
	a := &author{Kind: "human", Login: cleanText(login, 80), Reviewers: reviewersOf(f, ignore), CI: ciOf(f.Checks, ignore)}
	kind, provenance := "person", "not-agent"
	switch {
	case slug != "":
		a.Kind, a.Agent, a.AgentName, a.Agents = "agent", slug, display, all
		kind, provenance = "agent", "unattested"
	case f.PR.User.Type == "Bot":
		a.Kind = "bot"
		kind = "system"
	}
	policy, err := policyOf(policyRaw, a.Kind == "agent")
	if err != nil {
		return nil, nil, err
	}
	// The API lists at most 3000 files and 250 commits however many pages are read: a shorter list than the pull
	// request's own total would hide a tier 3 path or an agent trailer, so there is no decision rather than a wrong one.
	if f.PR.ChangedFiles > len(f.Files) || f.PR.Commits > len(f.Commits) {
		return nil, nil, fmt.Errorf("the API listed %d of %d files and %d of %d commits", len(f.Files), f.PR.ChangedFiles, len(f.Commits), f.PR.Commits)
	}
	seen := map[string]bool{}
	var paths []string
	var lines int64
	for _, fl := range f.Files {
		for _, p := range []string{fl.Filename, fl.PreviousFilename} {
			if p != "" && !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
		}
		lines += fl.Additions + fl.Deletions
	}
	sort.Strings(paths)
	a.Paths = len(paths)
	if len(paths) > gate.MaxPaths {
		paths, a.Truncated = paths[:gate.MaxPaths], true
	}
	reviewers := strings.Join(a.Reviewers, ",")
	if reviewers == "" {
		reviewers = "none"
	}
	if len(reviewers) > 400 {
		reviewers = reviewers[:400]
	}
	body := map[string]any{
		"app": "clearance", "env": envOf(f.PR.Base.Ref), "cluster": "github",
		"repo": strings.ToLower(repo), "pr": f.PR.Number, "head": f.PR.Head.SHA, "base": f.PR.Base.SHA,
		"proposer": proposer, "proposerKind": kind,
		"treeDigest": treeDigest(f.Files, f.PR.Head.SHA),
		"paths":      paths, "linesChanged": lines,
		// "render" is the check a manifest tree's tier 0 and 1 need; there is nothing to render here.
		"checks": map[string]string{"render": "ok", "provenance": provenance, "ci": a.CI, "reviewers": reviewers},
		"policy": policy,
	}
	if slug != "" {
		body["agent"] = slug
	}
	return body, a, nil
}

func marshalIndent(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
