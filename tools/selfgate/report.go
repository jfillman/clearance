package main

// The self-gate's check and summary: the tier and its reasons, who wrote and reviewed the change, and whether the
// evidence bundle names the author. The conclusion is always neutral: this gate warns, it never blocks.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const checkName = "self-gate"

// maxSummary is below GitHub's 65535-character limit on a check's summary.
const maxSummary = 60000

type reason struct {
	Subject string `json:"subject"`
	Rule    string `json:"rule"`
	Tier    int    `json:"tier"`
}

type response struct {
	ID        string   `json:"id"`
	Tier      int      `json:"tier"`
	State     string   `json:"state"`
	Reasons   []reason `json:"reasons"`
	PolicyRef string   `json:"policy_ref"`
	Agent     *string  `json:"agent"`
	Proposer  string   `json:"proposer"`
}

type checkRun struct {
	Name       string `json:"name"`
	HeadSHA    string `json:"head_sha"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	DetailsURL string `json:"details_url,omitempty"`
	Output     struct {
		Title   string `json:"title"`
		Summary string `json:"summary"`
	} `json:"output"`
}

// code quotes untrusted text as inline code: no markup inside it is read, and a backtick cannot end it.
func code(s string) string {
	s = strings.NewReplacer("`", "'", "\n", " ", "\r", " ").Replace(s)
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return "`" + s + "`"
}

var tierWords = map[int]string{
	0: "cleared by policy",
	1: "cleared by policy",
	2: "would hold for one reviewer from the owner group",
	3: "would hold for two people, one from outside the owner group",
}

// bundleNote says whether the packet's record of this change names the author the request carried.
func bundleNote(packet string, resp *response, want *author) (string, bool) {
	f, err := os.Open(filepath.Join(packet, "evidence", "records.jsonl"))
	if err != nil {
		return "the bundle has no evidence/records.jsonl", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var r struct {
			Tool   string  `json:"tool"`
			Agent  *string `json:"agent"`
			Change struct {
				ID string `json:"id"`
			} `json:"change"`
		}
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.Tool != "deploy.request" || r.Change.ID != resp.ID {
			continue
		}
		switch {
		case want.Agent != "" && r.Agent != nil && *r.Agent == want.Agent:
			return "the bundle's record of this change names the author agent " + code(want.Agent), true
		case want.Agent == "" && r.Agent == nil:
			who := "a human wrote it"
			if want.Kind == "bot" {
				who = "a bot account opened it"
			}
			return "the bundle's record of this change names no agent: " + who + " (" + code(want.Login) + ")", true
		}
		got := "no agent"
		if r.Agent != nil {
			got = *r.Agent
		}
		return fmt.Sprintf("the bundle names %s but the request carried %s", code(got), code(want.Agent)), false
	}
	return "the bundle has no deploy.request record of change " + code(resp.ID), false
}

// verifyWords is `clearance verify`'s exit code in words: 0 passed, 2 nothing failed but something could not be
// established (a packet with no witnessed checkpoint says so), 1 failed.
func verifyWords(exit int) (string, bool) {
	switch exit {
	case 0:
		return "every check passed", true
	case 2:
		return "nothing failed; the checkpoint and witness checks could not be made (this bundle has no witnessed ledger)", true
	case 1:
		return "FAILED", false
	}
	return fmt.Sprintf("did not run (exit %d)", exit), false
}

// writeCheck writes check.json (the body of POST /repos/{repo}/check-runs) and summary.md into out.
func writeCheck(out, head, detailsURL, title, summary string) error {
	if len(summary) > maxSummary {
		summary = summary[:maxSummary] + "\n\n(cut)"
	}
	c := checkRun{Name: checkName, HeadSHA: head, Status: "completed", Conclusion: "neutral", DetailsURL: detailsURL}
	c.Output.Title, c.Output.Summary = title, summary
	b, err := marshalIndent(c)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "check.json"), b, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "summary.md"), []byte(summary+"\n"), 0o644)
}

// reportUndecided is the check when the gate could not run to its end.
func reportUndecided(out, head, detailsURL, why string) error {
	why = strings.NewReplacer("\n", " ", "\r", " ").Replace(why)
	if len(why) > 300 {
		why = why[:300]
	}
	return writeCheck(out, head, detailsURL, "no decision this time",
		"The self-gate could not reach a decision: "+why+"\n\nThis check only warns. It never blocks a merge and is not a required check.")
}

// reportDecided is the check for a change the core tiered.
func reportDecided(out, head, detailsURL string, resp *response, a *author, packet string, verifyExit int, artifact string) error {
	var b strings.Builder
	title := fmt.Sprintf("tier %d: %s", resp.Tier, tierWords[resp.Tier])
	fmt.Fprintf(&b, "**Tier %d**: %s. This check only warns: nothing is held and nothing is blocked.\n\n", resp.Tier, tierWords[resp.Tier])
	b.WriteString("| Path or subject | Rule | Tier |\n| --- | --- | --- |\n")
	// Reasons that raise the tier come first and are all listed (to a bound); the tier 0 ones (non-runtime paths) are
	// listed too unless there are many, then counted.
	zero, more := 0, 0
	listed := 0
	for _, pass := range []bool{true, false} {
		for _, r := range resp.Reasons {
			if (r.Tier > 0) != pass {
				continue
			}
			if !pass && len(resp.Reasons) > 12 {
				zero++
				continue
			}
			if listed == 40 {
				if r.Tier > 0 {
					more++
				} else {
					zero++
				}
				continue
			}
			listed++
			fmt.Fprintf(&b, "| %s | %s | %d |\n", cell(r.Subject), cell(r.Rule), r.Tier)
		}
	}
	if len(resp.Reasons) == 0 {
		b.WriteString("| (none) | | |\n")
	}
	if more > 0 {
		fmt.Fprintf(&b, "| (%d more that raise the tier, not listed) | | |\n", more)
	}
	if zero > 0 {
		fmt.Fprintf(&b, "| (%d more, tier 0) | | 0 |\n", zero)
	}
	b.WriteString("\n")
	switch a.Kind {
	case "agent":
		fmt.Fprintf(&b, "- **Author:** agent %s, from the `Co-Authored-By` trailers of the pull request's commits (opened by %s)\n", code(a.AgentName), code(a.Login))
		if len(a.Agents) > 1 {
			fmt.Fprintf(&b, "- **Other agents named:** %s\n", code(strings.Join(a.Agents[1:], ", ")))
		}
	case "bot":
		fmt.Fprintf(&b, "- **Author:** the bot account %s; no agent trailer\n", code(a.Login))
	default:
		fmt.Fprintf(&b, "- **Author:** human (%s); no agent `Co-Authored-By` trailer\n", code(a.Login))
	}
	if len(a.Reviewers) == 0 {
		b.WriteString("- **Reviewers:** none yet (no approving review, no passing bot check)\n")
	} else {
		fmt.Fprintf(&b, "- **Reviewers:** %s\n", code(strings.Join(a.Reviewers, ", ")))
	}
	fmt.Fprintf(&b, "- **Other checks when this ran:** %s\n", a.CI)
	fmt.Fprintf(&b, "- **Changed paths:** %d", a.Paths)
	if a.Truncated {
		b.WriteString(" (the first 4000 were sent)")
	}
	b.WriteString("\n")
	if resp.PolicyRef != "" {
		fmt.Fprintf(&b, "- **Policy:** %s, read from the base branch\n", code(resp.PolicyRef))
	}
	note, ok := bundleNote(packet, resp, a)
	vw, vok := verifyWords(verifyExit)
	if !ok || !vok {
		// The evidence is the point of the gate: a bundle that does not verify, or has no record of this change, is
		// not a clean tier, so the title says so first (the conclusion stays neutral: the gate only warns).
		title = "evidence did not verify: " + title
	}
	fmt.Fprintf(&b, "- **Evidence bundle:** artifact %s. `clearance verify`: %s. %s%s", code(artifact), vw, strings.ToUpper(note[:1]), note[1:])
	if !ok || !vok {
		b.WriteString(" (CHECK THE BUNDLE)")
		b.WriteString("\n\n**The evidence did not verify.** The tier above is the core's decision; the bundle that should prove it does not stand up.")
		for _, e := range verifyErrors(filepath.Join(out, "verify.txt")) {
			fmt.Fprintf(&b, "\n- `clearance verify`: %s", e)
		}
		if !ok {
			fmt.Fprintf(&b, "\n- The bundle: %s", note)
		}
	}
	b.WriteString("\n\nThe gate ran from the base branch's workflow and binary; it read this pull request through the GitHub API and never ran its code. See `docs/self-gate.md`.\n")
	return writeCheck(out, head, detailsURL, title, b.String())
}

// verifyErrors is what `clearance verify` said failed, from its output: each [FAIL] line and the "- " problems under it.
func verifyErrors(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return []string{"its output (verify.txt) is not in the bundle"}
	}
	var out []string
	in := false
	for _, l := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "[FAIL]"):
			in = true
			out = append(out, strings.TrimSpace(strings.TrimPrefix(t, "[FAIL]")))
		case in && strings.HasPrefix(t, "- "):
			out = append(out, strings.TrimPrefix(t, "- "))
		default:
			in = false
		}
		if len(out) >= 10 {
			break
		}
	}
	if len(out) == 0 {
		return []string{"it did not pass (no failing check was named; see verify.txt)"}
	}
	return out
}

// cell is code(s) for a table cell: a pipe would end the cell, even inside a code span, so it is escaped.
func cell(s string) string { return strings.ReplaceAll(code(s), "|", "\\|") }
