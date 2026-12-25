// Package requiredchecks guards the names of the required checks (.github/required-checks.txt). GitHub matches a required
// check by the job's name alone, so a second job with the same name, even a skipped one in another workflow, can answer
// for the real one. The test reads the repository only: it cannot see the ruleset on GitHub.
package requiredchecks

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const root = "../../.."

type workflow struct {
	On   yaml.Node `yaml:"on"`
	Jobs map[string]struct {
		Name     string `yaml:"name"`
		Uses     string `yaml:"uses"`
		Strategy struct {
			Matrix yaml.Node `yaml:"matrix"`
		} `yaml:"strategy"`
	} `yaml:"jobs"`
}

var expression = regexp.MustCompile(`\$\{\{.*?\}\}`)

// checkName matches every check name a job can have. An expression in the name can become any text. A matrix job without an
// expression in its name gets its values added, as in "test (3.13)". A job that calls a workflow reports "job / inner job".
// The name without either counts too: a job that its `if` skips is not expanded, so it can report the plain name.
func checkName(id, name string, matrix, calls bool) *regexp.Regexp {
	if name == "" {
		name = id
	}
	var p strings.Builder
	last := 0
	for _, at := range expression.FindAllStringIndex(name, -1) {
		p.WriteString(regexp.QuoteMeta(name[last:at[0]]) + ".*")
		last = at[1]
	}
	p.WriteString(regexp.QuoteMeta(name[last:]))
	if matrix && last == 0 {
		p.WriteString(`(?: \(.*\))?`)
	}
	if calls {
		p.WriteString("(?: / .*)?")
	}
	return regexp.MustCompile("^(?:" + p.String() + ")$")
}

// problems says what is wrong with the required names, given each workflow file's content.
func problems(required []string, files map[string][]byte) []string {
	var out []string
	from := map[string][]string{}
	for _, file := range slices.Sorted(maps.Keys(files)) {
		var w workflow
		if err := yaml.Unmarshal(files[file], &w); err != nil {
			out = append(out, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		for _, id := range slices.Sorted(maps.Keys(w.Jobs)) {
			j := w.Jobs[id]
			re := checkName(id, j.Name, !j.Strategy.Matrix.IsZero(), j.Uses != "")
			for _, r := range required {
				if !re.MatchString(r) {
					continue
				}
				from[r] = append(from[r], file+" job "+id)
				if !onPullRequest(w.On) {
					out = append(out, fmt.Sprintf("%s: %s job %s does not run on pull_request", r, file, id))
				}
			}
		}
	}
	for _, r := range required {
		if n := len(from[r]); n != 1 {
			out = append(out, fmt.Sprintf("%s: %d jobs can have this name, want 1: %s", r, n, strings.Join(from[r], ", ")))
		}
	}
	return out
}

// onPullRequest reports whether `on:` names pull_request, as a word, in a list or as a key.
func onPullRequest(on yaml.Node) bool {
	if on.Kind == yaml.ScalarNode {
		return on.Value == "pull_request"
	}
	for i, n := range on.Content {
		if n.Value == "pull_request" && (on.Kind == yaml.SequenceNode || i%2 == 0) {
			return true
		}
	}
	return false
}

func list(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, ".github/required-checks.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for line := range strings.Lines(string(raw)) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	if len(out) == 0 || !slices.IsSorted(out) || len(slices.Compact(slices.Clone(out))) != len(out) {
		t.Fatalf("the list must be sorted, without repeats and not empty: %q", out)
	}
	return out
}

func TestEachRequiredCheckIsOneJob(t *testing.T) {
	files := map[string][]byte{}
	for _, pattern := range []string{"*.yaml", "*.yml"} {
		paths, err := filepath.Glob(filepath.Join(root, ".github/workflows", pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths {
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			files[filepath.Base(p)] = raw
		}
	}
	for _, p := range problems(list(t), files) {
		t.Error(p)
	}
}

// The two pages that name the required checks name all of them.
func TestThePagesNameEveryRequiredCheck(t *testing.T) {
	for file, part := range map[string]*regexp.Regexp{
		"CLAUDE.md":     regexp.MustCompile("(?s)Required checks on `main`.*?\n\n"),
		"GOVERNANCE.md": regexp.MustCompile("(?s)## How changes are made.*?\n## "),
	} {
		raw, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		text := part.FindString(string(raw))
		for _, r := range list(t) {
			if !strings.Contains(text, "`"+r+"`") {
				t.Errorf("%s does not name the required check `%s`", file, r)
			}
		}
	}
}

func TestProblems(t *testing.T) {
	const real = "on: {pull_request: {}}\njobs: {install: {runs-on: x}}"
	for name, c := range map[string]struct {
		other string
		want  string // "" for no problem
	}{
		"another name":                  {"on: push\njobs: {evals: {name: evals install}}", ""},
		"the same id":                   {"on: push\njobs: {install: {if: false}}", "2 jobs"},
		"the same name":                 {"on: push\njobs: {evals: {name: install}}", "2 jobs"},
		"a name from a matrix":          {"on: push\njobs: {evals: {name: '${{ matrix.part }}', strategy: {matrix: {part: [install]}}}}", "2 jobs"},
		"part of a name from a matrix":  {"on: push\njobs: {evals: {name: 'in${{ matrix.part }}'}}", "2 jobs"},
		"the id with values behind it":  {"on: push\njobs: {install: {strategy: {matrix: {go: [1, 2]}}}}", "2 jobs"},
		"a called workflow's job":       {"on: push\njobs: {install: {uses: ./.github/workflows/chart.yaml}}", "2 jobs"},
		"a file that cannot be read":    {"jobs: [", "b.yaml"},
		"an id hidden by another name":  {"on: push\njobs: {install: {name: evals}}", ""},
		"no job, only a word in a step": {"on: push\njobs: {evals: {steps: [{name: install}]}}", ""},
	} {
		got := problems([]string{"install"}, map[string][]byte{"a.yaml": []byte(real), "b.yaml": []byte(c.other)})
		if (c.want == "") != (len(got) == 0) || !strings.Contains(strings.Join(got, "\n"), c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	for name, c := range map[string]struct{ file, want string }{
		"no job has the name":   {"on: pull_request\njobs: {render: {}}", "0 jobs"},
		"not on pull requests":  {"on: [push, workflow_call]\njobs: {install: {}}", "does not run on pull_request"},
		"a branch of that name": {"on: {push: {branches: [pull_request]}}\njobs: {install: {}}", "does not run on pull_request"},
		"on, as a word":         {"on: pull_request\njobs: {install: {}}", ""},
		"on, as a list":         {"on: [push, pull_request]\njobs: {install: {}}", ""},
	} {
		got := strings.Join(problems([]string{"install"}, map[string][]byte{"a.yaml": []byte(c.file)}), "\n")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
