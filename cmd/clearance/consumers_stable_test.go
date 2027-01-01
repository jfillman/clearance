package main

// docs/consumers.md calls the CLI commands and flags of docs/cli.md, and `clearance packet` with the flags of
// docs/packet.md, Stable. This test reads those pages and finds each command in the command tree and each flag in that
// command's flag set. A section whose heading says beta or experimental is left out.

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/cli"
)

var (
	docSpan     = regexp.MustCompile("`([^`]+)`")
	docFlag     = regexp.MustCompile(`(?:^|[\s\[(|])(--?[a-z][a-z-]*)`)
	docWord     = regexp.MustCompile(`^[a-z][a-z-]*$`)
	docHeading  = regexp.MustCompile(`^(#+) (.*)`)
	docNotYet   = regexp.MustCompile(`(?i)beta|experimental`)
	docCodeEnd  = regexp.MustCompile(`;| \| jq\b| #`)
	docSubPage  = regexp.MustCompile(`\]\((cli/[a-z-]+\.md)\)`)
	docTableSep = regexp.MustCompile(`^[|\- :]+$`)
)

// docUse is one command, or one flag of a command, as a page writes it. exact: the words are the command's whole name,
// as a heading or a table writes it; in an example, arguments may follow the name.
type docUse struct {
	command, flag string
	exact         bool
	where         string
}

// docCommand returns the words a command line starts with, up to its first argument or flag.
func docCommand(s string) string {
	var words []string
	for _, w := range strings.Fields(strings.TrimPrefix(s, "clearance ")) {
		if !docWord.MatchString(w) {
			break
		}
		words = append(words, w)
	}
	return strings.Join(words, " ")
}

// docUses reads one page. command is the command the page is about ("" when it is about several).
func docUses(page, text, command string) []docUse {
	var uses []docUse
	var spans []docUse // command: a span of prose that may start with a command's name
	section, skip, code := command, 0, false
	var table, pending, last string
	var rows []string // the commands of the command tables since the last heading
	every := ""       // the flags "Every command takes"
	add := func(cmd, text string, exact bool, where string) {
		for _, m := range docFlag.FindAllStringSubmatch(text, -1) {
			uses = append(uses, docUse{cmd, m[1], exact, where})
		}
	}
	flush := func() {
		for _, cmd := range rows {
			for _, s := range docSpan.FindAllStringSubmatch(every, -1) {
				add(cmd, s[1], true, every)
			}
		}
		rows, every = nil, ""
	}
	for _, line := range strings.Split(text, "\n") {
		where := page + ": " + line
		if strings.HasPrefix(line, "```") {
			code, last = !code, ""
			continue
		}
		if m := docHeading.FindStringSubmatch(line); m != nil && !code {
			flush()
			table = ""
			if skip > 0 && len(m[1]) > skip {
				continue
			}
			skip, section = 0, command
			if docNotYet.MatchString(m[2]) {
				skip = len(m[1])
			}
			if s := docSpan.FindStringSubmatch(m[2]); s != nil && strings.HasPrefix(s[1], "clearance ") {
				section = docCommand(s[1])
				if skip == 0 {
					uses = append(uses, docUse{section, "", true, where})
				}
			}
			continue
		}
		if skip > 0 {
			continue
		}
		if code {
			if l, ok := strings.CutSuffix(strings.TrimRight(line, " "), `\`); ok {
				pending += l + " "
				continue
			}
			l := strings.TrimPrefix(pending+line, "$ ")
			pending = ""
			switch {
			case strings.HasPrefix(l, "clearance "):
				l = docCodeEnd.Split(l, 2)[0]
				last = docCommand(l)
				uses = append(uses, docUse{last, "", false, where})
				add(last, l, false, where)
			case last != "" && strings.HasPrefix(strings.TrimSpace(l), "["):
				add(last, l, false, where) // the command goes on
			default:
				last = ""
			}
			continue
		}
		if strings.HasPrefix(line, "|") {
			cells := strings.Split(strings.Trim(line, "|"), " | ")
			switch {
			case table == "":
				table = strings.TrimSpace(cells[0])
			case docTableSep.MatchString(line):
			case table == "Flag":
				for _, s := range docSpan.FindAllStringSubmatch(cells[0], -1) {
					add(section, s[1], true, where)
				}
			case table == "Command":
				var got []string
				for _, s := range docSpan.FindAllStringSubmatch(cells[0], -1) {
					if !strings.HasPrefix(s[1], "-") {
						got = append(got, docCommand(s[1]))
						uses = append(uses, docUse{got[len(got)-1], "", true, where})
					}
					if len(got) > 0 {
						add(got[len(got)-1], s[1], true, where)
					}
				}
				for _, s := range docSpan.FindAllStringSubmatch(strings.Join(cells[1:], " "), -1) {
					switch {
					case !strings.HasPrefix(s[1], "-"):
						spans = append(spans, docUse{command: s[1], where: where})
					case len(got) == 1:
						add(got[0], s[1], true, where)
					}
				}
				rows = append(rows, got...)
			}
			continue
		}
		table = ""
		if strings.HasPrefix(line, "Every command takes ") {
			every = line
			continue
		}
		for i, s := range docSpan.FindAllStringSubmatch(line, -1) {
			switch {
			case i == 0 && strings.HasPrefix(line, "`clearance "):
				uses = append(uses, docUse{docCommand(s[1]), "", false, where})
				spans = append(spans, docUse{command: s[1], where: where})
			case !strings.HasPrefix(s[1], "-"):
				spans = append(spans, docUse{command: s[1], where: where})
			case section != "" && !strings.Contains(line, "takes no "):
				add(section, s[1], true, where)
			}
		}
	}
	flush()
	// Prose such as `exceptions resolve --plan`: flags of a command the page names elsewhere. Other spans are not commands.
	named := map[string]bool{}
	for _, u := range uses {
		named[u.command] = true
	}
	for _, s := range spans {
		if cmd := docCommand(s.command); named[cmd] {
			add(cmd, s.command, false, s.where)
		}
	}
	return uses
}

// flagRun runs `clearance <command> <args> <flag>=1 -h` and reports whether the flag parser refused the flag as
// unknown. -h ends the command at its flags; the cancelled context ends anything that would go further.
func flagRun(command string, args []string, flag string) (unknown bool) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	argv := append(append(strings.Fields(command), args...), flag+"=1", "-h")
	cli.Main(ctx, argv, &out, &out)
	return strings.Contains(out.String(), "flag provided but not defined: -"+strings.TrimLeft(flag, "-")+"\n")
}

// flagExists looks for the flag in the command's flag sets. probed is false when none of them could be asked.
func flagExists(command, flag string) (found, probed bool) {
	forms := [][]string{nil}
	if command == "attest verify" {
		forms = append(forms, []string{"c-1"}) // with a change id it is the person command, with other flags
	}
	for _, args := range forms {
		if !flagRun(command, args, "--no-such-flag") {
			continue // this form does not reach a flag parser
		}
		probed = true
		found = found || !flagRun(command, args, flag)
	}
	return found, probed
}

func TestStableCLIInTheDocsExists(t *testing.T) {
	read := func(page string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "docs", filepath.FromSlash(page)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// The Stable bullet of consumers.md names the pages and the flags it leaves out.
	_, stable, ok := strings.Cut(read("consumers.md"), "\n**Stable**\n")
	stable, _, ok2 := strings.Cut(stable, "\n**Beta**\n")
	_, bullet, ok3 := strings.Cut(stable, "\n- The CLI commands and flags documented in ")
	bullet, _, _ = strings.Cut(bullet, "\n- ")
	bullet = strings.Join(strings.Fields(bullet), " ")
	index := regexp.MustCompile(`^\[[^\]]+\]\(([a-z-]+\.md)\)`).FindStringSubmatch(bullet)
	own := regexp.MustCompile("`clearance ([a-z -]+)` with the flags in \\[[^\\]]+\\]\\(([a-z-]+\\.md)\\)").FindStringSubmatch(bullet)
	_, except, ok4 := strings.Cut(bullet, ", except ")
	if !ok || !ok2 || !ok3 || !ok4 || index == nil || own == nil {
		t.Fatalf("consumers.md: the Stable bullet about the CLI is not as the test reads it: %q", bullet)
	}
	left := map[string]bool{}
	for _, s := range docSpan.FindAllStringSubmatch(except, -1) {
		left[own[1]+" "+s[1]] = true
	}

	pages := map[string]string{own[2]: own[1]} // page -> the command it is about
	subPages := docSubPage.FindAllStringSubmatch(read(index[1]), -1)
	if len(subPages) == 0 {
		t.Fatalf("%s links no page under cli/", index[1])
	}
	for _, m := range subPages {
		pages[m[1]] = ""
	}

	names := cli.Names()
	checked := map[string]bool{}
	for page, about := range pages {
		commands, flags := 0, 0
		for _, u := range docUses(page, read(page), about) {
			words := strings.Fields(u.command)
			for !u.exact && len(words) > 0 && !slices.Contains(names, strings.Join(words, " ")) {
				words = words[:len(words)-1]
			}
			command := strings.Join(words, " ")
			if !slices.Contains(names, command) {
				t.Errorf("no command %q\n  %s", u.command, u.where)
				continue
			}
			if u.flag == "" {
				commands++
				continue
			}
			flags++
			key := command + " " + u.flag
			if left[key] || checked[key] {
				continue
			}
			checked[key] = true
			switch found, probed := flagExists(command, u.flag); {
			case !probed:
				t.Errorf("%q: its flag set cannot be asked for %s\n  %s", command, u.flag, u.where)
			case !found:
				t.Errorf("%q has no flag %s\n  %s", command, u.flag, u.where)
			}
		}
		if commands == 0 || flags == 0 {
			t.Errorf("%s: found %d commands and %d flags: the parser is out of date", page, commands, flags)
		}
	}
}
