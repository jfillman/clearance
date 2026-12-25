// Command licenses writes the licence texts a container image must carry, from the modules its programs are built from.
//
//	go run ./tools/licenses -out /out/licenses -root . -goos linux -goarch amd64 ./cmd/clearance
//	go run ./tools/licenses programs -out DIR FILE=MODULE@VERSION=SUM[,...]...    # finished programs of others (Helm, kustomize)
//	go run ./tools/licenses check -tree DIR        # an image's files, unpacked: every module in its programs has a text
//
// It asks `go list -deps` which packages the named programs are built from on that platform, and copies, for every module
// among them, the licence files at the module's root and in each linked package's directory and the directories above it
// (some modules hold copied code under a licence of its own). Under -out:
//
//	LICENSE, NOTICE                    Clearance's own, from -root
//	go/<version>/...                   the Go standard library's
//	modules/<path>@<version>/...       each module's, at the place they have in the module
//	clearance/<directory>/...          code of others kept in this repository (internal/argosrc/globv1)
//
// A module with no licence file that is recognised by its name fails the build, unless exceptions names it with a reason.
// A program somebody else built says which modules it holds, but not which of their packages: `programs` downloads each
// module, compares it with the checksum in the program, and takes every licence file of the module. The program's own
// module carries no checksum there, and neither does one built from the same source tree ("(devel)", kustomize has three):
// those are given on the command line, the program's own first.
//
// Nothing is kept in the repository: the texts are the ones of the versions the build uses. It imports only the standard
// library, so the images whose module is not the core's run it as a file (`go run /tools/licenses/main.go`).
package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// exceptions are modules that may be linked without a licence file, each with the reason.
var exceptions = map[string]string{}

var (
	licenceRE = regexp.MustCompile(`(?i)^(licen[cs]es?|copying|unlicense)([-_.][a-z0-9_.-]+)?$`)
	besideRE  = regexp.MustCompile(`(?i)^(notice|patents|copyright|authors)([-_.][a-z0-9_.-]+)?$`)
	// Some projects keep the texts in a directory, under names such as Apache-2.0.txt (the REUSE layout): all of it is taken.
	licenceDirRE = regexp.MustCompile(`(?i)^licen[cs]es?$`)
	notTextRE    = regexp.MustCompile(`(?i)\.(go|s|c|h|py|js|sh|json|ya?ml|tmpl)$`)
)

func isLicence(name string) bool { return licenceRE.MatchString(name) && !notTextRE.MatchString(name) }

func isText(name string) bool {
	return isLicence(name) || besideRE.MatchString(name) && !notTextRE.MatchString(name)
}

// textsIn are the names, relative to dir, of the texts in dir and in a licences directory in it, and whether a licence is
// among them.
func textsIn(dir string) (names []string, licence bool, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, err
	}
	for _, e := range entries {
		switch {
		case e.Type().IsRegular() && isText(e.Name()):
			names = append(names, e.Name())
			licence = licence || isLicence(e.Name())
		case e.IsDir() && licenceDirRE.MatchString(e.Name()):
			err := filepath.WalkDir(filepath.Join(dir, e.Name()), func(p string, d fs.DirEntry, err error) error {
				if err == nil && d.Type().IsRegular() && !notTextRE.MatchString(d.Name()) {
					rel, _ := filepath.Rel(dir, p)
					names, licence = append(names, rel), true
				}
				return err
			})
			if err != nil {
				return nil, false, err
			}
		}
	}
	return names, licence, nil
}

// Module is what `go list` says of a module.
type Module struct {
	Path, Version, Dir string
	Main               bool
	Replace            *Module
}

// Package is what `go list` says of a package.
type Package struct {
	ImportPath, Dir string
	Standard        bool
	Module          *Module
}

func main() {
	args, run := os.Args[1:], write
	if len(args) > 0 {
		switch args[0] {
		case "check":
			args, run = args[1:], check
		case "programs":
			args, run = args[1:], programs
		}
	}
	if err := run(args, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "licenses:", err)
		os.Exit(1)
	}
}

func write(args []string, out io.Writer) error {
	fl := flag.NewFlagSet("licenses", flag.ContinueOnError)
	dst := fl.String("out", "", "the directory to write (it must not exist)")
	root := fl.String("root", "", "the directory that holds Clearance's LICENSE and NOTICE")
	goos := fl.String("goos", runtime.GOOS, "the operating system the programs are built for")
	goarch := fl.String("goarch", runtime.GOARCH, "the architecture the programs are built for")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *dst == "" || *root == "" || fl.NArg() == 0 {
		return errors.New("usage: licenses -out DIR -root DIR [-goos OS] [-goarch ARCH] PACKAGE...")
	}
	pkgs, err := listPackages(".", *goos, *goarch, fl.Args())
	if err != nil {
		return err
	}
	goroot, err := goOutput("env", "GOROOT")
	if err != nil {
		return err
	}
	goversion, err := goOutput("env", "GOVERSION")
	if err != nil {
		return err
	}
	files, err := Collect(pkgs, strings.TrimSpace(string(goroot)), strings.TrimSpace(string(goversion)), exceptions)
	if err != nil {
		return err
	}
	for _, n := range []string{"LICENSE", "NOTICE"} {
		files[n] = filepath.Join(*root, n)
	}
	n, err := WriteFiles(*dst, files)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "licenses: %d files, %d bytes in %s\n", len(files), n, *dst)
	return nil
}

// want is a module and the checksum it must have.
type want struct{ Path, Version, Sum string }

// programs writes the texts for finished programs of others.
func programs(args []string, out io.Writer) error {
	fl := flag.NewFlagSet("licenses programs", flag.ContinueOnError)
	dst := fl.String("out", "", "the directory to write (it must not exist)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *dst == "" || fl.NArg() == 0 {
		return errors.New("usage: licenses programs -out DIR FILE=MODULE@VERSION=SUM[,...]...")
	}
	goroot, err := goOutput("env", "GOROOT")
	if err != nil {
		return err
	}
	files, mods := map[string]string{}, map[want]bool{}
	for _, a := range fl.Args() {
		file, own, err := parseProgram(a)
		if err != nil {
			return err
		}
		info, err := buildinfo.ReadFile(file)
		if err != nil {
			return err
		}
		ms, err := modulesOf(info, own)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		for _, m := range ms {
			mods[m] = true
		}
		// The text of the Go release at hand stands for the release the program was built with. LICENSE and PATENTS are
		// identical in go1.24.0 (kustomize), go1.26.4 (Helm) and go1.26.12 (compared 2026-12-25): compare again when one moves.
		if err := textsUnder(strings.TrimSpace(string(goroot)), "go/"+strings.Fields(info.GoVersion)[0], false, files); err != nil {
			return err
		}
	}
	dirs, err := download(mods)
	if err != nil {
		return err
	}
	var missing []string
	for m, dir := range dirs {
		if err := textsUnder(dir, "modules/"+m.Path+"@"+m.Version, true, files); err != nil {
			missing = append(missing, err.Error())
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return errors.New(strings.Join(missing, "\nlicenses: "))
	}
	n, err := WriteFiles(*dst, files)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "licenses: %d modules, %d files, %d bytes in %s\n", len(mods), len(files), n, *dst)
	return nil
}

// parseProgram reads FILE=MODULE@VERSION=SUM[,MODULE@VERSION=SUM...] (a sum is base64: no comma, and it may end in "=").
func parseProgram(arg string) (file string, given []want, err error) {
	file, rest, _ := strings.Cut(arg, "=")
	for _, one := range strings.Split(rest, ",") {
		mod, sum, _ := strings.Cut(one, "=")
		p, v, _ := strings.Cut(mod, "@")
		if file == "" || p == "" || v == "" || !strings.HasPrefix(sum, "h1:") {
			return "", nil, fmt.Errorf("%q is not FILE=MODULE@VERSION=h1:SUM[,...]", arg)
		}
		given = append(given, want{p, v, sum})
	}
	return file, given, nil
}

// modulesOf is the modules a program was built from. A replaced module is what replaced it; one with no checksum must be
// among the given ones, and every given one must be in the program. The first of them is the program's own.
func modulesOf(info *buildinfo.BuildInfo, given []want) ([]want, error) {
	byPath, used := map[string]want{}, map[string]bool{given[0].Path: true}
	for _, g := range given {
		byPath[g.Path] = g
	}
	// kustomize's release program names no main module at all ("command-line-arguments").
	if own := given[0]; info.Main.Path != "" && info.Main.Path != own.Path {
		return nil, fmt.Errorf("the program is %s, not %s", info.Main.Path, own.Path)
	} else if v := info.Main.Version; v != "" && v != "(devel)" && v != own.Version {
		return nil, fmt.Errorf("the program is %s %s, not %s", own.Path, v, own.Version)
	}
	out := []want{given[0]}
	for _, m := range info.Deps {
		if m.Replace != nil {
			m = m.Replace
		}
		w := want{m.Path, m.Version, m.Sum}
		if m.Sum == "" {
			g, ok := byPath[m.Path]
			if !ok || m.Version != "(devel)" && m.Version != g.Version {
				return nil, fmt.Errorf("the program has no checksum for %s@%s: give it", m.Path, m.Version)
			}
			used[m.Path], w = true, g
		}
		if w != given[0] {
			out = append(out, w)
		}
	}
	for _, g := range given {
		if !used[g.Path] {
			return nil, fmt.Errorf("%s is given, but the program does not need it", g.Path)
		}
	}
	return out, nil
}

// download fetches the modules and says where each is; one whose checksum is not the wanted one is an error.
func download(mods map[want]bool) (map[want]string, error) {
	args := []string{"mod", "download", "-json"}
	sums := map[string]want{}
	for m := range mods {
		name := m.Path + "@" + m.Version
		if have, ok := sums[name]; ok && have != m {
			return nil, fmt.Errorf("%s: two programs name different checksums", name)
		}
		sums[name] = m
		args = append(args, name)
	}
	sort.Strings(args[3:])
	b, err := goOutput(args...)
	if err != nil {
		return nil, err
	}
	dirs := map[want]string{}
	for dec := json.NewDecoder(bytes.NewReader(b)); ; {
		var d struct{ Path, Version, Dir, Sum string }
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("go mod download: %w", err)
		}
		m := sums[d.Path+"@"+d.Version]
		if d.Sum != m.Sum {
			return nil, fmt.Errorf("%s@%s: the download's checksum is %s, the program's is %s", d.Path, d.Version, d.Sum, m.Sum)
		}
		dirs[m] = d.Dir
	}
	if len(dirs) != len(mods) {
		return nil, fmt.Errorf("go mod download: %d of %d modules", len(dirs), len(mods))
	}
	return dirs, nil
}

// textsUnder adds the texts at top, and with all those of every directory below it. top itself must hold a licence.
func textsUnder(top, into string, all bool, files map[string]string) error {
	mod, _, _ := strings.Cut(strings.TrimPrefix(into, "modules/"), "@")
	if !hasLicence(top) && exceptions[mod] == "" {
		return fmt.Errorf("no licence file is recognised in: %s", into)
	}
	return filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		if p != top && (!all || d.Name() == "testdata") { // a test's files are not in a program
			return filepath.SkipDir
		}
		names, _, err := textsIn(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(top, p)
		if err != nil {
			return err
		}
		for _, n := range names {
			files[path.Join(into, filepath.ToSlash(rel), filepath.ToSlash(n))] = filepath.Join(p, n)
		}
		return nil
	})
}

func goOutput(args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return b, nil
}

// listPackages are the packages the named ones are built from on a platform, in the module at dir.
func listPackages(dir, goos, goarch string, patterns []string) ([]Package, error) {
	cmd := exec.Command("go", append([]string{"list", "-deps", "-json=ImportPath,Dir,Standard,Module"}, patterns...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	var pkgs []Package
	for dec := json.NewDecoder(bytes.NewReader(b)); ; {
		var p Package
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			return pkgs, nil
		} else if err != nil {
			return nil, fmt.Errorf("go list: %w", err)
		}
		pkgs = append(pkgs, p)
	}
}

// Collect maps each file to write (slash-separated, relative) to the file it is copied from. Its error names every module
// that has no licence file.
func Collect(pkgs []Package, goroot, goversion string, exceptions map[string]string) (map[string]string, error) {
	files, licensed, missing := map[string]string{}, map[string]bool{}, map[string]bool{}
	// add takes the texts of dir and of the directories above it, up to and with top.
	add := func(top, dir, into string, withTop bool) (bool, error) {
		rel, err := filepath.Rel(top, dir)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return false, fmt.Errorf("%s is not under %s", dir, top)
		}
		atTop := false
		for {
			if rel != "." || withTop {
				names, licence, err := textsIn(filepath.Join(top, rel))
				if err != nil {
					return false, err
				}
				for _, n := range names {
					files[path.Join(into, filepath.ToSlash(rel), filepath.ToSlash(n))] = filepath.Join(top, rel, n)
				}
				atTop = atTop || rel == "." && licence
			}
			if rel == "." {
				return atTop, nil
			}
			rel = filepath.Dir(rel)
		}
	}
	for _, p := range pkgs {
		switch {
		case p.ImportPath == "unsafe" && p.Dir == "":
		case p.Standard:
			ok, err := add(goroot, p.Dir, "go/"+goversion, true)
			if err != nil {
				return nil, err
			}
			if !ok {
				missing["the Go standard library ("+goroot+")"] = true
			}
		case p.Module == nil:
			return nil, fmt.Errorf("package %s belongs to no module", p.ImportPath)
		case p.Module.Main:
			// Clearance's own licence is written once, from -root: only what a directory below adds is taken here.
			if _, err := add(p.Module.Dir, p.Dir, "clearance", false); err != nil {
				return nil, err
			}
		default:
			m := *p.Module
			if m.Replace != nil {
				m = *m.Replace
			}
			name := m.Path + "@" + m.Version
			ok, err := add(m.Dir, p.Dir, "modules/"+name, true)
			if err != nil {
				return nil, err
			}
			licensed[name] = licensed[name] || ok
			if !ok && exceptions[m.Path] == "" {
				missing["module "+name] = true
			}
		}
	}
	if len(licensed) == 0 && len(files) == 0 {
		return nil, errors.New("no package found")
	}
	if len(missing) > 0 {
		var names []string
		for n := range missing {
			names = append(names, n)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("no licence file is recognised in: %s. Its text must travel with the program: see exceptions in tools/licenses/main.go",
			strings.Join(names, ", "))
	}
	return files, nil
}

// WriteFiles copies the files under a new directory, readable by every user, and says how many bytes it wrote.
func WriteFiles(dst string, files map[string]string) (int64, error) {
	if _, err := os.Lstat(dst); err == nil {
		return 0, fmt.Errorf("%s exists", dst)
	}
	var total int64
	for name, from := range files {
		b, err := os.ReadFile(from)
		if err != nil {
			return 0, err
		}
		if len(bytes.TrimSpace(b)) == 0 {
			return 0, fmt.Errorf("%s is empty", from)
		}
		to := filepath.Join(dst, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return 0, err
		}
		if err := os.WriteFile(to, b, 0o644); err != nil {
			return 0, err
		}
		total += int64(len(b))
	}
	// The process's umask may have taken bits away.
	return total, filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o755)
		}
		return os.Chmod(p, 0o644)
	})
}

// check reads an unpacked image: every Go program in it, and for each module the program says it was built from, a licence
// text under licenses/ that every user can read.
func check(args []string, out io.Writer) error {
	fl := flag.NewFlagSet("licenses check", flag.ContinueOnError)
	tree := fl.String("tree", "", "the directory the image's files were unpacked into")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *tree == "" || fl.NArg() != 0 {
		return errors.New("usage: licenses check -tree DIR")
	}
	programs, bad, err := CheckTree(*tree)
	if err != nil {
		return err
	}
	if len(bad) > 0 {
		return errors.New(strings.Join(bad, "\nlicenses: "))
	}
	fmt.Fprintf(out, "licenses: every module of %s has a text\n", strings.Join(programs, ", "))
	if _, err := os.Stat(filepath.Join(*tree, "licenses", "WEB-UI.txt")); err == nil {
		fmt.Fprintln(out, "licenses: known exception: the web UI's own libraries have no texts yet (/licenses/WEB-UI.txt)")
	}
	return nil
}

// CheckTree is check's work: the programs it found and what is wrong.
func CheckTree(tree string) (programs, bad []string, err error) {
	texts := filepath.Join(tree, "licenses")
	for _, n := range []string{"LICENSE", "NOTICE"} {
		if st, err := os.Stat(filepath.Join(texts, n)); err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			bad = append(bad, "the image has no /licenses/"+n)
		}
	}
	err = filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(tree, p)
		name := "/" + filepath.ToSlash(rel)
		if name == "/licenses" || strings.HasPrefix(name, "/licenses/") {
			st, err := d.Info()
			if err != nil {
				return err
			}
			want := fs.FileMode(0o444)
			if d.IsDir() {
				want = 0o555
			}
			if st.Mode().Perm()&want != want {
				bad = append(bad, fmt.Sprintf("%s has mode %04o: not every user can read it", name, st.Mode().Perm()))
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := buildinfo.ReadFile(p)
		if err != nil {
			return nil // not a Go program
		}
		programs = append(programs, name)
		if !hasLicence(filepath.Join(texts, "go", strings.Fields(info.GoVersion)[0])) {
			bad = append(bad, fmt.Sprintf("%s: no licence text for the standard library of %s", name, info.GoVersion))
		}
		for _, m := range info.Deps {
			if m.Replace != nil {
				m = m.Replace
			}
			if !hasModule(texts, m.Path, m.Version) && exceptions[m.Path] == "" {
				bad = append(bad, fmt.Sprintf("%s: no licence text for %s@%s", name, m.Path, m.Version))
			}
		}
		return nil
	})
	if err == nil && len(programs) == 0 {
		bad = append(bad, "the image has no Go program: nothing was checked")
	}
	return programs, bad, err
}

func hasLicence(dir string) bool {
	_, licence, err := textsIn(dir)
	return err == nil && licence
}

// hasModule says whether a module's text is there. A module of the program's own source tree has no version of its own in
// the program: any version will do.
func hasModule(texts, mod, version string) bool {
	dir := filepath.Join(texts, "modules", filepath.FromSlash(mod))
	if version != "(devel)" {
		return hasLicence(dir + "@" + version)
	}
	entries, _ := os.ReadDir(filepath.Dir(dir))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), filepath.Base(dir)+"@") && hasLicence(filepath.Join(filepath.Dir(dir), e.Name())) {
			return true
		}
	}
	return false
}
