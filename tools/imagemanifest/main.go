// Command imagemanifest prints a release's image manifest: every image and Helm chart of the release by digest, as one JSON
// file a mirror can be filled from (.github/workflows/release.yaml signs it and attaches it to the Release).
//
//	go run ./tools/imagemanifest -version v0.1.0 -image clearance=ghcr.io/o/clearance@sha256:... -chart clearance=ghcr.io/o/charts/clearance@sha256:...
//
// Every -image and -chart is name=repository@sha256:<64 hex>; anything else exits 1, so a release with a missing digest
// publishes no manifest. Entries are sorted by name and the output is deterministic.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Entry is one image or chart.
type Entry struct {
	Name       string `json:"name"`
	Repository string `json:"repository"`
	Digest     string `json:"digest"`
	Reference  string `json:"reference"`
}

// Manifest is the file the release publishes.
type Manifest struct {
	Version string  `json:"version"`
	Images  []Entry `json:"images"`
	Charts  []Entry `json:"charts"`
}

var (
	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	refRE  = regexp.MustCompile(`^([a-z0-9][a-z0-9.:/_-]*)@(sha256:[0-9a-f]{64})$`)
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func parse(kind string, specs []string) ([]Entry, error) {
	var out []Entry
	seen := map[string]bool{}
	for _, s := range specs {
		name, ref, ok := strings.Cut(s, "=")
		if !ok || !nameRE.MatchString(name) {
			return nil, fmt.Errorf("%s %q: want name=repository@sha256:<64 hex>", kind, s)
		}
		m := refRE.FindStringSubmatch(ref)
		if m == nil {
			return nil, fmt.Errorf("%s %s: %q is not repository@sha256:<64 hex>", kind, name, ref)
		}
		if seen[name] {
			return nil, fmt.Errorf("%s %s is listed twice", kind, name)
		}
		seen[name] = true
		out = append(out, Entry{Name: name, Repository: m[1], Digest: m[2], Reference: ref})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no %s", kind)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func build(version string, images, charts []string) (*Manifest, error) {
	if !regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(version) {
		return nil, errors.New("-version is vX.Y.Z")
	}
	im, err := parse("image", images)
	if err != nil {
		return nil, err
	}
	ch, err := parse("chart", charts)
	if err != nil {
		return nil, err
	}
	return &Manifest{Version: version, Images: im, Charts: ch}, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("imagemanifest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	version := fs.String("version", "", "the release tag, vX.Y.Z")
	var images, charts list
	fs.Var(&images, "image", "name=repository@sha256:<64 hex> (repeatable)")
	fs.Var(&charts, "chart", "name=repository@sha256:<64 hex> (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	m, err := build(*version, images, charts)
	if err != nil {
		fmt.Fprintln(stderr, "imagemanifest:", err)
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		fmt.Fprintln(stderr, "imagemanifest:", err)
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
