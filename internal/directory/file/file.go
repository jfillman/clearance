// Package file is a group directory read from one YAML file, for an install with no Backstage. It implements the same
// three lookups the Backstage directory serves: gate.Directory (a person's groups), gate.Owners (an app's owner
// group) and api.Ownership (the apps a person owns), so the gate's approver rules work unchanged.
//
// The schema (public contract, apiVersion clearance.directory/v1):
//
//	apiVersion: clearance.directory/v1
//	groups:
//	  team-web:
//	    members: [user:alice, user:bob]
//	apps:
//	  web:
//	    owner: team-web
//
// Parsing is strict: an unknown field, a member that is not user:<login>, an app owned by an undefined group, a
// repeated key, an alias or a file over MaxBytes is an error. A group is reported as group:default/<name>, the form
// the Backstage directory reports, so a record names the same group whichever directory is in use.
package file

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/vocab"
)

// APIVersion is the schema's apiVersion.
const APIVersion = "clearance.directory/v1"

// MaxBytes caps the file.
const MaxBytes = 1 << 20

var (
	nameRx  = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	loginRx = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._@-]{0,126}[A-Za-z0-9])?$`)
)

// Snapshot is one parsed, validated file.
type Snapshot struct {
	// Hash is the sha256 of the file's bytes, hex.
	Hash string
	// Groups maps a group name to its members (lower-cased logins, sorted).
	Groups map[string][]string
	// Apps maps an app to its owner group's name.
	Apps map[string]string

	byPerson map[string][]string // login -> group refs, sorted
}

// GroupRef is the ref of a group name.
func GroupRef(name string) string { return "group:default/" + name }

// Parse reads and validates a directory file. Every problem found is named in the error.
func Parse(data []byte) (*Snapshot, error) {
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("directory file: larger than %d bytes", MaxBytes)
	}
	sum := sha256.Sum256(data)
	var root yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("directory file: empty")
		}
		return nil, fmt.Errorf("directory file: not YAML: %w", err)
	}
	// Only io.EOF ends the stream: a later document that does not parse is an error too, never ignored.
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("directory file: not YAML: %w", err)
		}
		return nil, errors.New("directory file: more than one YAML document")
	}
	if err := noAnchors(&root); err != nil {
		return nil, err
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 {
		return nil, errors.New("directory file: empty")
	}
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	top, ok := mapping(root.Content[0], "the document", bad)
	if !ok {
		return nil, errors.New("directory file: " + strings.Join(errs, "; "))
	}
	s := &Snapshot{Hash: hex.EncodeToString(sum[:]), Groups: map[string][]string{}, Apps: map[string]string{},
		byPerson: map[string][]string{}}
	seenVersion := false
	for _, kv := range top {
		switch kv.key {
		case "apiVersion":
			seenVersion = true
			if kv.val.Kind != yaml.ScalarNode || kv.val.Value != APIVersion {
				bad("apiVersion must be %s", APIVersion)
			}
		case "groups":
			parseGroups(kv.val, s, bad)
		case "apps":
			parseApps(kv.val, s, bad)
		default:
			bad("unknown field %q", kv.key)
		}
	}
	if !seenVersion {
		bad("apiVersion is required (%s)", APIVersion)
	}
	for app, owner := range s.Apps {
		if _, ok := s.Groups[owner]; !ok {
			bad("app %q is owned by group %q, which is not defined", app, owner)
		}
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return nil, errors.New("directory file: " + strings.Join(errs, "; "))
	}
	for g, members := range s.Groups {
		for _, m := range members {
			s.byPerson[m] = append(s.byPerson[m], GroupRef(g))
		}
	}
	for _, refs := range s.byPerson {
		sort.Strings(refs)
	}
	return s, nil
}

// noAnchors refuses an anchor or an alias anywhere in the tree, on a scalar as on a container.
func noAnchors(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return errors.New("directory file: anchors and aliases are not allowed")
	}
	for _, c := range n.Content {
		if err := noAnchors(c); err != nil {
			return err
		}
	}
	return nil
}

type pair struct {
	key string
	val *yaml.Node
}

// mapping lists a mapping's pairs, naming a repeated key, a non-scalar key or an alias.
func mapping(n *yaml.Node, what string, bad func(string, ...any)) ([]pair, bool) {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		bad("%s: anchors and aliases are not allowed", what)
		return nil, false
	}
	if n.Kind != yaml.MappingNode {
		bad("%s must be a mapping", what)
		return nil, false
	}
	var out []pair
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.Tag == "!!merge" {
			bad("%s: a key is not a plain name", what)
			continue
		}
		if seen[k.Value] {
			bad("%s: repeated key %q", what, k.Value)
			continue
		}
		seen[k.Value] = true
		out = append(out, pair{k.Value, v})
	}
	return out, true
}

func parseGroups(n *yaml.Node, s *Snapshot, bad func(string, ...any)) {
	gs, ok := mapping(n, "groups", bad)
	if !ok {
		return
	}
	for _, g := range gs {
		if !nameRx.MatchString(g.key) {
			bad("group name %q is not a lowercase name", g.key)
			continue
		}
		fields, ok := mapping(g.val, "group "+g.key, bad)
		if !ok {
			continue
		}
		members := []string{}
		for _, f := range fields {
			if f.key != "members" {
				bad("group %q: unknown field %q", g.key, f.key)
				continue
			}
			if f.val.Kind != yaml.SequenceNode || f.val.Anchor != "" {
				bad("group %q: members must be a list", g.key)
				continue
			}
			set := map[string]bool{}
			for _, m := range f.val.Content {
				login, ok := strings.CutPrefix(m.Value, "user:")
				if m.Kind != yaml.ScalarNode || !ok || !loginRx.MatchString(login) {
					bad("group %q: member %q is not in the form user:<login>", g.key, m.Value)
					continue
				}
				login = strings.ToLower(login)
				if set[login] {
					bad("group %q: member user:%s is listed twice", g.key, login)
					continue
				}
				set[login] = true
				members = append(members, login)
			}
		}
		sort.Strings(members)
		s.Groups[g.key] = members
	}
}

func parseApps(n *yaml.Node, s *Snapshot, bad func(string, ...any)) {
	as, ok := mapping(n, "apps", bad)
	if !ok {
		return
	}
	for _, a := range as {
		if !nameRx.MatchString(a.key) {
			bad("app name %q is not a lowercase name", a.key)
			continue
		}
		fields, ok := mapping(a.val, "app "+a.key, bad)
		if !ok {
			continue
		}
		owner := ""
		for _, f := range fields {
			if f.key != "owner" {
				bad("app %q: unknown field %q", a.key, f.key)
				continue
			}
			if f.val.Kind != yaml.ScalarNode || !nameRx.MatchString(f.val.Value) {
				bad("app %q: owner must be a group name", a.key)
				continue
			}
			owner = f.val.Value
		}
		if owner == "" {
			bad("app %q has no owner", a.key)
			continue
		}
		s.Apps[a.key] = owner
	}
}

// Warning is something doctor names: legal, and a way for a change to be uncleared.
type Warning struct{ Kind, Subject, Message string }

// EmailOnly are the members, sorted, who are known by an email address and by no login: neither a member name nor an
// approver alias of theirs is one. A change whose proposer is named by a login (GitHub Actions' actor) cannot be compared
// with them, so they could clear their own.
func (s *Snapshot) EmailOnly(v vocab.Vocabulary) []string {
	out := []string{}
	for m := range s.byPerson {
		if email, login := v.NameForms(m); email && !login {
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

// People is how many people the file names.
func (s *Snapshot) People() int { return len(s.byPerson) }

// Warnings are the file's soft problems: an owner group with no members (a change nobody can clear), a group that
// owns no app, and each of gatedApps (the apps the install gates, if the caller knows them) that the file does not
// list (no owner). An app with no owner cannot be in a valid file: Parse refuses it.
func (s *Snapshot) Warnings(gatedApps []string) []Warning {
	var out []Warning
	for app, owner := range s.Apps {
		if len(s.Groups[owner]) == 0 {
			out = append(out, Warning{"empty-owner-group", app,
				fmt.Sprintf("app %q is owned by group %q, which has no members: nobody can clear its changes", app, owner)})
		}
	}
	for _, app := range gatedApps {
		if _, ok := s.Apps[app]; !ok {
			out = append(out, Warning{"no-owner", app, fmt.Sprintf("app %q has no owner in the file", app)})
		}
	}
	owned := map[string]bool{}
	for _, o := range s.Apps {
		owned[o] = true
	}
	for g := range s.Groups {
		if !owned[g] {
			out = append(out, Warning{"unused-group", g, fmt.Sprintf("group %q owns no app", g)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Subject < out[j].Subject
	})
	return out
}
