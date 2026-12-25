package gate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/jfillman/clearance/internal/kinds"
)

// SDK-6: the Terraform tier table is the embedded kind terraform-plan's rules (internal/kinds/builtin/
// terraform-plan.json), run by the kind engine. The kind holds the baseline; a policy that sets other tier-3 types,
// tag-only fields or tier-2 types (GatePolicy's TFTier3Types, TFTagFields, TFTier2Types: a deployment's, or what a
// clearance.yaml adds) gets the same kind with those rules replaced (planKind), so it keeps exactly its effect.

const (
	// ruleTFType is the prefix of a tier-3 type row: tf-type:<category>, the reason the Go table gave.
	ruleTFType = "tf-type:"
	// tier2Category is the category of clearance.yaml's tier-2 types: tf-type:tier2, at tier 2, on a tag-only update.
	tier2Category = "tier2"
	// ruleTagOnly is the tag-only rule: an update whose fields are all at or under the tag fields, tier 1.
	ruleTagOnly = "tf:tag-only"
	// ruleReplaceRequested is the change rule -replace fires; its reason names each resource -replace named.
	ruleReplaceRequested = "tf:replace-requested"
	// tagListAt is where the tag-only rule's CEL lists the tag fields, as a JSON array closed by ")".
	tagListAt = "allUnder(item.fields, "
)

// planRules is a compiled terraform-plan kind and what planTier needs beside it.
type planRules struct {
	kind *kinds.Compiled
	// tags are the tag-only rule's fields.
	tags []string
	// names maps a rule's name to the reason's rule where they differ (a policy category that is not a rule name).
	names map[string]string
}

// reason is the reason's rule for a fired rule.
func (p *planRules) reason(rule string) string {
	if r, ok := p.names[rule]; ok {
		return r
	}
	return rule
}

// changeRule is the kind's change rule of that name, nil when there is none.
func (p *planRules) changeRule(name string) *kinds.ChangeRule {
	for i := range p.kind.ChangeRules {
		if p.kind.ChangeRules[i].Name == name {
			return &p.kind.ChangeRules[i]
		}
	}
	return nil
}

// planBaseline is the embedded kind. It is part of the binary: a kind that does not load, or a tag-only rule that
// does not list its fields where planKind writes them, is a build that cannot tier a plan, and panics at the first use:
// in the core at its start, with the default policy.
var planBaseline = sync.OnceValue(func() *planRules {
	k, err := kinds.Builtin(kinds.TerraformPlan)
	if err != nil {
		panic(fmt.Sprintf("gate: the embedded terraform-plan kind: %v", err))
	}
	if len(k.Rows) > 0 { // planKind and DefaultTerraformTier3 read itemRules: a row would keep its baseline under any policy
		panic("gate: the embedded terraform-plan kind has rows: its rules are itemRules and changeRules")
	}
	tags, err := tagFieldsOf(k.Kind)
	if err != nil {
		panic(fmt.Sprintf("gate: the embedded terraform-plan kind: %v", err))
	}
	return &planRules{kind: k, tags: tags}
})

// tagRule is the kind's tag-only rule.
func tagRule(k kinds.Kind) (kinds.ItemRule, error) {
	for _, r := range k.ItemRules {
		if r.Name == ruleTagOnly {
			return r, nil
		}
	}
	return kinds.ItemRule{}, fmt.Errorf("it has no %s rule", ruleTagOnly)
}

// tagFieldsOf reads the tag fields from the tag-only rule's CEL: the JSON array after allUnder(item.fields, .
func tagFieldsOf(k kinds.Kind) ([]string, error) {
	r, err := tagRule(k)
	if err != nil {
		return nil, err
	}
	i := strings.Index(r.When, tagListAt)
	if i < 0 || !strings.HasSuffix(r.When, ")") {
		return nil, fmt.Errorf("%s does not end with %s[...])", ruleTagOnly, tagListAt)
	}
	var tags []string
	if err := json.Unmarshal([]byte(r.When[i+len(tagListAt):len(r.When)-1]), &tags); err != nil {
		return nil, fmt.Errorf("%s: the tag fields: %v", ruleTagOnly, err)
	}
	return tags, nil
}

// tagWhen is the tag-only rule's CEL for other tag fields: the embedded rule's, with the list replaced.
func tagWhen(base string, tags []string) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(nonNil(tags)); err != nil {
		return "", err
	}
	return base[:strings.Index(base, tagListAt)+len(tagListAt)] + strings.TrimSuffix(b.String(), "\n") + ")", nil
}

// planKinds caches the policy variants of the kind by what they replace; it stops growing at maxPlanKinds (a
// variant past it is compiled per call).
var (
	planKinds   sync.Map
	planKindsN  int
	planKindsMu sync.Mutex
)

const maxPlanKinds = 256

// kindRuleNameRx is a kind's rule name (internal/kinds).
var kindRuleNameRx = regexp.MustCompile(`^[a-z0-9][a-z0-9:._/-]{0,63}\z`)

// planKind is the terraform-plan kind under pol: the embedded kind when pol's Terraform table is the baseline's, and
// otherwise the embedded kind with its tf-type rows replaced by pol.TFTier3Types (in order), a tf-type:tier2 row for
// pol.TFTier2Types, and its tag-only rule's fields replaced by pol.TFTagFields. The rows keep the Go table's first
// match: the reason of an item is the first rule that fires, and every row before tf:tag-only is tier 3 or 2.
func planKind(pol Policy) (*planRules, error) {
	base := planBaseline()
	if len(pol.TFTier2Types) == 0 && slices.Equal(pol.TFTagFields, base.tags) &&
		slices.EqualFunc(pol.TFTier3Types, DefaultTerraformTier3(), func(a, b TypeRule) bool {
			return a.Category == b.Category && slices.Equal(a.Types, b.Types)
		}) {
		return base, nil
	}
	keyRaw, err := json.Marshal([]any{pol.TFTier3Types, pol.TFTagFields, pol.TFTier2Types})
	if err != nil {
		return nil, err
	}
	key := string(keyRaw)
	if p, ok := planKinds.Load(key); ok {
		return p.(*planRules), nil
	}
	p, err := buildPlanKind(base, pol)
	if err != nil {
		return nil, err
	}
	planKindsMu.Lock()
	if planKindsN < maxPlanKinds {
		if _, loaded := planKinds.LoadOrStore(key, p); !loaded {
			planKindsN++
		}
	}
	planKindsMu.Unlock()
	return p, nil
}

func buildPlanKind(base *planRules, pol Policy) (*planRules, error) {
	k := base.kind.Kind
	k.Tests = nil // the embedded kind's fixtures are the baseline's
	tag, err := tagRule(k)
	if err != nil {
		return nil, err
	}
	out := &planRules{tags: slices.Clone(pol.TFTagFields), names: map[string]string{}}
	used := map[string]bool{}
	name := func(want string) string {
		n := want
		for i := 1; !kindRuleNameRx.MatchString(n) || used[n]; i++ {
			n = fmt.Sprintf("%srule-%d", ruleTFType, i)
		}
		used[n] = true
		if n != want {
			out.names[n] = want
		}
		return n
	}
	// globs is a row's types as the kind matches them: a "**/x" glob matches "x" too, as the Go table's globs did;
	// an empty glob matches no resource type.
	globsOf := func(gs []string) []string {
		var ts []string
		for _, g := range gs {
			if g == "" {
				continue
			}
			ts = append(ts, g)
			if rest, ok := strings.CutPrefix(g, "**/"); ok && rest != "" {
				ts = append(ts, rest)
			}
		}
		return ts
	}
	var rules []kinds.ItemRule
	for _, r := range k.ItemRules {
		if strings.HasPrefix(r.Name, ruleTFType) || r.Name == ruleTagOnly {
			continue
		}
		r.Name = name(r.Name)
		rules = append(rules, r)
	}
	three, two := 3, 2
	for _, tr := range pol.TFTier3Types {
		ts := globsOf(tr.Types)
		if len(ts) == 0 { // matches nothing; a rule with no types would match everything
			continue
		}
		rules = append(rules, kinds.ItemRule{Name: name(ruleTFType + tr.Category), Types: ts, When: "true", Tier: &three,
			Reason: "a tier-3 resource type (" + tr.Category + "): any change to it, a tag included"})
	}
	when, err := tagWhen(tag.When, pol.TFTagFields)
	if err != nil {
		return nil, err
	}
	if ts := globsOf(pol.TFTier2Types); len(ts) > 0 {
		rules = append(rules, kinds.ItemRule{Name: name(ruleTFType + tier2Category), Types: ts, When: when, Tier: &two,
			Reason: "a type clearance.yaml keeps out of tier 1: a tag-only update to it is tier 2"})
	}
	tag.Name, tag.When = name(ruleTagOnly), when
	rules = append(rules, tag)
	k.ItemRules = rules
	raw, err := json.Marshal(k)
	if err != nil {
		return nil, err
	}
	if out.kind, err = kinds.Parse(raw); err != nil {
		return nil, fmt.Errorf("the policy's Terraform table is not a terraform-plan kind: %w", err)
	}
	return out, nil
}
