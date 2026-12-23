// Package product is the one place Clearance's product names come from (N-7): the Kubernetes API group of the
// ClearanceGrant CRD, the prefix of the gate's labels and annotations, the in-toto predicate type of a change
// attestation, and the reverse-DNS prefix reserved for first-party subject kinds. Every one of them is derived from a
// single setting, the product domain.
//
// The legacy names (LegacyDomain, LegacyPredicateType, LegacyKindPrefix: the API group and key prefix, the predicate
// type, and the kind prefix SDK-1 used as a placeholder) are what an install keeps by naming LegacyDomain. With a domain
// D set (the chart's productDomain, the environment's CLEARANCE_PRODUCT_DOMAIN):
//
//	API group             D                                  (clearancegrants.D)
//	label and annotation  D/<name>                           (D/rendered, D/active, ...)
//	predicate type        https://D/change-attestation/v1
//	first-party kinds     reverse(D) + "."                   (clearance.example -> example.clearance.)
//
// DefaultDomain (clearancehq.dev) decides the published schema ids, the SDK's first-party kind prefix and what the
// command line accepts. No running service takes its names from it: every program that reads the product domain, and
// every chart that sets it, stops when none is named (Unnamed), because a default would rename an existing install.
// The rename of a running install is a migration in three steps (Step, docs/product-domain.md).
package product

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// The legacy names: what an install runs on when it names LegacyDomain, as every install did before the default changed.
// They stay accepted (read) through the migration window, and the predicate type is accepted by verifiers for ever, because packets already signed
// carry it.
const (
	LegacyDomain        = "clearance.hangar.io"
	LegacyPredicateType = "https://clearance.hangarplatform.dev/change-attestation/v1"
	LegacyKindPrefix    = "dev.clearance."
	LegacySchemaBase    = "https://clearance.hangarplatform.dev/schemas/"
)

// DefaultDomain is the product domain compiled in (docs/adr/0004): the published schema ids, the SDK's first-party
// kind prefix and the predicate type the command line accepts beside the legacy one come from it. It is also the domain
// Unnamed tells a new install to name.
const DefaultDomain = "clearancehq.dev"

// The settings, as every component reads them from its environment (the charts set both from productDomain and
// domainMigration.step).
const (
	EnvDomain = "CLEARANCE_PRODUCT_DOMAIN"
	EnvStep   = "CLEARANCE_DOMAIN_STEP"
)

// predicatePath is the path of the change-attestation predicate type under the product domain.
const predicatePath = "/change-attestation/v1"

// domainRx is a lower-case DNS name of at least two labels (an API group must contain a dot).
var domainRx = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)+$`)

// Names is the product's names under one domain. The zero value is the legacy names.
type Names struct {
	// Domain is the product domain; "" (or LegacyDomain) is the legacy names.
	Domain string
}

// New checks domain and returns its names. "" and LegacyDomain are the legacy names.
func New(domain string) (Names, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" || domain == LegacyDomain {
		return Names{}, nil
	}
	if len(domain) > 200 || !domainRx.MatchString(domain) {
		return Names{}, fmt.Errorf("product: %q is not a lower-case DNS name of two or more labels, at most 200 characters", domain)
	}
	for _, l := range strings.Split(domain, ".") {
		if len(l) > 63 {
			return Names{}, fmt.Errorf("product: %q has a label over 63 characters", domain)
		}
	}
	return Names{Domain: domain}, nil
}

// Legacy reports whether n is the legacy names.
func (n Names) Legacy() bool { return n.Domain == "" || n.Domain == LegacyDomain }

// Group is the Kubernetes API group (and the label and annotation prefix).
func (n Names) Group() string {
	if n.Legacy() {
		return LegacyDomain
	}
	return n.Domain
}

// Key is a label or annotation key under the product's prefix: Group() + "/" + name.
func (n Names) Key(name string) string { return n.Group() + "/" + name }

// CRD is the name of a CRD of the product's group: plural + "." + Group().
func (n Names) CRD(plural string) string { return plural + "." + n.Group() }

// PredicateType is the in-toto predicate type of a change attestation.
func (n Names) PredicateType() string {
	if n.Legacy() {
		return LegacyPredicateType
	}
	return "https://" + n.Domain + predicatePath
}

// SchemaBase is the base URL of the schemas SDK-1 publishes (schemas/change-description.schema.json and
// schemas/kind.schema.json): a schema's $id is SchemaBase() + name + "/v" + version + ".json" (schemas.SchemaID). The
// published files carry the compiled-in default's (Default), held to it by schemas' TestTheSchemaIDsComeFromTheBase.
func (n Names) SchemaBase() string {
	if n.Legacy() {
		return LegacySchemaBase
	}
	return "https://" + n.Domain + "/schemas/"
}

// KindPrefix is the reverse-DNS prefix reserved for first-party subject kinds (SDK refinement 2).
func (n Names) KindPrefix() string {
	if n.Legacy() {
		return LegacyKindPrefix
	}
	labels := strings.Split(n.Domain, ".")
	for i, j := 0, len(labels)-1; i < j; i, j = i+1, j-1 {
		labels[i], labels[j] = labels[j], labels[i]
	}
	return strings.Join(labels, ".") + "."
}

// Default is the names compiled in (DefaultDomain).
func Default() Names {
	n, err := New(DefaultDomain)
	if err != nil {
		panic(err) // a bad constant is a build error
	}
	return n
}

// Step is the migration step of a running install from the legacy names to its product domain (docs/product-domain.md):
//
//	1  the new CRD beside the old; the agent writes every grant to both groups; objects are stamped with the old
//	   annotations; the old policy governs, the new one checks only what carries the new stamp
//	2  objects are stamped with both; the new group is the agent's primary; the old group is still written and read
//	3  objects are stamped with the new annotations only; the old group is no longer written; the agent removes the
//	   old grants and then the old CRD only when no object on its cluster is stamped only with the old domain
//
// With the legacy names the step means nothing (Migration.Active is false). Each step can be rolled back to the one
// before it by setting the step back.
type Step int

// The steps.
const (
	Step1 Step = 1
	Step2 Step = 2
	Step3 Step = 3
)

// ParseStep reads a step: "" is 1.
func ParseStep(s string) (Step, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Step1, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > 3 {
		return 0, fmt.Errorf("product: the migration step is %q, want 1, 2 or 3", s)
	}
	return Step(v), nil
}

// Migration is the product domain together with the step of the rename. The zero value is the legacy names, with no
// migration: exactly today's behaviour.
type Migration struct {
	Names Names
	Step  Step
}

// NewMigration checks a domain and a step.
func NewMigration(domain, step string) (Migration, error) {
	n, err := New(domain)
	if err != nil {
		return Migration{}, err
	}
	s, err := ParseStep(step)
	if err != nil {
		return Migration{}, err
	}
	if n.Legacy() {
		s = 0
	}
	return Migration{Names: n, Step: s}, nil
}

// FromEnv reads CLEARANCE_PRODUCT_DOMAIN (unset or empty: DefaultDomain; LegacyDomain forces the legacy names) and
// CLEARANCE_DOMAIN_STEP (default 1) from the process environment. The services stop before they read it when the
// domain is unset (Unnamed), so the default reaches only the command line.
func FromEnv() (Migration, error) { return FromGetenv(os.Getenv) }

// FromGetenv is FromEnv over getenv.
func FromGetenv(getenv func(string) string) (Migration, error) {
	d := getenv(EnvDomain)
	if d == "" {
		d = DefaultDomain
	}
	return NewMigration(d, getenv(EnvStep))
}

// ChartLine is the Helm values line that names domain as the product domain, as Unnamed takes it.
func ChartLine(domain string) string { return "productDomain: " + domain }

// EnvLine is the environment setting that names domain as the product domain, as Unnamed takes it.
func EnvLine(domain string) string { return EnvDomain + "=" + domain }

// EnvStepLine is the environment setting that names the migration step s, for Unnamed's extra lines.
func EnvStepLine(s Step) string { return EnvStep + "=" + strconv.Itoa(int(s)) }

// Named reports whether a product domain was given: an empty or blank setting is none.
func Named(domain string) bool { return strings.TrimSpace(domain) != "" }

// Unnamed is the error a program that reads the product domain stops with when none is named (Named is false). It
// gives both answers, as the operator writes them (line is ChartLine or EnvLine): the line a new install adds,
// DefaultDomain, with extra beside it (a program that migrates in steps takes only the new names at step 3), and the
// line that keeps an existing install's names, LegacyDomain. No default is taken in its place: an install that relied
// on one would change its names on upgrade.
func Unnamed(line func(string) string, extra ...string) string {
	n := line(DefaultDomain)
	for _, e := range extra {
		n += " and " + e
	}
	return "no product domain is named (" + EnvDomain + ", or productDomain in the charts). A new install sets " + n +
		"; an existing install keeps its names with " + line(LegacyDomain) + " (docs/upgrade.md)"
}

// Active reports whether a product domain other than the legacy one is set.
func (m Migration) Active() bool { return !m.Names.Legacy() }

// Legacy is the legacy names, the old side of the migration.
func (m Migration) Legacy() Names { return Names{} }

// StampLegacy reports whether objects are stamped with the legacy annotations (no migration, step 1 and step 2).
func (m Migration) StampLegacy() bool { return !m.Active() || m.Step <= Step2 }

// StampNew reports whether objects are stamped with the new annotations (step 2 and step 3).
func (m Migration) StampNew() bool { return m.Active() && m.Step >= Step2 }

// WriteLegacy reports whether the agent writes grants to the legacy group (no migration, step 1 and step 2).
func (m Migration) WriteLegacy() bool { return !m.Active() || m.Step <= Step2 }

// WriteNew reports whether the agent writes grants to the new group (every step).
func (m Migration) WriteNew() bool { return m.Active() }

// Primary is the group the agent reads its grants from and that the other readers (the grant-expiry webhook, the
// collector) follow: the legacy group with no migration and at step 1, the new group from step 2.
func (m Migration) Primary() Names {
	if m.Active() && m.Step >= Step2 {
		return m.Names
	}
	return Names{}
}

// RemoveLegacy reports whether the agent removes the legacy grants and CRD (step 3, guarded).
func (m Migration) RemoveLegacy() bool { return m.Active() && m.Step == Step3 }

// StampKeys are the annotation keys an object's stamp may be read from, the primary's first: a reader takes the
// first that is set. With no migration it is the one legacy key.
func (m Migration) StampKeys(name string) []string { return m.ReadKeys(name) }

// ReadNames are the names a reader takes a gate key under, the primary's first (Primary): with no migration the legacy
// names alone; with a domain both, at every step (SEP-18, D-1): the legacy names first at step 1, the domain's from
// step 2. A value read under the legacy names at step 3 is a deprecated read (LegacyReadDeprecated).
func (m Migration) ReadNames() []Names {
	if !m.Active() {
		return []Names{{}}
	}
	if m.Step >= Step2 {
		return []Names{m.Names, {}}
	}
	return []Names{{}, m.Names}
}

// WriteNames are the names a writer sets a gate key under (SEP-18, D-1): the legacy names with no migration and at
// step 1, both at step 2 (the domain's first), the domain's alone at step 3.
func (m Migration) WriteNames() []Names {
	switch {
	case !m.Active() || m.Step <= Step1:
		return []Names{{}}
	case m.Step == Step2:
		return []Names{m.Names, {}}
	}
	return []Names{m.Names}
}

// ReadKeys are ReadNames' keys for the label or annotation name (Names.Key).
func (m Migration) ReadKeys(name string) []string { return keysOf(m.ReadNames(), name) }

// WriteKeys are WriteNames' keys for the label or annotation name (Names.Key).
func (m Migration) WriteKeys(name string) []string { return keysOf(m.WriteNames(), name) }

func keysOf(ns []Names, name string) []string {
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = n.Key(name)
	}
	return out
}

// LegacyReadDeprecated reports whether a value read under the legacy names is a deprecated read: at step 3, where
// nothing writes them any more (deprecation item D-legacy-gate-keys, docs/deprecations.md). Reads still accept them.
func (m Migration) LegacyReadDeprecated() bool { return m.Active() && m.Step == Step3 }

// Lookup reads the gate key name from kv (an object's labels or annotations) under ReadKeys: the value of the first key
// that is set. deprecated reports a value that came from the legacy key at step 3 (LegacyReadDeprecated).
func (m Migration) Lookup(kv map[string]string, name string) (v string, deprecated bool) {
	for i, k := range m.ReadKeys(name) {
		if x, ok := kv[k]; ok && x != "" {
			return x, m.LegacyReadDeprecated() && i > 0
		}
	}
	return "", false
}

// LookupTrue reports whether the gate key name is "true" in kv under any of ReadKeys: a key that turns protection on
// is read fail closed, so a "true" under either prefix wins over anything else under the other. deprecated reports
// that only the legacy key said "true" at step 3.
func (m Migration) LookupTrue(kv map[string]string, name string) (on, deprecated bool) {
	for i, k := range m.ReadKeys(name) {
		if kv[k] == "true" {
			return true, m.LegacyReadDeprecated() && i > 0
		}
	}
	return false, false
}

// ComponentKey is a label or annotation key a component of the product owns under its own prefix:
// component + "." + Group() + "/" + name (observe-k8s.D/beat).
func (n Names) ComponentKey(component, name string) string { return component + "." + n.Key(name) }

// WebhookName is the name of an admission webhook of the product. A webhook's name needs three or more dot-separated
// segments, and the API server prefixes the webhook's audit annotations with it: the legacy names keep the legacy
// domain itself, which has three; a domain's is component + "." + D (grant-expiry.D), which has three for every D.
func (n Names) WebhookName(component string) string {
	if n.Legacy() {
		return LegacyDomain
	}
	return component + "." + n.Domain
}

// FormerReleaseAnnotation is the chart annotation the Argo CD plugin read for a release id when no setting named one,
// before CLEARANCE_RELEASE_ANNOTATION existed: the legacy product domain's parent domain and /release-id. It is kept
// only so a last-known-good entry stored then is served after the upgrade when its stream cannot differ in release id.
func FormerReleaseAnnotation() string {
	return strings.TrimPrefix(LegacyDomain, "clearance.") + "/release-id"
}

// Reserved reports whether the label or annotation key k is in the gate's own vocabulary: under the legacy group, or
// under the active product domain's. The stamps the plugin writes and strips (rendered, grant, tree, release) and every
// other key the gate reads or writes live there, so no setting may name one as a chart's own annotation.
func (m Migration) Reserved(k string) bool {
	i := strings.IndexByte(k, '/')
	if i < 0 {
		return false
	}
	g := k[:i]
	return g == Names{}.Group() || (m.Active() && g == m.Names.Group())
}

// AcceptedPredicateTypes are the predicate types a verifier accepts: the legacy one always (packets already signed
// carry it), the compiled-in default's, and each of extra's.
func AcceptedPredicateTypes(extra ...Names) []string {
	out := []string{LegacyPredicateType}
	add := func(t string) {
		for _, h := range out {
			if h == t {
				return
			}
		}
		out = append(out, t)
	}
	add(Default().PredicateType())
	for _, n := range extra {
		add(n.PredicateType())
	}
	return out
}
