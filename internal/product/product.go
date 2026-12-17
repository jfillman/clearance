// Package product is the one place Clearance's product names come from (N-7): the Kubernetes API group of the
// ClearanceGrant CRD, the prefix of the gate's labels and annotations, the in-toto predicate type of a change
// attestation, and the reverse-DNS prefix reserved for first-party subject kinds. Every one of them is derived from a
// single setting, the product domain.
//
// The default is the legacy names, so nothing changes until a cutover sets a domain: the API group and key prefix
// clearance.hangar.io, the predicate type https://clearance.hangarplatform.dev/change-attestation/v1 and the kind
// prefix dev.clearance. (a placeholder SDK-1 uses). With a domain D set (the chart's productDomain, the environment's
// CLEARANCE_PRODUCT_DOMAIN):
//
//	API group             D                                  (clearancegrants.D)
//	label and annotation  D/<name>                           (D/rendered, D/active, ...)
//	predicate type        https://D/change-attestation/v1
//	first-party kinds     reverse(D) + "."                   (clearance.example -> example.clearance.)
//
// The rename of a running install is a migration in three steps (Step, docs/product-domain.md). DefaultDomain is what
// the owner's decision (N-Q2) will set once the domain is chosen; until then it is empty, the legacy names.
package product

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// The legacy names: what every install runs on until its product domain is set. They stay accepted (read) through
// the migration window, and the predicate type is accepted by verifiers for ever, because packets already signed
// carry it.
const (
	LegacyDomain        = "clearance.hangar.io"
	LegacyPredicateType = "https://clearance.hangarplatform.dev/change-attestation/v1"
	LegacyKindPrefix    = "dev.clearance."
	LegacySchemaBase    = "https://clearance.hangarplatform.dev/schemas/"
)

// DefaultDomain is the product domain compiled in. Empty: the legacy names. The cutover (docs/product-domain.md,
// "The cutover") sets it to the owner's domain in the release that makes the new names the default.
const DefaultDomain = ""

// NextDefaultDomain is what DefaultDomain becomes in the next minor release (docs/adr/0004). Only UnsetWarning names it
// until then: no name is derived from it.
const NextDefaultDomain = "clearancehq.dev"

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
// CLEARANCE_DOMAIN_STEP (default 1) from the process environment.
func FromEnv() (Migration, error) { return FromGetenv(os.Getenv) }

// FromGetenv is FromEnv over getenv.
func FromGetenv(getenv func(string) string) (Migration, error) {
	d := getenv(EnvDomain)
	if d == "" {
		d = DefaultDomain
	}
	return NewMigration(d, getenv(EnvStep))
}

// ChartLine is the Helm values line that names domain as the product domain, as UnsetWarning takes it.
func ChartLine(domain string) string { return "productDomain: " + domain }

// EnvLine is the environment setting that names domain as the product domain, as UnsetWarning takes it.
func EnvLine(domain string) string { return EnvDomain + "=" + domain }

// UnsetWarning is the warning a program that reads the product domain logs once at start when domain, the setting as it
// was read, is empty: an install that relies on the default changes its names when the default does. line is the setting
// that keeps today's names, as the program's operator writes it (ChartLine or EnvLine). "" when the domain is set, the
// legacy one by name included.
func UnsetWarning(domain, line string) string {
	if strings.TrimSpace(domain) != "" {
		return ""
	}
	return "the product domain is not set (productDomain in the chart, " + EnvDomain + " in the environment): its default becomes " +
		NextDefaultDomain + " in the next minor release, which changes the names this install uses. To keep today's names, set " +
		line + " before that upgrade (docs/upgrade.md)"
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
func (m Migration) StampKeys(name string) []string {
	if !m.Active() {
		return []string{Names{}.Key(name)}
	}
	if m.Step >= Step2 {
		return []string{m.Names.Key(name), Names{}.Key(name)}
	}
	return []string{Names{}.Key(name), m.Names.Key(name)}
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
