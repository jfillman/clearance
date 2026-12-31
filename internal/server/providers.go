package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"

	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/observe"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/token"
)

// Provider is one entry of CLEARANCE_PROVIDERS: a registered provider, the principals it authenticates as, and
// which of its own records it may write.
//
//	CLEARANCE_PROVIDERS='[{"name": "autopilot-gateway", "version": "0.3.27",
//	                       "principals": ["autopilot-system/clearance"]},
//	                      {"name": "argo-gate", "version": "0.1.0", "principals": ["prod-cluster/argocd/clearance-sync"],
//	                       "kinds": ["deploy.outcome", "deploy.exception"]}]'
//
// name is the record's provider.name (the schema's pattern; never "clearance", the core's own); version is
// provider.version. principals are fnmatch globs on the authenticated principal id; a caller is the first provider
// whose globs match it. kinds narrows which POST /v1/records kinds the provider may write. Absent (the default)
// is every kind of RecordKinds but the observation kinds, which a provider writes only when its kinds name them (a
// registered observed provider, O-1); an explicit empty list, "kinds": [], is NO record kind, for a provider that
// only publishes targets or definitions (least privilege). An entry with "kinds": [] must grant something else
// (targets or definitions). An entry with targets and no kinds is still every kind: the absence is never read as
// "none", so a provider registered before the empty list existed keeps what it had. intent_capture is "redacted" (default) or "full" for its records' intent text. definitions lets the
// provider publish its cluster-pinned agent definitions (PUT /v1/definitions; default false). At most one provider
// has it: a publish replaces the whole pinned set, so two publishers would undo each other. conformance is the
// conformance suite the provider passed, as `clearance conformance` reports it, with the date
// ("clearance-conformance/v1@2026-11-03"): stamped on every record it writes as provider.conformance.
type Provider struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Conformance string   `json:"conformance,omitempty"`
	Principals  []string `json:"principals"`
	// Kinds: nil (absent) is every non-observation kind; non-nil and empty ("kinds": []) is none. omitempty would
	// drop the empty list on a re-marshal and turn "none" into "all", so it is not set.
	Kinds         []string `json:"kinds"`
	IntentCapture string   `json:"intent_capture,omitempty"`
	Definitions   bool     `json:"definitions,omitempty"`
	// Targets are the source names (globs) whose declared targets the provider may publish (PUT /v1/targets/{source},
	// the Map's registry): ["prod-cluster"], or ["*"]. A publish replaces only its own source's set, so several
	// providers may publish (each its own sources); a source belongs to the first provider that lists it.
	Targets []string `json:"targets,omitempty"`
	// Protection are "<principal glob>=<cluster>" entries: which principal may report which cluster's protected
	// app/environment pairs (PUT /v1/protection/{cluster}, G-ARGO-10c). The cluster is exact, and a principal reports
	// only for the clusters its own entries name, so an agent on one cluster cannot change what is protected on another.
	// Absent: the provider reports no protection.
	Protection []string `json:"protection,omitempty"`
	// Class is "" (or "enforcement"): an enforcement point that asks first and reports what happened, or "assurance"
	// (P-1): a recipient of evidence packets (an audit firm, a GRC hub, a customer's reviewer). An assurance provider
	// is not a caller: it has no principals, writes no records through POST /v1/records, and is never a Clearance
	// account. It reads the one packet a subscriber opened to it, under a time-boxed credential, and signs receipts
	// with one of Keys.
	Class string `json:"class,omitempty"`
	// Keys are an assurance provider's registered public keys: ECDSA P-256, PKIX PEM (`openssl ec -pubout`). A receipt
	// is accepted only when one of them signed it. At least one, at most MaxRecipientKeys.
	Keys []string `json:"keys,omitempty"`
	// Routes are the extra routes the provider may call beyond POST /v1/records (C-24, docs/sync.md): "sync.entries" makes it
	// a registered appender of POST /v1/sync/entries, and then kinds must list audit.event, the one kind that route takes.
	// A provider whose routes are sync.entries, whose kinds are audit.event alone and which has no definitions, targets or
	// protection is an appender and nothing else: it cannot ask for a decision or write any other record.
	Routes []string `json:"routes,omitempty"`
	// Profile is the request profile of POST /access/v1/evaluation: "" or "native" (the gateway keeps session state and
	// sends it) or "foreign" (a gateway that keeps none: a plain AuthZEN 1.0 request, ADR 0009).
	Profile string `json:"profile,omitempty"`
	// Subjects are a foreign provider's globs of the agent identities it may assert (subject.id of an evaluation); any
	// other identity is denied. Required with profile foreign, and only then.
	Subjects []string `json:"subjects,omitempty"`
}

// The provider classes.
const (
	ClassEnforcement = "enforcement"
	ClassAssurance   = "assurance"
)

// RouteSyncEntries is the route name of POST /v1/sync/entries in a provider's routes.
const RouteSyncEntries = "sync.entries"

// MaxRecipientKeys is how many keys an assurance provider registers (a key in use and the ones being rotated).
const MaxRecipientKeys = 8

// Foreign reports whether the provider asks for decisions with the foreign profile (ADR 0009).
func (p *Provider) Foreign() bool { return p.Profile == decide.ProfileForeign }

// mayAssert says whether the provider may name identity as the agent it speaks for: a glob of its subjects matches, and
// for a SPIFFE ID, that glob's trust domain is the identity's (CheckSubjectGlob makes it literal).
func (p *Provider) mayAssert(identity string) bool {
	td := decide.TrustDomainOf(identity)
	for _, g := range p.Subjects {
		if !pycompat.Match(identity, g) {
			continue
		}
		if td == "" || decide.TrustDomainOf(g) == td {
			return true
		}
	}
	return false
}

// Assurance reports whether the provider is an assurance provider (a recipient of packets).
func (p *Provider) Assurance() bool { return p.Class == ClassAssurance }

// RecipientKeys is the assurance provider's registered keys by key id (the RFC 7638 thumbprint).
func (p *Provider) RecipientKeys() (token.KeySet, error) {
	ks := token.KeySet{}
	for _, k := range p.Keys {
		one, err := token.ParsePublicKeys([]byte(k))
		if err != nil {
			return nil, err
		}
		for id, pub := range one {
			ks[id] = pub
		}
	}
	return ks, nil
}

// recipient is the registered assurance provider named name, or nil.
func recipient(ps []Provider, name string) *Provider {
	for i := range ps {
		if ps[i].Name == name && ps[i].Assurance() {
			return &ps[i]
		}
	}
	return nil
}

var providerName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

// MaxProvidersBytes caps CLEARANCE_PROVIDERS.
const MaxProvidersBytes = 64 << 10

// ParseProviders reads CLEARANCE_PROVIDERS: a JSON array of Provider, strictly decoded. "" is no providers (then
// no caller may evaluate or record).
func ParseProviders(v string) ([]Provider, error) {
	if v == "" {
		return nil, nil
	}
	if len(v) > MaxProvidersBytes {
		return nil, errors.New("CLEARANCE_PROVIDERS is too long")
	}
	var ps []Provider
	if err := strictDecode(bytes.NewReader([]byte(v)), &ps); err != nil {
		return nil, fmt.Errorf("CLEARANCE_PROVIDERS: %w", err)
	}
	seen := map[string]bool{}
	publisher := ""
	for i := range ps {
		p := &ps[i]
		switch {
		case !providerName.MatchString(p.Name):
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: name %q is not a provider name (%s)", i, p.Name, providerName)
		case p.Name == evidence.CoreProviderName:
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: %q is the core's own provider name", i, p.Name)
		case seen[p.Name]:
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS: %q is listed twice", p.Name)
		case p.Version == "" || len(p.Version) > 64:
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: version is 1 to 64 characters", i)
		case p.Class != "" && p.Class != ClassEnforcement && p.Class != ClassAssurance:
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: class is %q or %q", i, ClassEnforcement, ClassAssurance)
		case p.Assurance():
			if err := checkAssurance(i, p); err != nil {
				return nil, err
			}
			seen[p.Name] = true
			continue
		case p.Profile != "" && p.Profile != decide.ProfileNative && p.Profile != decide.ProfileForeign:
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: profile is %q or %q", i, decide.ProfileNative, decide.ProfileForeign)
		case p.Foreign() && len(p.Subjects) == 0:
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: profile %q needs subjects: the globs of the agent identities it "+
				"may assert (a foreign gateway with none could name no agent)", i, decide.ProfileForeign)
		case !p.Foreign() && len(p.Subjects) > 0:
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: subjects belong to profile %q", i, decide.ProfileForeign)
		case len(p.Keys) > 0:
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: keys are an assurance provider's (class %q)", i, ClassAssurance)
		case len(p.Principals) == 0:
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: principals names no principal glob", i)
		case p.IntentCapture != "" && !slices.Contains(evidence.IntentCapture, p.IntentCapture):
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: intent_capture is one of %v", i, evidence.IntentCapture)
		case p.Conformance != "" && !evidence.ConformanceRx.MatchString(p.Conformance):
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: conformance %q is <suite>/v<n>[@YYYY-MM-DD], e.g. clearance-conformance/v1@2026-11-03",
				i, p.Conformance)
		}
		for _, g := range p.Subjects {
			if err := decide.CheckSubjectGlob(g); err != nil {
				return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: subjects: %v", i, err)
			}
		}
		for _, g := range p.Principals {
			if g == "" {
				return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: an empty principal glob", i)
			}
		}
		if err := checkProtection(i, p); err != nil {
			return nil, err
		}
		if p.Kinds != nil && len(p.Kinds) == 0 && !p.Definitions && len(p.Targets) == 0 && len(p.Protection) == 0 {
			return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: kinds is [] (no record kind) and the entry has no targets or "+
				"definitions: it could do nothing", i)
		}
		if err := checkRoutes(i, p); err != nil {
			return nil, err
		}
		for _, k := range p.Kinds {
			if _, ok := recordKinds[k]; !ok && k != evidence.KindAuditEvent {
				return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: kind %q is not one of %v", i, k, RecordKinds)
			}
		}
		if p.Definitions {
			if publisher != "" {
				return nil, fmt.Errorf("CLEARANCE_PROVIDERS: %q and %q both have definitions: at most one provider "+
					"publishes the pinned definitions", publisher, p.Name)
			}
			publisher = p.Name
		}
		for _, g := range p.Targets {
			if g == "" || len(g) > 64 {
				return nil, fmt.Errorf("CLEARANCE_PROVIDERS[%d]: targets names source globs of 1 to 64 characters", i)
			}
		}
		seen[p.Name] = true
	}
	return ps, nil
}

// checkRoutes holds a provider's routes to what exists, and to the pairing with audit.event: the route takes that kind and
// only that kind (the entries route cannot write a decision, a clearance, an exception or an observation), and the kind is
// accepted nowhere else, so naming either without the other would do nothing.
func checkRoutes(i int, p *Provider) error {
	for _, r := range p.Routes {
		if r != RouteSyncEntries {
			return fmt.Errorf("CLEARANCE_PROVIDERS[%d]: route %q is not %q", i, r, RouteSyncEntries)
		}
	}
	if len(p.Routes) > 1 {
		return fmt.Errorf("CLEARANCE_PROVIDERS[%d]: routes lists %q twice", i, RouteSyncEntries)
	}
	hasRoute, hasKind := slices.Contains(p.Routes, RouteSyncEntries), slices.Contains(p.Kinds, evidence.KindAuditEvent)
	switch {
	case hasRoute && !hasKind:
		return fmt.Errorf("CLEARANCE_PROVIDERS[%d]: route %s needs kinds to list %s (an absent kinds list is not enough)", i,
			RouteSyncEntries, evidence.KindAuditEvent)
	case hasKind && !hasRoute:
		return fmt.Errorf("CLEARANCE_PROVIDERS[%d]: kind %s is taken by route %s only: list the route", i, evidence.KindAuditEvent,
			RouteSyncEntries)
	}
	return nil
}

// checkAssurance holds an assurance provider to what it is: a name and keys, and nothing an enforcement point has.
func checkAssurance(i int, p *Provider) error {
	switch {
	case len(p.Principals) > 0:
		return fmt.Errorf("CLEARANCE_PROVIDERS[%d]: an assurance provider has no principals: it is not an account, and "+
			"it reads a packet under the credential a subscriber gave it", i)
	case p.Kinds != nil || p.Definitions || len(p.Targets) > 0 || len(p.Protection) > 0 || p.IntentCapture != "" || p.Conformance != "":
		return fmt.Errorf("CLEARANCE_PROVIDERS[%d]: an assurance provider takes name, version and keys only", i)
	case p.Profile != "" || len(p.Subjects) > 0:
		return fmt.Errorf("CLEARANCE_PROVIDERS[%d]: an assurance provider asks for no decision: it has no profile or subjects", i)
	case len(p.Routes) > 0:
		return fmt.Errorf("CLEARANCE_PROVIDERS[%d]: an assurance provider has no routes: it is not an appender", i)
	case len(p.Keys) == 0 || len(p.Keys) > MaxRecipientKeys:
		return fmt.Errorf("CLEARANCE_PROVIDERS[%d]: an assurance provider registers 1 to %d keys (ECDSA P-256 public keys, PEM)", i, MaxRecipientKeys)
	}
	if _, err := p.RecipientKeys(); err != nil {
		return fmt.Errorf("CLEARANCE_PROVIDERS[%d]: keys: %v", i, err)
	}
	for _, k := range p.Keys {
		token.NoteSkipped(os.Stderr, fmt.Sprintf("CLEARANCE_PROVIDERS[%d]: keys", i), []byte(k))
	}
	return nil
}

// Writer is how this provider's own records are sealed: its name and version, and only provider verified.
func (p *Provider) Writer() evidence.Writer {
	return evidence.Writer{Provider: p.provider(), IntentCapture: p.IntentCapture, Verified: evidence.ProviderVerified}
}

func (p *Provider) provider() evidence.Provider {
	return evidence.Provider{Name: p.Name, Version: p.Version, Conformance: p.Conformance}
}

// mayPublishTargets says whether the provider may publish the source's declared targets.
func (p *Provider) mayPublishTargets(source string) bool { return pycompat.MatchAny(source, p.Targets) }

func (p *Provider) matches(principal string) bool {
	return !p.Assurance() && pycompat.MatchAny(principal, p.Principals)
}

// mayAppend says whether the provider is a registered appender of POST /v1/sync/entries.
func (p *Provider) mayAppend() bool {
	return !p.Assurance() && slices.Contains(p.Routes, RouteSyncEntries) && slices.Contains(p.Kinds, evidence.KindAuditEvent)
}

// appenderOnly is a provider that is an appender and has no other grant: it may call POST /v1/sync/entries and nothing
// else (it asks for no decision and writes no record through POST /v1/records).
func (p *Provider) appenderOnly() bool {
	if !p.mayAppend() || p.Definitions || len(p.Targets) > 0 || len(p.Protection) > 0 {
		return false
	}
	for _, k := range p.Kinds { // every entry, so a repeated audit.event is still only audit.event
		if k != evidence.KindAuditEvent {
			return false
		}
	}
	return true
}

func (p *Provider) mayWrite(kind string) bool {
	if p.Assurance() {
		return false
	}
	if p.Kinds == nil {
		return !observe.Is(kind) && !isGRCKind(kind)
	}
	return slices.Contains(p.Kinds, kind)
}

// ProviderFor is the registered provider a principal is (the first whose globs match), as the evidence record
// names it. The gate uses it for the records the core writes on a provider's behalf.
func ProviderFor(ps []Provider, principal string) (evidence.Provider, bool) {
	if p := providerFor(ps, principal); p != nil {
		return p.provider(), true
	}
	return evidence.Provider{}, false
}

// providerFor is the first provider whose globs match principal, or nil.
func providerFor(ps []Provider, principal string) *Provider {
	for i := range ps {
		if ps[i].matches(principal) {
			return &ps[i]
		}
	}
	return nil
}

// strictDecode decodes exactly one JSON value into v: unknown fields, trailing data and wrong types are errors;
// numbers in an `any` stay json.Number.
func strictDecode(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}
