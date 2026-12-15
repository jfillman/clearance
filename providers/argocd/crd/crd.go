// Package crd is the gate's cluster objects as data: the ClearanceGrant CRD (clearancegrant-crd.yaml) and the
// admission policies (admission.yaml), as installers render them, and their product-domain forms (N-7,
// docs/product-domain.md).
//
// The legacy files stay what installers copy and render. For a product domain D, CRD gives the same CRD under group D,
// and Policy turns an installer's rendered legacy policy file into the product domain's pair of policies, which run
// BESIDE the legacy ones through steps 1 and 2 and alone from step 3:
//
//   - names: clearance-protected-writes.D, clearance-argocd-limits.D and clearance-grant-writer.D (the legacy policies
//     keep theirs); clearance-argocd-limits has no param and reads only the legacy protected label, so its copy is the
//     same policy under the domain's name;
//   - the parameter is D's ClearanceGrant, selected by D/active; the stamp read is D/rendered; D's grants are the ones
//     the protected-writes policy excludes and only the agent writes;
//   - steps 1 and 2: a match condition limits the policy to objects that carry D/rendered (the legacy policy, still
//     bound, checks every object's legacy stamp, which the plugin keeps writing through step 2), and the binding's
//     parameterNotFoundAction is Allow, so a namespace whose D grant the agent has not written yet is still governed
//     by the legacy policy alone instead of refusing every write;
//   - step 3: no match condition and the installer's own binding: the policy checks every object, as the legacy one did.
//
// Namespace labels (D/protected is not read: the legacy protected label stays the namespace selector) and the wait
// Job's injected label keep their legacy keys in this package; docs/product-domain.md lists them as not migrated yet.
// An unstamped object is refused at every step: by the legacy policy through step 2, by D's at step 3.
//
// Stability: Beta (docs/consumers.md). The package stays importable because the files it embeds, which installers copy and render, cannot move without changing their published paths; the Go API may change in a minor release with a CHANGELOG entry.
package crd

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"

	"github.com/jfillman/clearance/internal/product"
)

// The legacy files, embedded.
var (
	//go:embed clearancegrant-crd.yaml
	LegacyCRD []byte
	//go:embed admission.yaml
	LegacyPolicy []byte
)

// Policy and binding names of the legacy file.
const (
	ProtectedWrites = "clearance-protected-writes"
	GrantWriter     = "clearance-grant-writer"
	ArgoCDLimits    = "clearance-argocd-limits"
)

// PolicyName is a legacy policy's (or binding's) name under the product domain.
func PolicyName(legacy string, n product.Names) string {
	if n.Legacy() {
		return legacy
	}
	return legacy + "." + n.Domain
}

// CRD is the ClearanceGrant CRD under n's group: the legacy file with every legacy-domain name (the group, the CRD's
// name, the schema-revision annotation, the descriptions' annotation keys) under n's.
func CRD(n product.Names) []byte {
	if n.Legacy() {
		return LegacyCRD
	}
	return []byte(strings.ReplaceAll(string(LegacyCRD), product.LegacyDomain, n.Domain))
}

var (
	nameLineRx  = regexp.MustCompile(`(?m)^(\s*(?:name|policyName): )(clearance-protected-writes|clearance-argocd-limits|clearance-grant-writer)\s*$`)
	paramKindRx = regexp.MustCompile(`paramKind: \{apiVersion: ` + regexp.QuoteMeta(product.LegacyDomain) + `/`)
	groupRx     = regexp.MustCompile(`apiGroups: \["` + regexp.QuoteMeta(product.LegacyDomain) + `"\]`)
	activeRx    = regexp.MustCompile(`matchLabels: \{` + regexp.QuoteMeta(product.LegacyDomain) + `/active: "true"\}`)
	notFoundRx  = regexp.MustCompile(`(?m)^(\s*parameterNotFoundAction: )\S+`)
	matchCondRx = regexp.MustCompile(`(?m)^  matchConditions:\n`)
	// excludeRx is the protected-writes policy's exclusion of the grants, once the group is the domain's.
	excludeRx = regexp.MustCompile(`(?m)^(\s*- )\{apiGroups: \["[^"]+"\](, apiVersions: \["\*"\], operations: \["\*"\], resources: \[clearancegrants, clearancegrants/status\]\})$`)
)

// Policy is the product domain's admission policies for step, from src: an installer's rendered legacy policy file
// (LegacyPolicy, or the installer's own render of it, with its usernames, wait-Job pins and binding mode). It refuses a
// src it does not recognise (an anchor missing, or found too often), rather than emit a policy that checks less.
func Policy(src []byte, n product.Names, step product.Step) ([]byte, error) {
	if n.Legacy() {
		return nil, fmt.Errorf("crd: no product domain: the legacy policy is the installer's own file")
	}
	if step < product.Step1 || step > product.Step3 {
		return nil, fmt.Errorf("crd: step %d is not 1, 2 or 3", step)
	}
	s := string(src)
	need := func(rx *regexp.Regexp, want int, what string) error {
		if got := len(rx.FindAllStringIndex(s, -1)); got != want {
			return fmt.Errorf("crd: the policy file has %d %s, want %d: not the gate's admission.yaml", got, what, want)
		}
		return nil
	}
	for _, c := range []struct {
		rx   *regexp.Regexp
		n    int
		what string
	}{{nameLineRx, 9, "policy and binding names"}, {paramKindRx, 1, "paramKind"}, {groupRx, 2, "grant API groups"},
		{activeRx, 1, "active-grant selectors"}, {excludeRx, 1, "grant exclusions"}, {notFoundRx, 1, "parameterNotFoundAction"}, {matchCondRx, 3, "matchConditions"}} {
		if err := need(c.rx, c.n, c.what); err != nil {
			return nil, err
		}
	}
	if strings.Count(s, "'"+product.LegacyDomain+"/rendered'") != 2 {
		return nil, fmt.Errorf("crd: the policy file does not read the stamp %s/rendered twice: not the gate's admission.yaml", product.LegacyDomain)
	}
	d := n.Domain
	s = nameLineRx.ReplaceAllString(s, "${1}${2}."+d)
	s = paramKindRx.ReplaceAllString(s, "paramKind: {apiVersion: "+d+"/")
	s = groupRx.ReplaceAllString(s, `apiGroups: ["`+d+`"]`)
	// The protected-writes policy also leaves the legacy grants alone: the agent writes them in a protected namespace
	// through step 2, and again after a rollback from step 3, while this policy is bound.
	s = excludeRx.ReplaceAllString(s, "${0}\n${1}{apiGroups: [\""+product.LegacyDomain+"\"]${2}")
	s = activeRx.ReplaceAllString(s, `matchLabels: {`+d+`/active: "true"}`)
	s = strings.ReplaceAll(s, product.LegacyDomain+"/rendered", d+"/rendered")
	if step <= product.Step2 {
		loc := matchCondRx.FindStringIndex(s) // the protected-writes policy's, the first
		cond := "  matchConditions:\n" +
			"    # N-7 steps 1 and 2: only an object stamped under the product domain; the legacy policy checks the rest.\n" +
			"    - name: product-domain-stamp\n" +
			"      expression: >-\n" +
			"        has(object.metadata) && has(object.metadata.annotations) &&\n" +
			"        '" + d + "/rendered' in object.metadata.annotations\n"
		s = s[:loc[0]] + cond + s[loc[1]:]
		s = notFoundRx.ReplaceAllString(s, "${1}Allow")
	}
	head := fmt.Sprintf("# GENERATED (N-7, docs/product-domain.md): the gate's admission policies under the product domain %s, step %d,\n"+
		"# from the installer's legacy admission.yaml by `clearance product-domain policy`. Do not edit: render it again.\n", d, step)
	return []byte(head + s), nil
}
