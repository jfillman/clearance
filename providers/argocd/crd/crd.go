// Package crd is the gate's cluster objects as data: the ClearanceGrant CRD (clearancegrant-crd.yaml) and the
// admission policies (admission.yaml), as installers render them, and their product-domain forms (N-7,
// docs/product-domain.md).
//
// The legacy files stay what installers copy and render. For a product domain D, CRD gives the same CRD under group D,
// and Policy turns an installer's rendered legacy policy file into the product domain's pair of policies, which run
// BESIDE the legacy ones through steps 1 and 2 and alone from step 3:
//
//   - names: clearance-protected-writes.D, clearance-argocd-limits.D, clearance-grant-writer.D and
//     clearance-protected-namespace.D (the legacy policies keep theirs); clearance-argocd-limits has no param and reads only the legacy protected label, so its copy is the
//     same policy under the domain's name;
//   - the parameter is D's ClearanceGrant, selected by D/active; the stamp read is D/rendered; D's grants are the ones
//     the protected-writes policy excludes and only the agent writes;
//   - steps 1 and 2: a match condition limits the policy to objects that carry D/rendered (the legacy policy, still
//     bound, checks every object's legacy stamp, which the plugin keeps writing through step 2), and the binding's
//     parameterNotFoundAction is Allow, so a namespace whose D grant the agent has not written yet is still governed
//     by the legacy policy alone instead of refusing every write;
//   - step 3: no match condition and the installer's own binding: the policy checks every object, as the legacy one did.
//
// SEP-18: the namespace label and the wait Job's injected label are read under both prefixes at every step, so a
// namespace labelled protected under either is protected (fail closed):
//
//   - clearance-argocd-limits.D reads the protected label under D and under the legacy prefix, and the wait-Job
//     exemption takes the injected label under either;
//   - steps 1 and 2: the legacy policy (the installer's file) selects the legacy label. For a namespace labelled only
//     under D, Policy adds clearance-protected-writes-domain-label.D, a copy of the legacy policy and its binding (the
//     legacy grants, the legacy stamp, the installer's actions) selecting D/protected=true where the legacy label is not
//     "true";
//   - step 3: clearance-protected-writes.D has no namespace selector of its own; its two bindings select D/protected=true
//     and, under the name clearance-protected-writes-legacy-label.D, the legacy label where D's is not "true" (a read the
//     deprecation item D-legacy-gate-keys covers).
//
// clearance-protected-namespace.D reads the domain's stamp and grant in the same way, with the same two bindings at step 3 and the
// same copy of the legacy policy at steps 1 and 2. It checks only a Namespace that carries the domain's stamp, at every step.
//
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
	// ProtectedNamespace is the policy (and binding) for an UPDATE of a protected Namespace itself.
	ProtectedNamespace = "clearance-protected-namespace"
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
	nameLineRx  = regexp.MustCompile(`(?m)^(\s*(?:name|policyName): )(clearance-protected-writes|clearance-argocd-limits|clearance-grant-writer|clearance-protected-namespace)\s*$`)
	paramKindRx = regexp.MustCompile(`paramKind: \{apiVersion: ` + regexp.QuoteMeta(product.LegacyDomain) + `/`)
	groupRx     = regexp.MustCompile(`apiGroups: \["` + regexp.QuoteMeta(product.LegacyDomain) + `"\]`)
	activeRx    = regexp.MustCompile(`matchLabels: \{` + regexp.QuoteMeta(product.LegacyDomain) + `/active: "true"\}`)
	notFoundRx  = regexp.MustCompile(`(?m)^(\s*parameterNotFoundAction: )\S+`)
	matchCondRx = regexp.MustCompile(`(?m)^  matchConditions:\n`)
	// excludeRx is the protected-writes policy's exclusion of the grants, once the group is the domain's.
	excludeRx = regexp.MustCompile(`(?m)^(\s*- )\{apiGroups: \["[^"]+"\](, apiVersions: \["\*"\], operations: \["\*"\], resources: \[clearancegrants, clearancegrants/status\]\})$`)
	// SEP-18's anchors: the protected-writes policy and binding documents, the policy's namespace selector, the wait Job's
	// label test and the argocd-limits policy's label variables.
	writesPolicyRx  = regexp.MustCompile(`(?s)apiVersion: admissionregistration\.k8s\.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: clearance-protected-writes\n.*?\n---\n`)
	writesBindingRx = regexp.MustCompile(`(?s)apiVersion: admissionregistration\.k8s\.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n  name: clearance-protected-writes\n.*?\n---\n`)
	// The protected-namespace policy and its binding, the last two documents, and its list of annotations it never compares.
	nsPolicyRx   = regexp.MustCompile(`(?s)apiVersion: admissionregistration\.k8s\.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: clearance-protected-namespace\n.*?\n---\n`)
	nsBindingRx  = regexp.MustCompile(`(?s)apiVersion: admissionregistration\.k8s\.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n  name: clearance-protected-namespace\n.*?\n    parameterNotFoundAction: [A-Za-z]+\n`)
	ignoredRx    = regexp.MustCompile(`(?m)^      expression: "\['` + regexp.QuoteMeta(product.LegacyDomain) + `/tree', '` + regexp.QuoteMeta(product.LegacyDomain) + `/grant', '` + regexp.QuoteMeta(product.LegacyDomain) + `/release', `)
	nsSelectorRx = regexp.MustCompile(`(?m)^    namespaceSelector:\n      matchLabels: \{` + regexp.QuoteMeta(product.LegacyDomain) + `/protected: "true"\}\n`)
	actionsRx    = regexp.MustCompile(`(?m)^  validationActions: .*\n`)
	injectedRx   = regexp.MustCompile(`(?m)^        has\(object\.metadata\.labels\) && '` + regexp.QuoteMeta(product.LegacyDomain) + `/injected' in object\.metadata\.labels && object\.metadata\.labels\['` + regexp.QuoteMeta(product.LegacyDomain) + `/injected'\] == 'wait' &&\n`)
	limitsVarsRx = regexp.MustCompile(`(?s)  variables:\n    - name: label\n      expression: "'` + regexp.QuoteMeta(product.LegacyDomain) + `/protected'"\n.*?\n  validations:\n`)
)

// Names of the policies and bindings SEP-18 adds for the second key of the namespace label.
const (
	// ProtectedWritesDomainLabel is, at steps 1 and 2, the copy of the legacy protected-writes policy and its binding
	// for a namespace labelled protected only under the product domain.
	ProtectedWritesDomainLabel = "clearance-protected-writes-domain-label"
	// ProtectedWritesLegacyLabel is, at step 3, the binding of clearance-protected-writes.D for a namespace labelled
	// protected only under the legacy prefix.
	ProtectedWritesLegacyLabel = "clearance-protected-writes-legacy-label"
	// ProtectedNamespaceDomainLabel and ProtectedNamespaceLegacyLabel are the same two for the protected-namespace policy.
	ProtectedNamespaceDomainLabel = "clearance-protected-namespace-domain-label"
	ProtectedNamespaceLegacyLabel = "clearance-protected-namespace-legacy-label"
)

// selectorOnly is a namespace selector: the label on under its key, and, when off is set, not "true" under off's.
func selectorOnly(indent, on, off string) string {
	s := indent + "namespaceSelector:\n" + indent + "  matchLabels: {" + on + "/protected: \"true\"}\n"
	if off != "" {
		s += indent + "  matchExpressions: [{key: " + off + "/protected, operator: NotIn, values: [\"true\"]}]\n"
	}
	return s
}

// bothKeys is the text of SEP-18's reads of both keys under the domain d: the wait Job's label test, and the
// argocd-limits policy's variables. The chart's template renders the same text (TestAdmissionUnderTheProductDomain).
func bothKeys(d string) (injected, limitsVars string) {
	old := product.LegacyDomain
	injected = "        has(object.metadata.labels) && (('" + d + "/injected' in object.metadata.labels && object.metadata.labels['" + d + "/injected'] == 'wait') ||\n" +
		"          ('" + old + "/injected' in object.metadata.labels && object.metadata.labels['" + old + "/injected'] == 'wait')) &&\n"
	limitsVars = "  # SEP-18: the protected label under either prefix (the domain's, and the legacy one, deprecated at step 3).\n" +
		"  variables:\n" +
		"    - name: label\n" +
		"      expression: \"'" + d + "/protected'\"\n" +
		"    - name: labels\n" +
		"      expression: \"['" + d + "/protected', '" + old + "/protected']\"\n" +
		"    - name: protected\n" +
		"      expression: >-\n" +
		"        namespaceObject != null && has(namespaceObject.metadata) && has(namespaceObject.metadata.labels) &&\n" +
		"        variables.labels.exists(l, l in namespaceObject.metadata.labels && namespaceObject.metadata.labels[l] == 'true')\n" +
		"    # A label under either prefix was \"true\" and is not on the new object, or there is no new object: object is null on a DELETE.\n" +
		"    - name: unprotects\n" +
		"      expression: >-\n" +
		"        has(request.resource) && has(request.resource.group) && request.resource.group == '' &&\n" +
		"        has(request.resource.resource) && request.resource.resource == 'namespaces' &&\n" +
		"        oldObject != null && has(oldObject.metadata) && has(oldObject.metadata.labels) &&\n" +
		"        variables.labels.exists(l, l in oldObject.metadata.labels && oldObject.metadata.labels[l] == 'true' &&\n" +
		"          !(object != null && has(object.metadata) && has(object.metadata.labels) &&\n" +
		"            l in object.metadata.labels && object.metadata.labels[l] == 'true'))\n" +
		"  validations:\n"
	return injected, limitsVars
}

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
	}{{nameLineRx, 12, "policy and binding names"}, {paramKindRx, 2, "paramKind"}, {groupRx, 2, "grant API groups"},
		{activeRx, 2, "active-grant selectors"}, {excludeRx, 1, "grant exclusions"}, {notFoundRx, 2, "parameterNotFoundAction"}, {matchCondRx, 4, "matchConditions"},
		{writesPolicyRx, 1, "protected-writes policies"}, {writesBindingRx, 1, "protected-writes bindings"}, {nsSelectorRx, 2, "protected-label selectors"},
		{nsPolicyRx, 1, "protected-namespace policies"}, {nsBindingRx, 1, "protected-namespace bindings"}, {ignoredRx, 1, "lists of annotations that are not compared"},
		{injectedRx, 1, "wait-Job label tests"}, {limitsVarsRx, 1, "argocd-limits label variables"}} {
		if err := need(c.rx, c.n, c.what); err != nil {
			return nil, err
		}
	}
	if strings.Count(s, "'"+product.LegacyDomain+"/rendered'") != 3 {
		return nil, fmt.Errorf("crd: the policy file does not read the stamp %s/rendered three times: not the gate's admission.yaml", product.LegacyDomain)
	}
	d := n.Domain
	old := product.LegacyDomain
	// SEP-18, steps 1 and 2: the legacy policy and binding as the installer rendered them, for a namespace labelled only
	// under D. Taken before anything is renamed; appended last.
	var domainLabel string
	if step <= product.Step2 {
		cp := writesPolicyRx.FindString(s) + writesBindingRx.FindString(s) + nsPolicyRx.FindString(s) + nsBindingRx.FindString(s)
		for _, x := range [][2]string{{ProtectedWrites, ProtectedWritesDomainLabel}, {ProtectedNamespace, ProtectedNamespaceDomainLabel}} {
			cp = strings.ReplaceAll(cp, "name: "+x[0]+"\n", "name: "+PolicyName(x[1], n)+"\n")
			cp = strings.ReplaceAll(cp, "policyName: "+x[0]+"\n", "policyName: "+PolicyName(x[1], n)+"\n")
		}
		cp = nsSelectorRx.ReplaceAllLiteralString(cp, selectorOnly("    ", d, old))
		// The plugin writes D's stamps beside the legacy ones at step 2, and D's tree changes with each sync.
		cp = ignoredRx.ReplaceAllLiteralString(cp, "      expression: \"["+stampList(d, "rendered", "tree", "grant", "release")+stampList(old, "tree", "grant", "release"))
		domainLabel = "# SEP-18 steps 1 and 2: the legacy policies for a namespace labelled protected only under " + d + ".\n" + cp
	}
	// SEP-18, step 3: the selector of each of the two policies moves to two bindings, one per key.
	if step == product.Step3 {
		s = nsSelectorRx.ReplaceAllLiteralString(s, "")
		for _, x := range []struct {
			rx            *regexp.Regexp
			name, byLabel string
			sep           string // what stands between the two bindings: the last document of the file ends without a separator
		}{{writesBindingRx, ProtectedWrites, ProtectedWritesLegacyLabel, ""}, {nsBindingRx, ProtectedNamespace, ProtectedNamespaceLegacyLabel, "---\n"}} {
			b := x.rx.FindString(s)
			withSel := func(name, on, off string) string {
				y := strings.Replace(b, "  name: "+x.name+"\n", "  name: "+name+"\n", 1)
				loc := actionsRx.FindStringIndex(y)
				return y[:loc[1]] + "  matchResources:\n" + selectorOnly("    ", on, off) + y[loc[1]:]
			}
			s = strings.Replace(s, b, withSel(x.name, d, "")+x.sep+withSel(PolicyName(x.byLabel, n), old, d), 1)
		}
	}
	inj, vars := bothKeys(d)
	s = injectedRx.ReplaceAllLiteralString(s, inj)
	s = limitsVarsRx.ReplaceAllLiteralString(s, vars)
	s = nameLineRx.ReplaceAllString(s, "${1}${2}."+d)
	s = paramKindRx.ReplaceAllString(s, "paramKind: {apiVersion: "+d+"/")
	s = groupRx.ReplaceAllString(s, `apiGroups: ["`+d+`"]`)
	// The protected-writes policy also leaves the legacy grants alone: the agent writes them in a protected namespace
	// through step 2, and again after a rollback from step 3, while this policy is bound.
	s = excludeRx.ReplaceAllString(s, "${0}\n${1}{apiGroups: [\""+product.LegacyDomain+"\"]${2}")
	s = activeRx.ReplaceAllString(s, `matchLabels: {`+d+`/active: "true"}`)
	s = strings.ReplaceAll(s, product.LegacyDomain+"/rendered", d+"/rendered")
	// The protected-namespace policy never compares the gate's stamps, those of the other prefix included.
	s = ignoredRx.ReplaceAllLiteralString(s, "      expression: \"["+stampList(d, "tree", "grant", "release")+stampList(old, "rendered", "tree", "grant", "release"))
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
	if domainLabel != "" {
		s = strings.TrimSuffix(s, "\n") + "\n---\n" + domainLabel
	}
	return []byte(head + s), nil
}

// stampList is the stamps under prefix as items of a CEL list, each followed by a comma.
func stampList(prefix string, stamps ...string) string {
	out := ""
	for _, k := range stamps {
		out += "'" + prefix + "/" + k + "', "
	}
	return out
}
