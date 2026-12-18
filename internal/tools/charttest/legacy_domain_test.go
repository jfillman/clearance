package charttest

import (
	"path/filepath"
	"regexp"
	"strings"
)

// legacyDomainValues is testdata/legacy-domain-values.yaml, absolute: some renders run helm from another directory.
var legacyDomainValues = func() string {
	p, err := filepath.Abs("testdata/legacy-domain-values.yaml")
	if err != nil {
		panic(err)
	}
	return p
}()

// domainCharts are the charts that refuse to render without a product domain (SEP-5).
var domainCharts = map[string]bool{"clearance": true, "clearance-argocd-agent": true, "clearance-observe-k8s": true}

var chartVersionSuffix = regexp.MustCompile(`-[0-9]+\.[0-9]+\.[0-9]+$`)

// withLegacyDomain is helm's args for `helm template <release> <chart> ...`, with the legacy domain by name added last when
// the chart is one of domainCharts (a directory, a copy of one, or a packaged .tgz): the render an existing install that
// named its domain gets, which is what every render was before SEP-5. A product domain the test sets with --set wins; a
// test of the unset domain passes --set productDomain= (the empty string).
func withLegacyDomain(args []string) []string {
	if len(args) < 3 || args[0] != "template" {
		return args
	}
	base := chartVersionSuffix.ReplaceAllString(strings.TrimSuffix(filepath.Base(args[2]), ".tgz"), "")
	if !domainCharts[base] {
		return args
	}
	return append(append([]string{}, args...), "-f", legacyDomainValues)
}

// withoutDomainSetting is docs with the product-domain setting itself removed (dropDomainSetting): a render with the legacy
// domain by name, compared with a golden render made before SEP-5, when no domain was set.
// docs is left as it is: the result is a copy.
func withoutDomainSetting(docs map[string]obj) map[string]obj {
	out := make(map[string]obj, len(docs))
	for k, d := range docs {
		v, _ := dropDomainSetting(deepCopy(d))
		out[k], _ = v.(obj)
	}
	return out
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, val := range x {
			m[k] = deepCopy(val)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, val := range x {
			l[i] = deepCopy(val)
		}
		return l
	}
	return v
}

// dropDomainEnvText removes the CLEARANCE_PRODUCT_DOMAIN entries (the setting itself) from a render's text, for the
// comparisons made byte for byte; n is how many it removed.
func dropDomainEnvText(render string) (out string, n int) {
	lines := strings.Split(render, "\n")
	keep := lines[:0]
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "- name: CLEARANCE_PRODUCT_DOMAIN" && i+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i+1]), "value: ") {
			i++
			n++
			continue
		}
		keep = append(keep, lines[i])
	}
	return strings.Join(keep, "\n"), n
}
