package gate_test

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/gate"
)

// A refusal that carries a rule names its page: {"error", "rule", "hint", "docs"} (DOC-8, D-4 a).
func TestARefusalCarriesItsDocsURL(t *testing.T) {
	f := newGate(t)
	f.svc.Config.UnboundTree = gate.UnboundRefuse
	mux := serve(f)
	code, out := call(mux, "POST", "/v1/clearances", "ci", change(map[string]any{"treeDigest": strings.Repeat("0", 64)}), nil)
	if code != 400 || out["rule"] != "DG-UNBOUND" {
		t.Fatal(code, out)
	}
	if out["docs"] != "https://docs.clearancehq.dev/e/DG-UNBOUND/" {
		t.Fatalf("docs = %v in %v", out["docs"], out)
	}
	t.Logf("sample refusal body: %v", out)
}

func TestDocsURLNamesOnlyDocumentedCodes(t *testing.T) {
	for rule, want := range map[string]string{
		"DG-STATE": gate.DocsBase + "DG-STATE/", "PK-SCOPE": gate.DocsBase + "PK-SCOPE/", "DF-IMAGE": gate.DocsBase + "DF-IMAGE/",
		"": "", "R007": "", "GP-SCOPE-001": "",
	} {
		if got := gate.DocsURL(rule); got != want {
			t.Errorf("DocsURL(%q) = %q, want %q", rule, got, want)
		}
	}
}
