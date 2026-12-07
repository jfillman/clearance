package glob

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// knownDifferences are the (pattern, text) cases on which Argo CD 3.6's matcher (gobwas/glob v1.0.0) answers differently
// from Argo CD 3.2 to 3.5's (v0.2.3), each with a one-line reason. A difference not listed here fails the test, and so
// does a listed one that no longer differs.
var knownDifferences = map[string]string{
	`"a/**/c.yaml" against "a/c.yaml"`: "v0.2.3 lets /**/ match a single slash (a/c.yaml); v1.0.0 needs both slashes, so a/c.yaml no longer matches",
	`"?" against ""`:                   "v0.2.3's ? matches the empty string; v1.0.0 needs one character (a file path is never empty)",
	`"?語" against "日語"`:                "v0.2.3's ? does not match a multi-byte character before a literal suffix; v1.0.0's does",
	`"{a" against "a"`:                 "v0.2.3 compiles an unclosed { and matches a; v1.0.0 rejects the pattern, which then matches nothing",
	`"{a,b" against "a"`:               "v0.2.3 compiles an unclosed { and matches a; v1.0.0 rejects the pattern, which then matches nothing",
	`"{{a}" against "a"`:               "v0.2.3 compiles an unclosed { and matches a; v1.0.0 rejects the pattern, which then matches nothing",
	`"a\\" against "a"`:                "v0.2.3 drops a trailing backslash and matches a; v1.0.0 rejects the pattern, which then matches nothing",
}

type tableCase struct {
	Pattern string `json:"pattern"`
	Text    string `json:"text"`
	Match   bool   `json:"match"`
}

func key(c tableCase) string { return fmt.Sprintf("%q against %q", c.Pattern, c.Text) }

// TestParityWithV023 runs the table the core module records (internal/argosrc/testdata/globparity.json, the answers of
// gobwas/glob v0.2.3) through Argo CD 3.6's Match. The core module's TestGlobParityGolden keeps that file current.
func TestParityWithV023(t *testing.T) {
	b, err := os.ReadFile("../testdata/globparity.json")
	if err != nil {
		t.Fatal(err)
	}
	var table []tableCase
	if err := json.Unmarshal(b, &table); err != nil {
		t.Fatal(err)
	}
	if len(table) < 100 {
		t.Fatalf("the table has %d cases: the golden file is missing its content", len(table))
	}
	var diffs []string
	seen := map[string]bool{}
	for _, c := range table {
		got := Match(c.Pattern, c.Text)
		if got == c.Match {
			continue
		}
		k := key(c)
		seen[k] = true
		line := fmt.Sprintf("%s: Argo CD 3.2-3.5 (v0.2.3) %v, 3.6 (v1.0.0) %v", k, c.Match, got)
		diffs = append(diffs, line)
		if reason, ok := knownDifferences[k]; ok {
			t.Logf("DIFFERENCE (allowed: %s) %s", reason, line)
		} else {
			t.Errorf("DIFFERENCE not in the allowlist: %s", line)
		}
	}
	for k, reason := range knownDifferences {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("allowlist entry %s has no reason", k)
		}
		if !seen[k] {
			t.Errorf("allowlist entry %s no longer differs: remove it", k)
		}
	}
	sort.Strings(diffs)
	t.Logf("%d cases, %d differences", len(table), len(diffs))
}
