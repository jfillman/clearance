package release

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// driftedBeforeThisCheck pins, by the sha256 of its body as Notes returns it, each released section that was edited
// after its tag before this check existed. They stay as they are; the pin keeps them from moving again.
var driftedBeforeThisCheck = map[string]string{
	"0.43.0": "714b291366afd60057312a1d648157998aec908d195eae6519cd1f1471faeff7",
	"0.57.0": "694edc20ae9eb952cc2b0c0f008dfd8f79fd29c43e1c5d2c1f056feccf01ac1c",
	"0.62.0": "47f4445e7cfa23e50a27287ed528d5c385f73e9ee637b684fdc13ac943af8323",
	"0.68.1": "90a1bdb5d152b1db136e377f4d01433b77c603cd3042849301d57c1ecf2d0533",
}

var releaseTag = regexp.MustCompile(`^v(\d+\.\d+\.\d+)$`)

// A released section is frozen: what CHANGELOG.md says version X.Y.Z shipped is what it said at tag vX.Y.Z. A pull
// request that adds its entry inside a released section (a branch cut before the release, merged after it) fails here
// instead of rewriting the release's notes. New entries go in changes/<section>/ (changes/README.md).
//
// It needs the repository's tags. Without them (a shallow checkout) it skips, unless CLEARANCE_REQUIRE_TAGS is set,
// as in the go workflow's changelog-frozen job, which checks out the full history.
func TestReleasedSectionsMatchTheirTags(t *testing.T) {
	out, err := exec.Command("git", "-C", root, "tag", "--list", "v*").Output()
	tags := strings.Fields(string(out))
	if err != nil || len(tags) == 0 {
		if os.Getenv("CLEARANCE_REQUIRE_TAGS") != "" {
			t.Fatalf("CLEARANCE_REQUIRE_TAGS is set but the checkout has no release tags (git tag: %v)", err)
		}
		t.Skip("no release tags in this checkout (shallow clone); the changelog-frozen CI job runs this with them")
	}
	b, err := os.ReadFile(filepath.Join(root, ChangelogPath))
	if err != nil {
		t.Fatal(err)
	}
	head := string(b)
	checked := 0
	for _, tag := range tags {
		m := releaseTag.FindStringSubmatch(tag)
		if m == nil {
			continue
		}
		v := m[1]
		atTag, err := exec.Command("git", "-C", root, "show", tag+":"+ChangelogPath).Output()
		if err != nil {
			continue // the tag predates CHANGELOG.md
		}
		shipped, ok := Notes(string(atTag), v)
		if !ok {
			continue // the tag's changelog had no section for it (entries before v0.26.1 were reconstructed later)
		}
		now, _ := Notes(head, v)
		if pin, ok := driftedBeforeThisCheck[v]; ok {
			sum := sha256.Sum256([]byte(now))
			if got := hex.EncodeToString(sum[:]); got != pin {
				t.Errorf("CHANGELOG.md's [%s] section changed (sha256 %s, pinned %s); released sections are frozen, "+
					"put a new entry in changes/<section>/ (changes/README.md)", v, got, pin)
			}
			checked++
			continue
		}
		if now != shipped {
			t.Errorf("CHANGELOG.md's [%s] section is not what %s shipped; released sections are frozen, put a new "+
				"entry in changes/<section>/ (changes/README.md). First difference:\n%s", v, tag, firstDifference(shipped, now))
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no released section was checked; the tag or section parsing is broken")
	}
}

func firstDifference(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var wl, gl string
		if i < len(w) {
			wl = w[i]
		}
		if i < len(g) {
			gl = g[i]
		}
		if wl != gl {
			return "  line " + strconv.Itoa(i+1) + "\n  at tag: " + wl + "\n  now:    " + gl
		}
	}
	return "  (none)"
}
