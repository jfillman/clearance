package kinds_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
)

// CosignVersionEnv names the cosign release CI pins (tools/install-cosign.sh). When it is set the test must run,
// against exactly that release; unset, it runs with whatever cosign is on PATH, and skips without one.
const CosignVersionEnv = "CLEARANCE_COSIGN_VERSION"

// A pack signed with stock cosign, by the commands docs/change-description.md gives authors, loads against the
// signer's cosign.pub (ADR 0012; owner decision on SDK-2). The bundle is the DSSE envelope of an in-toto Statement v1
// whose one subject is the pack file's sha256 and whose predicate type is kinds.PackPredicateType.
func TestAPackSignedWithStockCosignLoads(t *testing.T) {
	want := os.Getenv(CosignVersionEnv)
	cosign, err := exec.LookPath("cosign")
	if err != nil {
		if want != "" {
			t.Fatalf("%s=%s but no cosign on PATH", CosignVersionEnv, want)
		}
		t.Skip("no cosign on PATH")
	}
	run := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command(cosign, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "COSIGN_PASSWORD=")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cosign %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	dir := t.TempDir()
	if v := run(dir, "version"); want != "" && !strings.Contains(v, "GitVersion:    "+want+"\n") {
		t.Fatalf("cosign is not %s:\n%s", want, v)
	}
	run(dir, "generate-key-pair")
	pack := kindstest.Pack(t)
	kindstest.Write(t, dir, "pack.json", pack)
	kindstest.Write(t, dir, "statement.json", kindstest.Statement(t, pack, kinds.PackPredicateType))
	run(dir, "attest-blob", "--key", "cosign.key", "--statement", "statement.json", "--bundle", "pack.json.sigstore.json",
		"--use-signing-config=false", "--tlog-upload=false", "--yes")
	bundle, err := os.ReadFile(filepath.Join(dir, "pack.json.sigstore.json"))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := kinds.NewTrust([]kinds.Signer{{PublicKeyFile: filepath.Join(dir, "cosign.pub")}}, "", os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	p, err := kinds.LoadPack("pack.json", pack, bundle, tr)
	if err != nil {
		t.Fatalf("a pack signed with stock cosign does not load: %v\nbundle: %s", err, bundle)
	}
	if len(p.Kinds) != 1 || p.Kinds[0].Name != kindstest.KindName || p.Digest != kinds.PackDigest(pack) {
		t.Fatalf("%+v", p)
	}
	// The same bundle does not cover another file, and another key does not verify it.
	if _, err := kinds.LoadPack("pack.json", append(append([]byte(nil), pack...), ' '), bundle, tr); err == nil {
		t.Fatal("the bundle verified a changed pack")
	}
	if _, err := kinds.LoadPack("pack.json", pack, bundle, trustKey(t, kindstest.NewKey(t))); err == nil {
		t.Fatal("another key verified the bundle")
	}
}
