package argosrc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tarDir(name string) tar.Header { return tar.Header{Name: name, Typeflag: tar.TypeDir} }
func tarFile(name string) tar.Header {
	return tar.Header{Name: name, Typeflag: tar.TypeReg}
}
func tarLink(name, to string) tar.Header {
	return tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: to}
}

// unpackNested unpacks a package of these entries (every file holds "new") three levels below a base that also holds
// out/ with out/keep ("old"), and returns the destination, every path in the base outside the destination, and the
// error. From the destination, out is ../../../out.
func unpackNested(t *testing.T, hs ...tar.Header) (dest string, outside []string, err error) {
	t.Helper()
	base := t.TempDir()
	dest = filepath.Join(base, "1", "2", "dest")
	for _, d := range []string{dest, filepath.Join(base, "out")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	keep := filepath.Join(base, "out", "keep")
	if err := os.WriteFile(keep, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = untar(tgzOf(t, hs, "new"), dest)
	if b, rerr := os.ReadFile(keep); rerr != nil || string(b) != "old" {
		t.Errorf("a file outside the destination changed: %q %v", b, rerr)
	}
	werr := filepath.WalkDir(base, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dest {
			return filepath.SkipDir
		}
		rel, err := filepath.Rel(base, p)
		outside = append(outside, filepath.ToSlash(rel))
		return err
	})
	if werr != nil {
		t.Fatal(werr)
	}
	return dest, outside, err
}

// Nothing is created or changed outside the destination, whatever links the package made before, and the package is
// refused.
func TestUntarStaysInsideTheDestinationThroughLinks(t *testing.T) {
	// up is a link to the destination made deep in it; an entry named through it is really at the destination's top,
	// so a target that looks inside by name leaves.
	up := []tar.Header{tarDir("c/d/e"), tarLink("c/d/e/up", "../../..")}
	with := func(more ...tar.Header) []tar.Header { return append(append([]tar.Header{}, up...), more...) }
	for name, hs := range map[string][]tar.Header{
		"a link made through a link":                      with(tarLink("c/d/e/up/x", "../../../out")),
		"a link made through a link, to nothing":          with(tarLink("c/d/e/up/x", "../../../none")),
		"a file through a link":                           with(tarLink("c/d/e/up/x", "../../../out"), tarFile("x/f")),
		"a file below a folder through a link":            with(tarLink("c/d/e/up/x", "../../../out"), tarFile("x/n/f")),
		"a folder through a link":                         with(tarLink("c/d/e/up/x", "../../../out"), tarDir("x/n")),
		"a link through a link that leaves":               with(tarLink("c/d/e/up/x", "../../../out"), tarLink("x/l", "y")),
		"a folder at a link to nothing":                   with(tarLink("c/d/e/up/x", "../../../none"), tarDir("x")),
		"a folder below a link to nothing":                with(tarLink("c/d/e/up/x", "../../../none"), tarDir("x/n")),
		"a file whose name is a link to a file":           with(tarLink("c/d/e/up/x", "../../../out/keep"), tarFile("x")),
		"a file whose name is a link to nothing":          with(tarLink("c/d/e/up/x", "../../../out/new"), tarFile("x")),
		"a file through two links":                        with(tarLink("c/d/e/up/x", "../../../out"), tarLink("y", "x"), tarFile("y/f")),
		"a target that goes up from a link":               {tarDir("c"), tarLink("c/s", "."), tarLink("c/x", "s/../../../../out"), tarFile("c/x/f")},
		"a target that goes up from a link, by name in":   {tarDir("c/a/b"), tarLink("c/a/b/s", "../../.."), tarLink("c/a/b/x", "s/../../../out"), tarFile("c/a/b/x/f")},
		"a target that leaves once a later link is there": {tarDir("c/a/b"), tarLink("c/a/b/x", "s/../../../out"), tarLink("c/a/b/s", "../../.."), tarFile("c/a/b/x/f")},
		"a target that leaves, the later link comes last": {tarDir("c/a/b"), tarLink("c/a/b/x", "s/../../../out"), tarLink("c/a/b/s", "../../..")},
		"an absolute target":                              {tarLink("x", "/"), tarFile("x/f")},
		"a target above the destination":                  {tarLink("x", "../../../out"), tarFile("x/f")},
		"a target above the destination, through nothing": {tarLink("x", "none/../../../../out")},
		"a hard link":                     with(tarLink("c/d/e/up/x", "../../../out"), tar.Header{Name: "h", Typeflag: tar.TypeLink, Linkname: "x/keep"}),
		"a hard link inside":              {tarFile("f"), {Name: "h", Typeflag: tar.TypeLink, Linkname: "f"}},
		"a file above the destination":    {tarFile("../f")},
		"an absolute file name":           {tarFile("/f")},
		"a file named as the destination": {tarFile(".")},
		"a link named as the destination": {tarLink(".", "c")},
		"a link with no target":           {tarLink("x", "")},
		"a link in the place of a file":   {tarFile("x"), tarLink("x", "y")},
		"a link in the place of a link":   {tarFile("y"), tarLink("x", "y"), tarLink("x", "y")},
		"a link in the place of a folder": {tarDir("x"), tarLink("x", "y")},
		"links in a circle":               {tarLink("x", "y"), tarLink("y", "x")},
	} {
		t.Run(name, func(t *testing.T) {
			_, outside, err := unpackNested(t, hs...)
			if err == nil {
				t.Error("the package was unpacked")
			}
			if got := strings.Join(outside, " "); got != ". 1 1/2 out out/keep" {
				t.Errorf("outside the destination: %s", got)
			}
		})
	}
}

// An absolute target is refused also when it names the destination itself.
func TestUntarRefusesAnAbsoluteLinkToTheDestination(t *testing.T) {
	dest := t.TempDir()
	if err := untar(tgzOf(t, []tar.Header{tarLink("x", dest)}, ""), dest); err == nil || !strings.Contains(err.Error(), "points outside") {
		t.Errorf("untar: %v", err)
	}
}

// On a file system that ignores case, a name in another case is the same link.
func TestUntarLinkNamedInAnotherCase(t *testing.T) {
	_, outside, err := unpackNested(t, tarDir("c/d/e"), tarLink("c/d/e/up", "../../.."), tarLink("C/D/E/UP/x", "../../../out"), tarFile("X/f"))
	if got := strings.Join(outside, " "); got != ". 1 1/2 out out/keep" {
		t.Errorf("outside the destination: %s", got)
	}
	probe := t.TempDir()
	if werr := os.WriteFile(filepath.Join(probe, "a"), nil, 0o644); werr != nil {
		t.Fatal(werr)
	}
	if _, serr := os.Stat(filepath.Join(probe, "A")); serr == nil && err == nil {
		t.Error("the package was unpacked")
	}
}

// A path may go through 8 links. One more is refused, and the error says why, whatever kind of entry meets it.
func TestUntarSaysThatAPathHasTooManyLinks(t *testing.T) {
	// chain is folder d and n links: l1 to d, l2 to l1, and so on.
	chain := func(n int, more ...tar.Header) []tar.Header {
		hs := []tar.Header{tarDir("d")}
		to := "d"
		for i := 1; i <= n; i++ {
			name := fmt.Sprintf("l%d", i)
			hs = append(hs, tarLink(name, to))
			to = name
		}
		return append(hs, more...)
	}
	if _, _, err := unpackNested(t, chain(8, tarFile("l8/f"), tarDir("l8"))...); err != nil {
		t.Errorf("8 links in one path: %v", err)
	}
	for name, hs := range map[string][]tar.Header{
		"a link":                        chain(9),
		"a file through the links":      chain(9, tarFile("l9/f")),
		"a folder through the links":    chain(9, tarDir("l9/n")),
		"a folder named as the last":    chain(9, tarDir("l9")),
		"a link made through the links": chain(9, tarLink("l9/x", "y")),
		"links in a circle":             {tarLink("x", "y"), tarLink("y", "x")},
	} {
		if _, _, err := unpackNested(t, hs...); err == nil || !strings.Contains(err.Error(), "too many links in one path") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Links that stay inside the package unpack as they are written, and an entry named through one lands where it leads.
func TestUntarKeepsLinksInsideTheDestination(t *testing.T) {
	dest, outside, err := unpackNested(t,
		tarDir("./"), tarDir(""), tarDir("c/"), tarFile("c/Chart.yaml"), tarDir("c/files/"), tarFile("c/files/a"),
		tarLink("c/file", "Chart.yaml"),
		tarLink("c/folder", "files"),
		tarLink("c/files/up", "../Chart.yaml"),
		tarLink("c/top", ".."),
		tarLink("c/chain", "folder/up"),
		tarLink("c/early", "later/f"), tarFile("c/later/f"),
		tarLink("c/none", "missing"),
		tarFile("c/folder/b"), tarDir("c/folder/n"), tarDir("c/folder"), tarLink("c/folder/n/l", "../a"),
		tarFile("c/target"), tarLink("c/over", "target"), tarFile("c/over"),
		tarLink("c/made", "fresh"), tarFile("c/made"),
		tarFile("c/x/../y"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(outside, " "); got != ". 1 1/2 out out/keep" {
		t.Errorf("outside the destination: %s", got)
	}
	for link, want := range map[string]string{
		"c/file": "Chart.yaml", "c/folder": "files", "c/files/up": "../Chart.yaml", "c/top": "..", "c/chain": "folder/up",
		"c/early": "later/f", "c/none": "missing", "c/files/n/l": "../a", "c/over": "target", "c/made": "fresh",
	} {
		if got, err := os.Readlink(filepath.Join(dest, link)); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", link, got, err, want)
		}
	}
	for _, f := range []string{"c/file", "c/files/b", "c/chain", "c/early", "c/files/n/l", "c/target", "c/fresh", "c/y"} {
		if b, err := os.ReadFile(filepath.Join(dest, f)); err != nil || string(b) != "new" {
			t.Errorf("%s: %q %v", f, b, err)
		}
	}
	if st, err := os.Stat(filepath.Join(dest, "c/files/n")); err != nil || !st.IsDir() {
		t.Errorf("c/files/n: %v", err)
	}
}

// A file written twice, the second time through a link, counts twice towards the limit on bytes.
func TestUntarBoundsHoldThroughLinks(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	write := func(h tar.Header) {
		t.Helper()
		h.Mode = 0o644
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
	}
	write(tarFile("f"))
	write(tarLink("l", "f"))
	small := tarFile("l")
	small.Size = 1
	write(small)
	if _, err := tw.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	big := tarFile("l")
	big.Size = maxUnpackBytes
	write(big)
	zw.Close() // the body is never written: the declared size is what is refused
	if err := untar(buf.Bytes(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a package over the byte limit: %v", err)
	}
}
