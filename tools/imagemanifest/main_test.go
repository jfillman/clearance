package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

var d1, d2 = "sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)

func TestManifestSortedAndComplete(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"-version", "v1.2.3",
		"-image", "z-img=ghcr.io/o/z-img@" + d1, "-image", "a-img=ghcr.io/o/a-img@" + d2,
		"-chart", "clearance=ghcr.io/o/charts/clearance@" + d1}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var m Manifest
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Images) != 2 || m.Images[0].Name != "a-img" || m.Images[0].Digest != d2 || m.Images[0].Reference != "ghcr.io/o/a-img@"+d2 || len(m.Charts) != 1 {
		t.Fatalf("manifest = %+v", m)
	}
}

func TestManifestRefusesBadInput(t *testing.T) {
	good := []string{"-version", "v1.2.3", "-image", "a=ghcr.io/o/a@" + d1, "-chart", "c=ghcr.io/o/c@" + d1}
	for name, args := range map[string][]string{
		"no digest":    {"-version", "v1.2.3", "-image", "a=ghcr.io/o/a:v1", "-chart", "c=ghcr.io/o/c@" + d1},
		"short digest": {"-version", "v1.2.3", "-image", "a=ghcr.io/o/a@sha256:abc", "-chart", "c=ghcr.io/o/c@" + d1},
		"empty digest": {"-version", "v1.2.3", "-image", "a=ghcr.io/o/a@", "-chart", "c=ghcr.io/o/c@" + d1},
		"no charts":    {"-version", "v1.2.3", "-image", "a=ghcr.io/o/a@" + d1},
		"duplicate":    append(append([]string{}, good...), "-image", "a=ghcr.io/o/a@"+d2),
		"bad version":  {"-version", "1.2", "-image", "a=ghcr.io/o/a@" + d1, "-chart", "c=ghcr.io/o/c@" + d1},
		"no name":      {"-version", "v1.2.3", "-image", "ghcr.io/o/a@" + d1, "-chart", "c=ghcr.io/o/c@" + d1},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 1 || out.Len() != 0 {
			t.Errorf("%s: exit %d, stdout %q", name, code, out.String())
		}
	}
}
