package correlation

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadKeyRefusesAShortKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	for _, n := range []int{0, 31, 4097} {
		if err := os.WriteFile(p, bytes.Repeat([]byte("k"), n), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadKey(p); err == nil || strings.Contains(err.Error(), "kkk") {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
	if err := os.WriteFile(p, bytes.Repeat([]byte("k"), MinKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := ReadKey(p); err != nil || len(k) != MinKey {
		t.Fatal(len(k), err)
	}
	if _, err := ReadKey(p + ".absent"); err == nil {
		t.Error("an absent file was read")
	}
}

func TestRefAndKeyID(t *testing.T) {
	a, b := bytes.Repeat([]byte("a"), 32), bytes.Repeat([]byte("b"), 32)
	if Ref(a, "JIRA-1") != Ref(a, "JIRA-1") || len(Ref(a, "JIRA-1")) != 64 {
		t.Error("the same key and value do not give the same 64-hex ref")
	}
	if Ref(a, "JIRA-1") == Ref(b, "JIRA-1") || KeyID(a) == KeyID(b) || len(KeyID(a)) != 16 {
		t.Error("a different key does not give a different ref and key id")
	}
}
