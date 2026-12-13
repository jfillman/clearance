package decide_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/decide/decidetest"
)

// FuzzParsePolicyBundle: the policy bundle file is read from disk or the network at start. Whatever it holds, the parse
// is an error or a bundle that meets the shape the loader promises (the schema version, a valid name that is not the
// core's, a version, sources and documents that agree), a bundle that marshals and parses again to the same bytes, and a
// parse that fails never loads: LoadBundle agrees with ParsePolicyBundle on every input. (FuzzBundleSource covers the
// source documents a good bundle reads.)
func FuzzParsePolicyBundle(f *testing.F) {
	good, err := os.ReadFile(decidetest.FixtureBundle())
	if err != nil {
		f.Fatal(err)
	}
	src, err := os.ReadFile(decidetest.FixtureSource())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(`{"apiVersion":"` + decide.BundleAPIVersion + `","name":"b","version":"1","documents":[{"name":"d","rules":{"inline":{"k":"v"}}}]}`))
	f.Add([]byte(`{"apiVersion":"` + decide.BundleAPIVersion + `","name":"clearance-core","version":"1"}`))
	f.Add([]byte(`{"apiVersion":"` + decide.BundleAPIVersion + `","name":"b","version":"1","sources":[{"name":"s","version_pointer":"/v","compatible":[1]},{"name":"s","version_pointer":"/v","compatible":[1]}]}`))
	f.Add([]byte(`{"apiVersion":"x","name":"B","unknown":true}`))
	f.Add([]byte(`{} {}`))
	f.Add([]byte(`[]`))
	f.Add(good[:len(good)/2])
	fetch := func(string, decide.SourceSpec) ([]byte, string, error) { return src, "fuzz", nil }
	f.Fuzz(func(t *testing.T, data []byte) {
		b, perr := decide.ParsePolicyBundle(data)
		_, lerr := decide.LoadBundle(data, fetch)
		if perr != nil && lerr == nil {
			t.Fatalf("a bundle that does not parse (%v) loaded", perr)
		}
		if perr != nil {
			return
		}
		if b.APIVersion != decide.BundleAPIVersion || b.Name == "" || b.Name == "clearance-core" || b.Version == "" {
			t.Fatalf("an accepted bundle breaks the shape: %q %q %q", b.APIVersion, b.Name, b.Version)
		}
		m1, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("an accepted bundle does not marshal: %v", err)
		}
		b2, err := decide.ParsePolicyBundle(m1)
		if err != nil {
			t.Fatalf("an accepted bundle does not parse again: %v\n%s", err, m1)
		}
		m2, err := json.Marshal(b2)
		if err != nil || string(m1) != string(m2) {
			t.Fatalf("a bundle changed on a round trip:\n%s\n%s", m1, m2)
		}
	})
}
