package render

// The golden vectors of the built-in kinds' root functions: schemas/vectors/tree-v1.json (tree/1) and plan-v1.json
// (plan/1), each a named artifact and its root. The conformance suite runs them through a gate (gate.root-vectors),
// and every gate reproduces them. This test holds the files equal to what TreeDigest and describe.Plan1 give.
// `go test ./internal/gate/render -run TestRootVectors -update` rewrites them, for a new case only: a released case
// never changes.

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/schemas"
)

var update = flag.Bool("update", false, "rewrite the tree/1 and plan/1 vectors in schemas/vectors")

type rootVector struct {
	Name     string `json:"name"`
	Artifact []byte `json:"artifact"` // base64 in the file
	Root     string `json:"root"`
}

// A tree/1 artifact is a YAML stream of objects. No value here reads differently under YAML 1.1 and 1.2 (the test
// checks it), so a case tests the root function and not a YAML parser.
const (
	vecDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
spec:
  replicas: 3
  template:
    spec:
      containers:
      - name: web
        image: registry.example/web:1.4.2
`
	vecService = `apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: shop
spec:
  ports:
  - port: 80
    targetPort: 8080
  selector:
    app: web
`
	vecNoNamespace = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: reader
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get", "list"]
`
	vecStaging = `apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: staging
data:
  level: debug
`
	vecProd = `apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: prod
data:
  level: warn
`
	vecHPAv1 = `apiVersion: autoscaling/v1
kind: HorizontalPodAutoscaler
metadata:
  name: web
  namespace: shop
spec:
  maxReplicas: 5
`
	vecHPAv2 = `apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata:
  name: web
  namespace: shop
spec:
  maxReplicas: 9
`
	vecNonASCII = `apiVersion: v1
kind: ConfigMap
metadata:
  name: greeting
  namespace: shop
data:
  text: "café ✓ 😀 <a & b>"
`
	vecUnsortedKeys = `metadata:
  namespace: shop
  name: order
kind: ConfigMap
data:
  zebra: last
  apple: first
  Banana: capitals sort before lower case
  aa: two letters
  a: one letter
apiVersion: v1
binaryData: {}
`
	vecEscapes = `apiVersion: v1
kind: ConfigMap
metadata:
  name: escapes
  namespace: shop
data:
  text: "line one\nline two\ttab \"quoted\" back\\slash \x01 \x7f end\n"
`
	vecScalars = `apiVersion: example.com/v1
kind: Settings
metadata:
  name: scalars
  namespace: shop
spec:
  fraction: 0.5
  negative: -7
  enabled: true
  disabled: false
  nothing: null
  emptyText: ""
  emptyMap: {}
  emptyList: []
`
)

func stream(docs ...string) []byte { return []byte(strings.Join(docs, "---\n")) }

var treeVectorInputs = []rootVector{
	{Name: "one object", Artifact: stream(vecDeployment)},
	{Name: "two objects", Artifact: stream(vecDeployment, vecService)},
	{Name: "the same two objects in another order", Artifact: stream(vecService, vecDeployment)},
	{Name: "an object with no namespace", Artifact: stream(vecNoNamespace)},
	{Name: "the same name in two namespaces", Artifact: stream(vecStaging, vecProd)},
	{Name: "two API versions of one kind", Artifact: stream(vecHPAv2, vecHPAv1)},
	{Name: "a non-ASCII value", Artifact: stream(vecNonASCII)},
	{Name: "keys out of order", Artifact: stream(vecUnsortedKeys)},
	{Name: "a string that needs escapes", Artifact: stream(vecEscapes)},
	{Name: "scalars that are not text", Artifact: stream(vecScalars)},
}

var planVectorInputs = []rootVector{
	{Name: "binary bytes", Artifact: []byte("PK\x03\x04\x00\x00\xff\xfe\r\n\x80\x00tfplan\x00")},
	{Name: "one byte", Artifact: []byte{0}},
	{Name: "a trailing newline", Artifact: []byte("saved plan\n")},
}

func treeRoot(t *testing.T, artifact []byte) string {
	t.Helper()
	set := Set{}
	if err := Add(set, artifact); err != nil {
		t.Fatal(err)
	}
	return TreeDigest(set)
}

func encodeRootVectors(t *testing.T, suite string, in []rootVector, root func([]byte) string) []byte {
	t.Helper()
	cases := make([]rootVector, len(in))
	for i, c := range in {
		c.Root = root(c.Artifact)
		cases[i] = c
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{"suite": suite, "cases": cases}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRootVectors(t *testing.T) {
	for _, f := range []struct {
		name     string
		want     []byte
		embedded []byte
	}{
		{"tree-v1.json", encodeRootVectors(t, describe.RootTree1, treeVectorInputs,
			func(a []byte) string { return treeRoot(t, a) }), schemas.TreeVectorsV1},
		{"plan-v1.json", encodeRootVectors(t, describe.RootPlan1, planVectorInputs, describe.Plan1), schemas.PlanVectorsV1},
	} {
		path := "../../../schemas/vectors/" + f.name
		if *update {
			if err := os.WriteFile(path, f.want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, f.want) {
			t.Errorf("schemas/vectors/%s is not what the root function gives (run with -update for a new case only)", f.name)
		}
		if !bytes.Equal(f.embedded, got) {
			t.Errorf("the embedded %s is not the file", f.name)
		}
	}
}

// TestTreeVectorsAreNotAboutYAML: every document of every tree/1 case reads the same with a YAML 1.2 parser as with
// the core's YAML 1.1 one, and only the case that reorders another shares its root.
func TestTreeVectorsAreNotAboutYAML(t *testing.T) {
	roots := map[string][]string{}
	for _, c := range treeVectorInputs {
		roots[treeRoot(t, c.Artifact)] = append(roots[treeRoot(t, c.Artifact)], c.Name)
		dec := yaml.NewDecoder(bytes.NewReader(c.Artifact))
		set := Set{}
		if err := Add(set, c.Artifact); err != nil {
			t.Fatal(err)
		}
		docs := 0
		for {
			var v map[string]any
			if err := dec.Decode(&v); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			docs++
			md := v["metadata"].(map[string]any)
			ns, _ := md["namespace"].(string)
			key := Key{v["apiVersion"].(string), v["kind"].(string), ns, md["name"].(string)}
			one, err1 := json.Marshal(set[key].Value)
			two, err2 := json.Marshal(v)
			if err1 != nil || err2 != nil || !bytes.Equal(one, two) {
				t.Errorf("%s %v: YAML 1.1 reads %s (%v), 1.2 reads %s (%v)", c.Name, key, one, err1, two, err2)
			}
		}
		if docs == 0 || docs != len(set) {
			t.Errorf("%s: %d documents, %d objects", c.Name, docs, len(set))
		}
	}
	for root, names := range roots {
		if len(names) > 1 && strings.Join(names, ", ") != "two objects, the same two objects in another order" {
			t.Errorf("cases %v share root %s", names, root)
		}
	}
	if len(roots) != len(treeVectorInputs)-1 {
		t.Errorf("%d distinct roots of %d cases: the reordered case shares its root, and no other does", len(roots), len(treeVectorInputs))
	}
}
