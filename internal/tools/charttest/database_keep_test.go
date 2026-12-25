package charttest

import (
	"fmt"
	"testing"
)

// The chart's CloudNativePG Cluster holds the evidence chain: Helm keeps it on an uninstall and when cnpg.enabled goes
// back to false, and Argo CD neither prunes it nor deletes it with the Application (issue 682). What the two tools then do
// is tools/chart-install-test/keep-database.sh's to show, on a cluster.
func TestTheDatabaseIsKept(t *testing.T) {
	objs := render(t, "-f", valuesFile("full-values.yaml"))
	clusters := 0
	for _, o := range objs {
		if o["kind"] != "Cluster" {
			continue
		}
		clusters++
		for k, want := range map[string]string{
			"helm.sh/resource-policy":         "keep",
			"argocd.argoproj.io/sync-options": "Prune=false,Delete=false",
		} {
			if got := get(o, "metadata", "annotations", k); got != want {
				t.Errorf("Cluster %v: annotation %s is %v, want %q", get(o, "metadata", "name"), k, got, want)
			}
		}
	}
	if clusters != 1 {
		t.Fatalf("full-values.yaml renders %d CloudNativePG Clusters, want 1", clusters)
	}
}

// Every claim a chart makes has both annotations: Helm's own, and Argo CD's, whose prune does not look at Helm's.
func TestEveryClaimIsKeptByHelmAndArgoCD(t *testing.T) {
	witness := []obj{}
	for _, o := range witnessObjs(t, renderWitness(t, "w")) {
		witness = append(witness, o)
	}
	for name, objs := range map[string][]obj{
		"clearance":             render(t, "-f", valuesFile("full-values.yaml")),
		"clearance-witness":     witness,
		"clearance-observe-k8s": renderObserve(t),
	} {
		claims := 0
		for _, o := range objs {
			if o["kind"] != "PersistentVolumeClaim" {
				continue
			}
			claims++
			helm := fmt.Sprint(get(o, "metadata", "annotations", "helm.sh/resource-policy"))
			argo := fmt.Sprint(get(o, "metadata", "annotations", "argocd.argoproj.io/sync-options"))
			if helm != "keep" || argo != "Prune=false,Delete=false" {
				t.Errorf("%s: claim %v has resource-policy %q and sync-options %q", name, get(o, "metadata", "name"), helm, argo)
			}
		}
		if claims != 1 {
			t.Errorf("%s renders %d claims, want 1", name, claims)
		}
	}
}
