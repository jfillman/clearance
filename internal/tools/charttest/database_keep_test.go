package charttest

import "testing"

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
