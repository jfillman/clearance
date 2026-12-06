package agent_test

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/product"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// TestEnvtestDomainPass is step 3's guarded removal (N-7) through the real REST implementation, against the real
// kube-apiserver providers/argocd/crd/test_domain.py starts (envtest). It runs only from that script, which sets the
// cluster up for each phase and checks the cluster afterwards:
//
//	refuse   an object is stamped only with the legacy prefix: nothing is deleted, the count is published
//	policy   no such object, but an admission policy still reads the legacy CRD: nothing is deleted
//	remove   neither: the legacy grants, then the legacy CRD, are deleted
func TestEnvtestDomainPass(t *testing.T) {
	base, phase := os.Getenv("CLEARANCE_ENVTEST_API"), os.Getenv("CLEARANCE_ENVTEST_PHASE")
	if base == "" {
		t.Skip("run by providers/argocd/crd/test_domain.py against a real kube-apiserver")
	}
	m, err := product.NewMigration(os.Getenv("CLEARANCE_ENVTEST_DOMAIN"), "3")
	if err != nil || !m.Active() {
		t.Fatalf("the domain: %v", err)
	}
	// envtest's kube-apiserver serves a self-signed certificate it wrote to its cert dir: trust exactly that one.
	caPEM, err := os.ReadFile(os.Getenv("CLEARANCE_ENVTEST_CA_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("the envtest serving certificate is not PEM")
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	legacy := &agent.API{Base: base, TokenFile: os.Getenv("CLEARANCE_ENVTEST_TOKEN_FILE"), Client: hc, Grants: agent.DefaultGrantAPI, ArgoNS: "argocd-apps"}
	primary := legacy.ForGroup(m.Names)
	a, err := agent.New(agent.Config{AppLabel: agent.LabelAppName, EnvLabel: agent.LabelAppEnv, ReleaseAnnotation: agent.AnnRelease, Cluster: "envtest", Version: "0.0.0-test", ArgoNamespace: "argocd-apps", StateNS: "clearance-system",
		Product: m, Resources: []agent.Resource{{Group: "", Version: "v1", Plural: "configmaps"}, {Group: "apps", Version: "v1", Plural: "deployments"}}},
		primary, nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.SetGrantGroups(agent.GrantGroups{Retiring: legacy})
	st, err := a.DomainPass(bg)
	t.Logf("status %+v err %v", st, err)
	switch phase {
	case "refuse":
		if err != nil || st.LegacyOnlyObjects == nil || *st.LegacyOnlyObjects < 1 || !strings.HasPrefix(st.Retire, "waiting: ") ||
			st.LegacyCRDPresent == nil || !*st.LegacyCRDPresent {
			t.Fatalf("the guard must hold with a legacy-only object: %+v %v", st, err)
		}
	case "policy":
		if err != nil || !strings.Contains(st.Retire, "admission policy") || !*st.LegacyCRDPresent {
			t.Fatalf("the guard must hold while a policy reads the legacy CRD: %+v %v", st, err)
		}
	case "remove":
		if err != nil || st.Retire != "removed" || *st.LegacyOnlyObjects != 0 {
			t.Fatalf("the removal: %+v %v", st, err)
		}
	default:
		t.Fatalf("phase %q", phase)
	}
}
