package charttest

import (
	"reflect"
	"strings"
	"testing"
)

// CF-13: the core has a second Service, <core name>-status, with the core's selector and ports and
// publishNotReadyAddresses: true, so a readiness read still reaches a core that answers /readyz 503 (chain-suspect).
func TestTheCoreHasAStatusServiceThatKeepsNotReadyEndpoints(t *testing.T) {
	for _, vals := range [][]string{
		{"-f", valuesFile("minimal-values.yaml")},
		{"-f", valuesFile("tls-values.yaml")},
		{"-f", valuesFile("tls-only-values.yaml")},
	} {
		objs := render(t, vals...)
		core, status := find(objs, "Service", "t-clearance-core"), find(objs, "Service", "t-clearance-core-status")
		if core == nil || status == nil {
			t.Fatalf("%v: core Service %v, status Service %v", vals, core != nil, status != nil)
		}
		if get(status, "spec", "publishNotReadyAddresses") != true {
			t.Errorf("%v: publishNotReadyAddresses is %v", vals, get(status, "spec", "publishNotReadyAddresses"))
		}
		if get(core, "spec", "publishNotReadyAddresses") != nil {
			t.Errorf("%v: the core Service must keep dropping a not-ready core: %v", vals, get(core, "spec", "publishNotReadyAddresses"))
		}
		sel := get(status, "spec", "selector")
		if m, _ := sel.(obj); len(m) == 0 || !reflect.DeepEqual(sel, get(core, "spec", "selector")) {
			t.Errorf("%v: status selector %v, core selector %v", vals, sel, get(core, "spec", "selector"))
		}
		if ports := get(status, "spec", "ports"); ports == nil || !reflect.DeepEqual(ports, get(core, "spec", "ports")) {
			t.Errorf("%v: status ports %v, core ports %v", vals, ports, get(core, "spec", "ports"))
		}
		if get(status, "spec", "type") != "ClusterIP" {
			t.Errorf("%v: type %v", vals, get(status, "spec", "type"))
		}
	}
}

// CF-13: the chart-issued core certificate also names the -status Service, so an https status URL verifies. The api's does not.
func TestCoreCertificateNamesTheStatusService(t *testing.T) {
	objs := render(t, "-f", valuesFile("tls-values.yaml"))
	cert := find(objs, "Certificate", "t-clearance-core-tls")
	if cert == nil {
		t.Fatal("no core Certificate")
	}
	names, _ := get(cert, "spec", "dnsNames").([]any)
	have := map[string]bool{}
	for _, n := range names {
		have[n.(string)] = true
	}
	for _, want := range []string{"t-clearance-core", "t-clearance-core.clearance", "t-clearance-core.clearance.svc", "t-clearance-core.clearance.svc.cluster.local",
		"t-clearance-core-status", "t-clearance-core-status.clearance", "t-clearance-core-status.clearance.svc", "t-clearance-core-status.clearance.svc.cluster.local"} {
		if !have[want] {
			t.Errorf("core certificate lacks %s: %v", want, names)
		}
	}
	if api := find(objs, "Certificate", "t-clearance-api-tls"); api != nil {
		for _, n := range get(api, "spec", "dnsNames").([]any) {
			if strings.Contains(n.(string), "-status") {
				t.Errorf("the api certificate names %v", n)
			}
		}
	}
}
