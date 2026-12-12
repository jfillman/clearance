package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// OS-5: the image must run as an arbitrary uid in group 0 (OpenShift's restricted-v2 SCC). The built image is run that way
// in CI (tools/cmp-smoke.sh with RUN_USER); this checks the Dockerfile's part without a container engine: what the image
// owns is group 0 with group permissions equal to the owner's, and the default user's group is 0.
func TestDockerfileIsGroupZeroSafe(t *testing.T) {
	raw, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ re, what string }{
		{`chown -R \d+:0 /home/argocd`, "the plugin's home is group 0"},
		{`chmod -R g=u /home/argocd`, "the group may do what the owner may"},
		{`(?m)^USER \d+:0$`, "the default user's group is 0"},
	} {
		if !regexp.MustCompile(c.re).Match(raw) {
			t.Errorf("Dockerfile: %s (no match for %s)", c.what, c.re)
		}
	}
}

// CF-30: the final stage is Red Hat UBI 9 minimal, pinned by digest, so a glibc-linked argocd-cmp-server (OpenShift
// GitOps') runs in the sidecar as well as upstream's static one (tools/cmp-glibc-smoke.sh runs one in the built image).
// It stays non-root, leaves no package cache, and its labels name the base and the base's licence.
func TestDockerfileBaseIsUBIMinimalPinned(t *testing.T) {
	raw, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	base := regexp.MustCompile(`(?m)^ARG BASE_IMAGE=(\S+)$`).FindStringSubmatch(src)
	if base == nil {
		t.Fatal("Dockerfile: no ARG BASE_IMAGE=...")
	}
	if !regexp.MustCompile(`^registry\.access\.redhat\.com/ubi9/ubi-minimal:[0-9.]+-[0-9]+@sha256:[0-9a-f]{64}$`).MatchString(base[1]) {
		t.Errorf("BASE_IMAGE %q: want registry.access.redhat.com/ubi9/ubi-minimal:<version>-<release>@sha256:<digest>", base[1])
	}
	froms := regexp.MustCompile(`(?m)^FROM (.*)$`).FindAllStringSubmatch(src, -1)
	if len(froms) == 0 || froms[len(froms)-1][1] != "${BASE_IMAGE}" {
		t.Errorf("Dockerfile: the final stage must be FROM ${BASE_IMAGE}, got %v", froms)
	}
	for _, f := range froms {
		if strings.Contains(f[1], "alpine") {
			t.Errorf("Dockerfile: no stage may be alpine (musl) any more: %s", f[0])
		}
	}
	for _, c := range []struct{ re, what string }{
		{`microdnf install -y --nodocs --setopt=install_weak_deps=0 git-core ca-certificates`, "git and the CA bundle from microdnf, no docs, no weak deps"},
		{`microdnf clean all`, "the package cache is cleaned"},
		{`rm -rf /var/cache/yum /var/cache/dnf /var/lib/dnf`, "nothing of the package manager's state is left"},
		{`(?m)^USER 999:0$`, "non-root: uid 999, group 0"},
		{`sed -i '/\^\[\^:\]\*:\[\^:\]\*:999:/d' /etc/passwd && echo 'argocd:x:999:0:Argo CD plugin:/home/argocd:/sbin/nologin' >> /etc/passwd`, "uid 999 is named argocd, home /home/argocd"},
		{`sed -i 's/\^polkitd:\\\(\[\^:\]\*\\\):999:/argocd:\\1:999:/' /etc/group`, "a gid 999 group named polkitd is renamed argocd"},
		{`org\.opencontainers\.image\.base\.name="\$\{BASE_IMAGE\}"`, "the base is named in the labels"},
		{`com\.redhat\.license_terms="https://www\.redhat\.com/en/about/red-hat-end-user-license-agreements#UBI"`, "the base's licence is named in the labels"},
		{`vendor=""`, "the base's vendor label is not this image's"},
		{`echo "\$\{HELM_SHA\}  /tmp/helm.tgz" \| sha256sum -c -`, "helm is checked against its SHA-256"},
		{`echo "\$\{KUSTOMIZE_SHA\}  /tmp/kustomize.tgz" \| sha256sum -c -`, "kustomize is checked against its SHA-256"},
	} {
		if !regexp.MustCompile(c.re).MatchString(src) {
			t.Errorf("Dockerfile: %s (no match for %s)", c.what, c.re)
		}
	}
}
