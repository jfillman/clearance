# syntax=docker/dockerfile:1.7
# The Clearance Argo CD plugin sidecar for argocd-apps' repo-server (G-ARGO-4): the static `clearance-cmp` binary,
# plugin.yaml, and the tools a render needs (git, helm, kustomize), nothing else. Run it as an Argo CD CMP sidecar
# (command /var/run/argocd/argocd-cmp-server, copied in by repo-server's copyutil init container).
# The final stage is glibc (Red Hat UBI 9 minimal, CF-30): that argocd-cmp-server is whatever the repo-server image
# ships, static in upstream Argo CD and linked against glibc in OpenShift GitOps, and a glibc base runs both. The base
# is freely redistributable under the UBI licence (NOTICE). It runs as uid 999
# by default and as any uid in group 0 where the platform assigns one (OpenShift's restricted-v2 SCC): everything the image
# owns that the sidecar reads or writes is group 0 with group permissions equal to the owner's.
# Build from the repository root:
#   container build -f providers/argocd/cmp/Dockerfile --build-arg VERSION=dev -t clearance-cmp:dev .
#
# helm and kustomize are verified against the checksums below (published with the releases) for the target arch.
# The sidecar mounts the clearance token (a projected service-account token, audience clearance) and nothing else
# that is secret: no repository credentials; the gitops repository is Argo CD's to fetch.

ARG GO_IMAGE=golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
# Red Hat UBI 9 minimal 9.9-1796881798, the multi-platform index (amd64, arm64, ppc64le, s390x), pinned by digest.
ARG BASE_IMAGE=registry.access.redhat.com/ubi9/ubi-minimal:9.9-1796881798@sha256:969c614c9128a36df6652a1b2a4e8cd20f3bb8ee0e95b4a2942389d374e82d74

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY client/ client/
COPY internal/ internal/
COPY schemas/ schemas/
COPY providers/ providers/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X main.pluginVersion=${VERSION}" \
      -o /out/clearance-cmp ./providers/argocd/cmp
# The licence texts of everything linked into the image's programs (tools/licenses); it fails for a module that has none.
COPY LICENSE NOTICE tools/licenses/main.go /licensing/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run /licensing/main.go -out /out/licenses -root /licensing -goos $TARGETOS -goarch $TARGETARCH ./providers/argocd/cmp

# Downloads only (nothing here runs a target binary), so it runs on the build platform, from the pinned Go image.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS tools
ARG TARGETARCH
# The tool versions are Argo CD's own (hack/tool-versions.sh of the Argo CD release the repo-server runs: v3.5.0 ships
# Helm 4.2.1 and kustomize 5.8.1). The generic renderer (docs/gate.md, "Rendering any source") promises the objects
# Argo CD renders, and a different Helm renders different objects (null values in a values file, for one): move
# these with Argo CD, and re-run the parity suite when they move.
ARG HELM_VERSION=v4.2.1
ARG KUSTOMIZE_VERSION=v5.8.1
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) HELM_SHA=479dca836e5b45e8bd222400c5591b0e3a647378f03ff96597180db97c17fdae; KUSTOMIZE_SHA=029a7f0f4e1932c52a0476cf02a0fd855c0bb85694b82c338fc648dcb53a819d;; \
      arm64) HELM_SHA=596b9a73d366c1e72ce67d595c22805480e30914593aafbc9f547694e72814db; KUSTOMIZE_SHA=0953ea3e476f66d6ddfcd911d750f5167b9365aa9491b2326398e289fef2c142;; \
      *) echo "unsupported arch ${TARGETARCH}"; exit 1;; \
    esac; \
    curl -fsSL --retry 5 --retry-all-errors -o /tmp/helm.tgz "https://get.helm.sh/helm-${HELM_VERSION}-linux-${TARGETARCH}.tar.gz"; \
    echo "${HELM_SHA}  /tmp/helm.tgz" | sha256sum -c -; \
    tar -xzf /tmp/helm.tgz -C /tmp "linux-${TARGETARCH}/helm"; mv "/tmp/linux-${TARGETARCH}/helm" /usr/local/bin/helm; \
    curl -fsSL --retry 5 --retry-all-errors -o /tmp/kustomize.tgz "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2F${KUSTOMIZE_VERSION}/kustomize_${KUSTOMIZE_VERSION}_linux_${TARGETARCH}.tar.gz"; \
    echo "${KUSTOMIZE_SHA}  /tmp/kustomize.tgz" | sha256sum -c -; \
    tar -xzf /tmp/kustomize.tgz -C /usr/local/bin kustomize; \
    chmod 0755 /usr/local/bin/helm /usr/local/bin/kustomize

# The licence texts of helm and kustomize and of every module they were built from: each module is downloaded and compared
# with the checksum in the program. The sums below are of the modules the programs name without one: helm's own, and
# kustomize's own and the three it is built with from one source tree (its go.mod names their versions). Move them with the versions.
FROM --platform=$BUILDPLATFORM tools AS tool-licenses
COPY tools/licenses/main.go /licensing/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run /licensing/main.go programs -out /out/licenses \
      /usr/local/bin/helm=helm.sh/helm/v4@${HELM_VERSION}=h1:esMHK7az2udPJvsRLA1EsxB7lJwqXcsb3biYnlFIjrg= \
      /usr/local/bin/kustomize=sigs.k8s.io/kustomize/kustomize/v5@${KUSTOMIZE_VERSION}=h1:Pgsg5psubpVEy7Nf6S89PARg5VmmWUC1l9dC6Dl4PG0=,sigs.k8s.io/kustomize/api@v0.21.1=h1:lzqbzvz2CSvsjIUZUBNFKtIMsEw7hVLJp0JeSIVmuJs=,sigs.k8s.io/kustomize/cmd/config@v0.21.1=h1:/gxf3J1rQD9nfuL8fHlrTLeUL+JHWbK44eOnXJDYx0M=,sigs.k8s.io/kustomize/kyaml@v0.21.1=h1:IVlbmhC076nf6foyL6Taw4BkrLuEsXUXNpsE+ScX7fI=

FROM ${BASE_IMAGE}
ARG VERSION=dev
ARG BASE_IMAGE
# The base's own labels describe the base: the ones that would name Red Hat as this image's vendor or product are
# replaced; com.redhat.license_terms (the UBI licence) stays and is restated, with the base's name and digest.
LABEL org.opencontainers.image.title="clearance-cmp" \
      org.opencontainers.image.description="Clearance's Argo CD plugin: renders, hashes and registers a change before Argo CD applies it" \
      org.opencontainers.image.source="https://github.com/jfillman/clearance" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.vendor="" \
      org.opencontainers.image.revision="" \
      org.opencontainers.image.created="" \
      org.opencontainers.image.base.name="${BASE_IMAGE}" \
      com.redhat.license_terms="https://www.redhat.com/en/about/red-hat-end-user-license-agreements#UBI" \
      name="clearance-cmp" \
      summary="Clearance's Argo CD plugin, on Red Hat Universal Base Image 9 minimal" \
      description="Clearance's Argo CD plugin, on Red Hat Universal Base Image 9 minimal (UBI licence: com.redhat.license_terms)" \
      io.k8s.display-name="clearance-cmp" \
      io.k8s.description="Clearance's Argo CD plugin: renders, hashes and registers a change before Argo CD applies it" \
      vendor="" maintainer="" url="" version="${VERSION}" release="" build-date="" vcs-ref="" vcs-type="" cpe="" \
      com.redhat.component="" io.openshift.tags=""
# git-core is the git command without the perl and email extras of the `git` package; nothing is left in the package
# cache. The plugin's home is group 0 with the owner's permissions (any uid in group 0 may run it).
# uid 999 is named argocd, as in upstream Argo CD, with the HOME the image sets: the base has no entry for it, and a
# runtime that fills a missing one in from its host can name it after a host account (polkitd, for one). No useradd in
# ubi-minimal: any uid 999 line is replaced with sed, and a gid 999 group named polkitd, if present, is renamed.
RUN microdnf install -y --nodocs --setopt=install_weak_deps=0 git-core ca-certificates && microdnf clean all && \
    rm -rf /var/cache/yum /var/cache/dnf /var/lib/dnf /var/log/dnf* && \
    sed -i '/^[^:]*:[^:]*:999:/d' /etc/passwd && echo 'argocd:x:999:0:Argo CD plugin:/home/argocd:/sbin/nologin' >> /etc/passwd && \
    sed -i 's/^polkitd:\([^:]*\):999:/argocd:\1:999:/' /etc/group && \
    mkdir -p /home/argocd/cmp-server/config /home/argocd/cmp-server/config-canary /home/argocd/cmp-server/plugins && chown -R 999:0 /home/argocd && chmod -R g=u /home/argocd
COPY --from=tools /usr/local/bin/helm /usr/local/bin/kustomize /usr/local/bin/
COPY --from=build /out/clearance-cmp /usr/local/bin/clearance-cmp
COPY --from=build /out/licenses /licenses
COPY --from=tool-licenses /out/licenses /licenses
COPY providers/argocd/cmp/plugin.yaml /home/argocd/cmp-server/config/plugin.yaml
# The same plugin as `clearance-canary`, for a second sidecar that starts with --config-dir-path (docs/gate.md,
# "Rolling out a plugin release"). Unused unless a sidecar points at it.
COPY providers/argocd/cmp/plugin-canary.yaml /home/argocd/cmp-server/config-canary/plugin.yaml
ENV HOME=/home/argocd
USER 999:0
