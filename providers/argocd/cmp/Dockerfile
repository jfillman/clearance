# syntax=docker/dockerfile:1.7
# The Clearance Argo CD plugin sidecar for argocd-apps' repo-server (G-ARGO-4): the static `clearance-cmp` binary,
# plugin.yaml, and the tools a render needs (git, helm, kustomize), nothing else. Run it as an Argo CD CMP sidecar
# (command /var/run/argocd/argocd-cmp-server, copied in by repo-server's copyutil init container). It runs as uid 999
# by default and as any uid in group 0 where the platform assigns one (OpenShift's restricted-v2 SCC): everything the image
# owns that the sidecar reads or writes is group 0 with group permissions equal to the owner's.
# Build from the repository root:
#   container build -f providers/argocd/cmp/Dockerfile --build-arg VERSION=dev -t clearance-cmp:dev .
#
# helm and kustomize are verified against the checksums below (published with the releases) for the target arch.
# The sidecar mounts the clearance token (a projected service-account token, audience clearance) and nothing else
# that is secret: no repository credentials; the gitops repository is Argo CD's to fetch.

ARG GO_IMAGE=golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
ARG TOOLS_IMAGE=alpine:3.22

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

FROM ${TOOLS_IMAGE} AS tools
ARG TARGETARCH
# The tool versions are Argo CD's own (hack/tool-versions.sh of the Argo CD release the repo-server runs: v3.5.0 ships
# Helm 4.2.1 and kustomize 5.8.1). The generic renderer (docs/gate.md, "Rendering any source") promises the objects
# Argo CD renders, and a different Helm renders different objects (null values in a values file, for one): move
# these with Argo CD, and re-run the parity suite when they move.
ARG HELM_VERSION=v4.2.1
ARG KUSTOMIZE_VERSION=v5.8.1
RUN apk add --no-cache curl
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
    tar -xzf /tmp/kustomize.tgz -C /usr/local/bin kustomize

FROM ${TOOLS_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="clearance-cmp" \
      org.opencontainers.image.description="Clearance's Argo CD plugin: renders, hashes and registers a change before Argo CD applies it" \
      org.opencontainers.image.source="https://github.com/jfillman/clearance" \
      org.opencontainers.image.licenses="NOASSERTION" \
      org.opencontainers.image.version="${VERSION}"
RUN apk add --no-cache git ca-certificates && mkdir -p /home/argocd/cmp-server/config /home/argocd/cmp-server/config-canary /home/argocd/cmp-server/plugins && chown -R 999:0 /home/argocd && chmod -R g=u /home/argocd
COPY --from=tools /usr/local/bin/helm /usr/local/bin/kustomize /usr/local/bin/
COPY --from=build /out/clearance-cmp /usr/local/bin/clearance-cmp
COPY providers/argocd/cmp/plugin.yaml /home/argocd/cmp-server/config/plugin.yaml
# The same plugin as `clearance-canary`, for a second sidecar that starts with --config-dir-path (docs/gate.md,
# "Rolling out a plugin release"). Unused unless a sidecar points at it.
COPY providers/argocd/cmp/plugin-canary.yaml /home/argocd/cmp-server/config-canary/plugin.yaml
ENV HOME=/home/argocd
USER 999:0
