# syntax=docker/dockerfile:1.7
# Clearance's image: the one static `clearance` binary on distroless static, nonroot (uid 65532), no shell.
# Both bases are pinned by digest; bump them together with a PR (the digest of the multi-arch index, not one arch).
#
#   docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=v0.27.0 -t ghcr.io/jfillman/clearance:v0.27.0 .
#   container build --build-arg VERSION=dev -t clearance:dev .        # Apple's container CLI, local checks
#
# Reproducible: -trimpath, no VCS stamp, an empty build id, and no clock in the binary; the release workflow sets
# SOURCE_DATE_EPOCH (the tagged commit's time) and rewrites layer timestamps to it.
#
# The `installtest` target is the chart's install-test client (tools/installtest), not a release artifact.

ARG GO_IMAGE=golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
ARG BASE_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY pkg/ pkg/
COPY client/ client/
COPY schemas/ schemas/
# The gate SDK, which `clearance gate` builds on (SDK-8).
COPY sdk/gate/ sdk/gate/
# The gate's CRD and admission policy as data (`clearance product-domain`, N-7).
COPY providers/argocd/crd/crd.go providers/argocd/crd/clearancegrant-crd.yaml providers/argocd/crd/admission.yaml providers/argocd/crd/
COPY tools/installtest/ tools/installtest/
COPY tools/webui/ tools/webui/
COPY web-ui.lock ./
# The pinned clearance-ui bundle replaces the placeholder `clearance web` would embed: downloaded over https, refused
# unless its sha256 is the pin in web-ui.lock, then proven to be the UI and not the placeholder.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run ./tools/webui && CLEARANCE_REQUIRE_UI_BUNDLE=1 go test -count=1 -run TestReleaseBundleIsTheUI ./internal/web
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid= -X main.version=${VERSION}" -o /out/clearance ./cmd/clearance && \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid=" -o /out/installtest ./tools/installtest
# The licence texts of everything linked into the image's programs (tools/licenses); it fails for a module that has none.
COPY LICENSE NOTICE tools/licenses/main.go /licensing/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run /licensing/main.go -out /out/licenses -root /licensing -goos $TARGETOS -goarch $TARGETARCH ./cmd/clearance

FROM ${BASE_IMAGE} AS installtest
COPY --from=build /out/installtest /installtest
USER 65532:65532
ENTRYPOINT ["/installtest"]

FROM ${BASE_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="clearance" \
      org.opencontainers.image.description="Clearance: change assurance in the path of every change (core, api, CLI)" \
      org.opencontainers.image.source="https://github.com/jfillman/clearance" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/clearance /clearance
COPY --from=build /out/licenses /licenses
# The texts of the web UI's own libraries, from the pinned clearance-ui release (web-ui.lock).
COPY --from=build /src/internal/web/static/THIRD-PARTY-LICENSES.txt /licenses/web-ui/THIRD-PARTY-LICENSES.txt
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/clearance"]
CMD ["core"]
