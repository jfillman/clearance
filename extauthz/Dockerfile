# syntax=docker/dockerfile:1.7
# Clearance's Envoy ext_authz adapter (docs/core.md, "The ext_authz adapter"): the static `clearance-extauthz` binary on
# distroless, nonroot, no shell. A different image from Clearance's on purpose, built from its own Go module (extauthz/go.mod)
# so the core's module and image take no Envoy API or gRPC dependency (ADR 0009 decision 2). The module needs nothing else of
# this repository. Build from the repository root:
#   container build -f extauthz/Dockerfile --build-arg VERSION=dev -t clearance-extauthz:dev .
# Pinned and reproducible like the core's image (the digests are bumped together with it).

ARG GO_IMAGE=golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
ARG BASE_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
WORKDIR /src
COPY extauthz/go.mod extauthz/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY extauthz/*.go ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X main.version=${VERSION}" \
      -o /out/clearance-extauthz .
# The licence texts of everything linked into the image's programs (tools/licenses); it fails for a module that has none.
COPY LICENSE NOTICE tools/licenses/main.go /licensing/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run /licensing/main.go -out /out/licenses -root /licensing -goos $TARGETOS -goarch $TARGETARCH .

FROM ${BASE_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="clearance-extauthz" \
      org.opencontainers.image.description="Clearance's Envoy ext_authz adapter: maps a CheckRequest to the core's foreign profile, denies on any error" \
      org.opencontainers.image.source="https://github.com/jfillman/clearance" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/clearance-extauthz /clearance-extauthz
COPY --from=build /out/licenses /licenses
USER 65532:65532
EXPOSE 9191
ENTRYPOINT ["/clearance-extauthz"]
