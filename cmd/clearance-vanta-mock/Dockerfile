# syntax=docker/dockerfile:1.7
# Clearance's Vanta TEST DOUBLE (docs/grc-push.md, "Testing against the mock"): the static `clearance-vanta-mock` binary on
# distroless, nonroot, no shell. Not Vanta and never a real GRC hub. Build from the repository root:
#   container build -f cmd/clearance-vanta-mock/Dockerfile --build-arg VERSION=dev -t clearance-vanta-mock:dev .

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
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X main.version=${VERSION}" \
      -o /out/clearance-vanta-mock ./cmd/clearance-vanta-mock
# The licence texts of everything linked into the image's programs (tools/licenses); it fails for a module that has none.
COPY LICENSE NOTICE tools/licenses/main.go /licensing/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run /licensing/main.go -out /out/licenses -root /licensing -goos $TARGETOS -goarch $TARGETARCH ./cmd/clearance-vanta-mock

FROM ${BASE_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="clearance-vanta-mock" \
      org.opencontainers.image.description="TEST DOUBLE of the Vanta API for proving clearance-grc, not Vanta (docs/grc-push.md)" \
      org.opencontainers.image.source="https://github.com/jfillman/clearance" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/clearance-vanta-mock /clearance-vanta-mock
COPY --from=build /out/licenses /licenses
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/clearance-vanta-mock"]
