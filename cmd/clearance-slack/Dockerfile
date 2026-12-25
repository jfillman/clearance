# syntax=docker/dockerfile:1.7
# Clearance's Slack surface (docs/slack.md): the static `clearance-slack` binary on distroless, nonroot, no shell. A
# different image from Clearance's on purpose: the websocket client and the Slack code are not in the core's image, and
# the service holds no signing key. Build from the repository root:
#   container build -f cmd/clearance-slack/Dockerfile --build-arg VERSION=dev -t clearance-slack:dev .
# Pinned and reproducible like the core's image (the digests are bumped together with it).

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
      -o /out/clearance-slack ./cmd/clearance-slack
# The licence texts of everything linked into the image's programs (tools/licenses); it fails for a module that has none.
COPY LICENSE NOTICE tools/licenses/main.go /licensing/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run /licensing/main.go -out /out/licenses -root /licensing -goos $TARGETOS -goarch $TARGETARCH ./cmd/clearance-slack

FROM ${BASE_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="clearance-slack" \
      org.opencontainers.image.description="Clearance's Slack surface: notifications, and clear and deny for linked people" \
      org.opencontainers.image.source="https://github.com/jfillman/clearance" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/clearance-slack /clearance-slack
COPY --from=build /out/licenses /licenses
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/clearance-slack"]
