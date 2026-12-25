# syntax=docker/dockerfile:1.7
# The AWS collector (providers/observe-aws): one static binary on distroless static, nonroot (uid 65532), no
# shell. Build from the repository root:
#
#   docker buildx build -f providers/observe-aws/Dockerfile --platform linux/amd64,linux/arm64 \
#     --build-arg VERSION=v0.33.0 -t ghcr.io/jfillman/clearance-observe-aws:v0.33.0 .
#
# Same bases and flags as the repository Dockerfile (pinned by digest, reproducible: -trimpath, no VCS stamp, an empty
# build id); bump the digests together with it.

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
COPY client/ client/
COPY internal/ internal/
COPY providers/ providers/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid= -X main.version=${VERSION#v}" -o /out/observe-aws ./providers/observe-aws/cmd/observe-aws
# The licence texts of everything linked into the image's programs (tools/licenses); it fails for a module that has none.
COPY LICENSE NOTICE tools/licenses/main.go /licensing/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run /licensing/main.go -out /out/licenses -root /licensing -goos $TARGETOS -goarch $TARGETARCH ./providers/observe-aws/cmd/observe-aws

FROM ${BASE_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="clearance-observe-aws" \
      org.opencontainers.image.description="Clearance's AWS collector: CloudTrail and Config observations, trail validation, health" \
      org.opencontainers.image.source="https://github.com/jfillman/clearance" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/observe-aws /observe-aws
COPY --from=build /out/licenses /licenses
USER 65532:65532
ENTRYPOINT ["/observe-aws"]
