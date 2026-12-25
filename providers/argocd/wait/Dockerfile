# syntax=docker/dockerfile:1.7
# The PreSync wait Job's image (G-ARGO-5): the static `clearance-wait` binary on distroless, nonroot, no shell.
# Build from the repository root:
#   container build -f providers/argocd/wait/Dockerfile --build-arg VERSION=dev -t clearance-wait:dev .

ARG GO_IMAGE=golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
ARG BASE_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS=linux
ARG TARGETARCH
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY client/ client/
COPY internal/ internal/
COPY schemas/ schemas/
COPY providers/ providers/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" \
      -o /out/clearance-wait ./providers/argocd/wait
# The licence texts of everything linked into the image's programs (tools/licenses); it fails for a module that has none.
COPY LICENSE NOTICE tools/licenses/main.go /licensing/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run /licensing/main.go -out /out/licenses -root /licensing -goos $TARGETOS -goarch $TARGETARCH ./providers/argocd/wait

FROM ${BASE_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="clearance-wait" \
      org.opencontainers.image.description="Clearance's Argo CD PreSync wait: holds a sync until its change is cleared" \
      org.opencontainers.image.source="https://github.com/jfillman/clearance" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/clearance-wait /clearance-wait
COPY --from=build /out/licenses /licenses
USER 65532:65532
ENTRYPOINT ["/clearance-wait"]
