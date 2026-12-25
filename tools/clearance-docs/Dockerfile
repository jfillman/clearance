# syntax=docker/dockerfile:1.7
# Clearance's docs MCP server (DOC-11, ADR 0014): the static `clearance-docs` binary on distroless, nonroot, no shell,
# with the docs of this release embedded. A separate image and Go module on purpose: the MCP SDK is not in the core's
# image or module. Build from the repository root:
#   container build -f tools/clearance-docs/Dockerfile --build-arg VERSION=dev -t clearance-docs:dev .
# BuildKit reads Dockerfile.dockerignore beside this file in place of the root .dockerignore, which drops docs/; with
# podman or buildah pass it yourself: --ignorefile tools/clearance-docs/Dockerfile.dockerignore.
# It speaks MCP on stdio: `docker run -i --rm ghcr.io/jfillman/clearance-docs:vX.Y.Z mcp`.

ARG GO_IMAGE=golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
ARG BASE_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
WORKDIR /src/tools/clearance-docs
COPY tools/clearance-docs/go.mod tools/clearance-docs/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY tools/clearance-docs/ ./
# The docs the server serves: the pages, the error codes, the schemas and VERSION.
COPY docs/ /src/docs/
COPY schemas/ /src/schemas/
COPY VERSION /src/VERSION
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run ./gen && CLEARANCE_REQUIRE_DOCS_CORPUS=1 go test -count=1 -run TestEmbeddedCorpus ./internal/docsmcp
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid= -X main.version=${VERSION}" -o /out/clearance-docs .
# The licence texts of everything linked into the image's programs (tools/licenses); it fails for a module that has none.
COPY LICENSE NOTICE tools/licenses/main.go /licensing/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run /licensing/main.go -out /out/licenses -root /licensing -goos $TARGETOS -goarch $TARGETARCH .

FROM ${BASE_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="clearance-docs" \
      org.opencontainers.image.description="Clearance's docs as an MCP server on stdio (experimental)" \
      org.opencontainers.image.source="https://github.com/jfillman/clearance" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/clearance-docs /clearance-docs
COPY --from=build /out/licenses /licenses
USER 65532:65532
ENTRYPOINT ["/clearance-docs"]
CMD ["mcp"]
