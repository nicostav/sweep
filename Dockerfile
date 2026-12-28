# syntax=docker/dockerfile:1

# Build stage: compiles the sweep binary inside the container. The host
# needs nothing except Docker - no Go toolchain.
FROM golang:1.27-alpine AS build

# Optional module-fetching overrides for restricted networks, e.g.:
#   docker buildx build --build-arg GOPROXY=https://goproxy.internal --build-arg GOSUMDB=off .
ARG GOPROXY=
ARG GOSUMDB=
ENV GOPROXY=${GOPROXY}
ENV GOSUMDB=${GOSUMDB}

# git + ca-certificates enable the direct VCS fallback when the module
# proxy is unreachable (the alpine Go image ships neither).
RUN apk add --no-cache git ca-certificates

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

# The project uses charmbracelet/huh for the TUI. If a committed go.sum is
# present in the context it is used directly; otherwise ("first build", or
# after dependency changes) go mod tidy hashes the modules during the build.
# The GOMODCACHE cache mount persists downloads across builds.
COPY . .

RUN --mount=type=cache,target=/go/pkg/mod go mod tidy

RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/sweep ./cmd/sweep

# Export stage: `docker buildx build --output type=local,dest=bin .`
# copies the binary from this stage onto the host filesystem.
FROM scratch AS export
COPY --from=build /out/sweep /sweep
