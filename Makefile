# sweep - Docker-only build orchestration.
#
# The Go toolchain lives in the build container; the host needs nothing but
# Docker and make. Cross-compile with:
#
#     make build PLATFORM="--platform=linux/arm64"

BINARY   := bin/sweep
IMAGE    := sweep-build:local
GO_IMG   := golang:1.23-alpine
PLATFORM ?=
# Extra docker build args, e.g. for restricted networks:
#   make build BUILD_ARGS='--build-arg GOPROXY=https://goproxy.internal --build-arg GOSUMDB=off'
BUILD_ARGS ?=
# Builder used when the default one cannot create build containers with
# network access (docker-in-docker without NET_ADMIN: bridge veth creation
# fails with "operation not supported"). Created on first use.
HOSTNET_BUILDER := sweep-hostnet
# The root policy.yaml is the single source of truth for the findings
# policy; sync-policy copies it over the file that go:embed compiles in.
POLICY_SRC   := policy.yaml
POLICY_EMBED := internal/finding/policy.default.yaml

.DEFAULT_GOAL := build
.PHONY: build build-hostnet sync-policy fallback tidy vet fmt run version clean help

## sync-policy: embed the root policy.yaml into the binary (run before build)
sync-policy:
	@cp $(POLICY_SRC) $(POLICY_EMBED)

## build: compile the binary inside Docker, export it to ./bin/sweep
build: sync-policy
	@mkdir -p bin
	@if ! docker buildx version >/dev/null 2>&1; then \
		echo "[+] docker buildx not available, using docker build + cp"; \
		$(MAKE) --no-print-directory fallback; \
	elif docker run --rm --network bridge $(GO_IMG) true >/dev/null 2>&1; then \
		echo "[+] docker buildx: exporting binary to bin/"; \
		docker buildx build $(PLATFORM) $(BUILD_ARGS) --target export --output type=local,dest=bin . || \
			$(MAKE) --no-print-directory build-hostnet; \
	else \
		echo "[+] bridge networking unavailable here, using host-network builder '$(HOSTNET_BUILDER)'"; \
		$(MAKE) --no-print-directory build-hostnet; \
	fi

## build-hostnet: build via a buildx builder on host networking (for
## docker-in-docker environments where bridge veth creation is not allowed)
build-hostnet:
	@docker buildx inspect $(HOSTNET_BUILDER) >/dev/null 2>&1 || \
		docker buildx create --name $(HOSTNET_BUILDER) --driver docker-container \
			--driver-opt network=host --bootstrap
	docker buildx build --builder $(HOSTNET_BUILDER) $(PLATFORM) $(BUILD_ARGS) \
		--target export --output type=local,dest=bin .

## fallback: plain docker build plus bind-mounted copy (engines without buildx)
fallback: sync-policy
	@mkdir -p bin
	docker build $(BUILD_ARGS) --target build -t $(IMAGE) .
	docker run --rm -v "$(CURDIR)/bin:/hostout" $(IMAGE) cp /out/sweep /hostout/sweep

## tidy: regenerate go.mod/go.sum in a throwaway Go container (commit them afterwards)
tidy:
	docker run --rm -v "$(CURDIR):/src" -w /src $(GO_IMG) \
		sh -c "apk add --no-cache git ca-certificates >/dev/null && go mod tidy"

## vet: run go vet in a throwaway Go container (no toolchain needed on the host)
vet:
	docker run --rm -v "$(CURDIR):/src" -w /src $(GO_IMG) \
		sh -c "apk add --no-cache git ca-certificates >/dev/null && go mod tidy && go vet ./..."

## fmt: gofmt all sources in a throwaway Go container
fmt:
	docker run --rm -v "$(CURDIR):/src" -w /src $(GO_IMG) gofmt -w cmd internal

## run CMD="...": build, then run the binary with the given arguments
run: build
	$(BINARY) $(CMD)

## version: build, then print the binary version
version: build
	$(BINARY) version

## clean: remove exported binaries
clean:
	rm -rf bin

help:
	@grep -E '^## ' Makefile | sed 's/^## //'
