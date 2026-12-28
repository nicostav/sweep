# Build

`sweep` builds Docker-only: the Go toolchain lives in the build container,
the host needs nothing but Docker and make.

```sh
make            # compiles inside golang:1.23-alpine, exports ./bin/sweep
```

`make build` compiles in the container and copies the binary out via
`docker buildx build --output type=local,dest=bin`. Without buildx it falls
back to plain `docker build` plus a bind-mounted copy. Cross-compile:
`make build PLATFORM="--platform=linux/arm64"`.

Other targets (`make help` lists all):

```sh
make tidy                   # regenerate go.mod/go.sum (commit them for offline builds)
make vet                    # go vet ./... in a throwaway golang container
make fmt                    # gofmt sources in a throwaway golang container
make run CMD="doctor --help" # build, then run the binary
make clean                  # remove ./bin
```

`vet` and `fmt` run the Go toolchain from the `golang:1.23-alpine` image, so
even linting needs no Go installation on the host. The only dependency is
`charmbracelet/huh` (TUI) plus its transitive tree, pinned in
`go.mod`/`go.sum`.

## Restricted networks

The first build fetches modules. If proxy.golang.org is unreachable, the
build falls back to cloning modules from GitHub directly (the build image
installs `git` + `ca-certificates` for this). If egress is only allowed
through an internal Go module proxy:

```sh
make build BUILD_ARGS='--build-arg GOPROXY=https://goproxy.internal --build-arg GOSUMDB=off'
```

Once the build has succeeded once, the committed `go.sum` covers the module
hashes; later builds use the module cache without re-fetching.

In environments where the default builder cannot create build containers
with network access (docker-in-docker without NET_ADMIN: bridge veth
creation fails with "operation not supported"), `make build` automatically
uses a host-network buildx builder (`sweep-hostnet`, created on first use
via `--driver-opt network=host`).

## Deploying the binary

The binary is static (`CGO_ENABLED=0`), so you can scp `./bin/sweep` to any
Linux box that has the scan tools installed.

## CI and releases

GitHub Actions (`.github/workflows/`):

- `ci.yml` — on pushes to `main`, pull requests, manual dispatch and as a
  reusable workflow. Three parallel jobs: `lint` (embedded policy in sync
  with `policy.yaml`, gofmt, `go vet`), `test` (`go test`, `go build`) and
  `security` (`govulncheck` on the newest stable Go). A weekly schedule
  (Mondays 06:00 UTC) runs only `security`.
- `release.yml` — on a pushed tag `vX.Y.Z`: calls `ci.yml`, then builds
  linux/amd64 and linux/arm64 binaries with the version stamped in, writes
  `SHA256SUMS` and creates a GitHub release. Tags containing `-` (e.g.
  `v0.3.0-rc1`) are pre-releases. A failing check, including a new
  vulnerability advisory, blocks the release.
- `dependabot.yml` — weekly updates for Go modules and Actions versions.

Release notes come from `CHANGELOG.md`. To release:

1. Rename `## [Unreleased]` content into `## [X.Y.Z] - YYYY-MM-DD` and leave a
   fresh empty `## [Unreleased]` above it.
2. Commit, then tag `vX.Y.Z` and push the tag.

The release fails if `CHANGELOG.md` has no non-empty section for the tag
(`scripts/changelog-section.sh X.Y.Z` prints what would be published).

## Module path

`go.mod` declares `module sweep` — if you put this in a Git repository,
rename the module path to your repo URL.
