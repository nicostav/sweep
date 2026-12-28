# sweep — project instructions

Security assessment pipeline as a static Go binary: nmap + testssl.sh /
sslscan orchestrated into per-run JSON findings.

## Build & tooling

- **Docker-only builds**: `make` compiles inside `golang:1.27-alpine` and
  exports the binary to `./bin/sweep`. The host needs only Docker + make.
- In docker-in-docker environments without bridge/veth support, `make build`
  auto-detects it and uses the host-network builder `sweep-hostnet`.
- After dependency changes run `make tidy` and commit `go.mod`/`go.sum`
  together. Only pin module versions that exist on the proxy
  (`huh v0.6.2` does not exist; v0.6.0 does).
- `make vet` and `make fmt` run in throwaway Go containers — keep the tree
  gofmt-clean and vet-clean.
- Cross-compile: `make build PLATFORM="--platform=linux/arm64"`.

## Layout

- `cmd/sweep/` — commands: interactive flow (default), `scan`, `doctor`, `report`
- `internal/` — `config` (engagement.json, netip-validated), `scan` (stage
  pipeline), `nmap` / `testssl` / `sslscan` (tool wrappers + parsers),
  `finding` (store), `report`, `execx`, `strutil`
- One engagement = one directory containing `engagement.json` and `runs/`;
  the tool never writes outside it. Config holds `targets: [{domain, ipv4,
  ipv6}]` (multi-domain: the domain field takes a comma-separated list);
  legacy `domain`/`ipv4`/`ipv6` fields are migrated into `targets` on load.
  Each unique target address is scanned as its own nmap family; targets
  sharing an IP are deduped for port scans, and the ssl stage runs once per
  DNS name on that IP (certs/SNI differ per name). nmap gets only the IP
  (`-n`); the domain goes to testssl/sslscan as host.
- Under sudo: engagement root uses `$SUDO_USER`'s home (not /root), and
  `chownToSudoUser` (cmd/sweep/rootcheck.go) hands the engagement dir back
  to the invoking user when the run ends.

## Conventions

- Conventional commits (`feat(scope): ...`), signed; never push, pull or open
  PRs from here.
- CI/release run on GitHub Actions (`.github/workflows/`). Every user-visible
  change gets a `CHANGELOG.md` entry under `## [Unreleased]`; a `vX.Y.Z` tag
  publishes a release whose notes are the matching changelog section
  (`scripts/changelog-section.sh`). Details in `docs/build.md`.
- Never commit `./bin`, `runs/`, `engagement.json` or `*.zip` (see `.gitignore`).
- Stages exchange parsed structs (nmap XML, testssl JSON), never scraped
  human-readable tool output.
- Findings policy: root `policy.yaml` is the single source of truth —
  `make build` (target `sync-policy`) copies it over
  `internal/finding/policy.default.yaml` for go:embed, so never edit the
  internal copy by hand. Each rule = one test case with `benchmark`
  (ASVS 5.0 V11/V12, BSI TR-02102-2, PCI DSS v4.0, OWASP Top 10 2021, CIS
  v8.1 — copied onto findings) and `verify` (which tool check proves it).
  At runtime `./policy.yaml` is auto-picked-up, `--policy <path>`
  overrides, `sweep policy [--validate|--init|--file]` inspects it.
  Applied centrally in the finding store.
- Interactive flow needs a TTY; automation uses
  `sweep scan --config <dir>/engagement.json --stages syn,deep,ssl`.
- Stage deps: `deep` consumes `syn`, `ssl` consumes `deep` (selecting `ssl`
  implies `syn,deep`); `udp` requires root.
