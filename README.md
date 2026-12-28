# sweep

Security assessment pipeline as one static Go binary: nmap port and service
scans plus testssl.sh/sslscan TLS checks, collected into per-run JSON
findings. Made for auditors who need a repeatable, scriptable scan of one
or more targets; every run writes its own engagement directory.

![sweep demo](assets/demo.gif)

## Install

Only Docker and make are needed on the build host — the Go toolchain runs
inside the build container:

```sh
git clone <repo-url> sweep && cd sweep
make                # binary lands in ./bin/sweep
```

The binary is static (`CGO_ENABLED=0`), so copy it to any Linux box that has
the scan tools installed (`nmap`, `testssl.sh`, `sslscan` — `sweep doctor`
reports what is missing). Cross-compile with
`make build PLATFORM="--platform=linux/arm64"`.

## Usage

Interactive flow (needs a terminal; asks for customer, domain(s), target
addresses, stages, then scans):

```sh
sudo ./bin/sweep --customer acme --domain "app.acme.com, api.acme.com"
```

Non-interactive, from a saved engagement (root is needed for `-sS`/`-sU`;
without it the run degrades and says so):

```sh
sudo ./bin/sweep scan --config ~/Desktop/audit/acme-YYMMDD-HHMMSS/engagement.json
./bin/sweep report --run ~/Desktop/audit/acme-YYMMDD-HHMMSS/runs/<id>
```

`./bin/sweep help` lists all commands (`doctor`, `policy`, `report`,
`scan`, `version`). Each run writes `<engagement>/runs/<id>/` with the raw
tool output, `findings.jsonl` and the aggregate `findings.json`.

## Documentation

- [docs/build.md](docs/build.md) — build details, restricted networks, make targets
- [docs/pipeline.md](docs/pipeline.md) — stages, engagement/run layout, findings format, host requirements
- [docs/policy.md](docs/policy.md) — findings policy: `policy.yaml`, `--policy`, `sweep policy`, benchmark mapping

## License

No LICENSE file — private tool, all rights reserved.
