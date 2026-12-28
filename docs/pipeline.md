# Pipeline, layout and findings

## Commands

```
sweep              Interactive flow: engagement -> preflight -> scan (default)
sweep scan         Non-interactive scan from a saved engagement file
sweep doctor       Check tools and run the network preflight
sweep policy       Show/validate the findings policy
sweep report       Re-render stored findings (console + JSON)
sweep version      Print the version
```

## Interactive flow

The default command (no arguments) is one flow, no separate init step: a huh
form collects customer, domain(s), port, network label, interface, stages
and rate limits across two pages (general questions first, scan settings
second). The domain field accepts a **comma-separated list** for
multi-target engagements. Interfaces and DNS candidates are selections, not
free text (interfaces are enumerated with their addresses; multiple A/AAAA
records appear as pick lists). After the form, each domain is resolved, a
second form handles target selection per domain (IPv4 pick list, optional
IPv6), the preflight runs, and the scan starts immediately. Ctrl+C aborts
cleanly at any form.

Several domains resolving to the same IP are allowed: the IP is port-scanned
once, and the TLS stage (testssl/sslscan) runs once per DNS name, since
certificates/SNI differ per name. nmap always gets the IP (`-n`); the DNS
name is only passed to the ssl tools.

Flag values prefill the forms, so a recurring setup can be scripted from
shell history:

```sh
./bin/sweep --customer acme --domain app.acme.com --stages syn,deep
./bin/sweep --customer acme --domain "app.acme.com, api.acme.com" --stages ssl
```

## Root / sudo

At startup the tool checks for root. Without sudo not all tests can run
(`syn` falls back from `-sS` to a connect scan `-sT`, `udp` is skipped): the
interactive flow shows a warning where you can either continue in degraded
mode or relaunch with `sudo`; `sweep scan` prints the same warning to stderr
and continues.

When running under `sudo`, engagements still land in **your** audit folder
(`$SUDO_USER`'s `~/Desktop/audit`, not `/root/...`), and everything the run
writes is chowned back to you at the end, so the files stay usable.

For non-interactive environments (no TTY), the interactive flow refuses to
start and points to `sweep scan`.

## Stages

| Stage | What runs | Notes |
|-------|-----------|-------|
| `syn`  | `nmap -sS -p- --open` per address family | falls back to `-sT` without root |
| `deep` | `nmap -sV -A -p <open ports>` | consumes syn's parsed XML, not file scraping |
| `udp`  | `nmap -sU --top-ports 1000 --open` | skipped with a note when not root |
| `ssl`  | `testssl.sh` + `sslscan` on every SSL/HTTPS candidate port | up to 4 ports parallel, missing tools degrade instead of failing |
| `web`  | `nikto` on every HTTP(S) port found by deep, once per DNS name | opt-in: not in the default selection; 2 jobs parallel; findings are `low` (`nikto-<id>`), re-rate via policy |

Selection: `--stages syn,deep,udp,ssl` is the default; `web` must be added
explicitly (`--stages syn,deep,web`, or ticked in the interactive form).
`ssl` and `web` imply `syn,deep` because they consume deep's results.

## Engagement and run layout

One engagement is one directory; nothing is written outside it (the old
`/etc/...` state files are gone). Every run gets its own new timestamped
folder — re-running never overwrites; `sweep scan --config` reuses an
existing engagement and appends another run.

```
<engagement>/
  engagement.json       config, validated with netip (no regex)
                        targets: [{domain, ipv4, ipv6}, ...] - one entry per
                        domain; legacy single domain/ipv4/ipv6 files are
                        migrated automatically on load
  runs/<id>/
    raw/                 all raw tool output (nmap -oA, testssl JSON, sslscan XML)
    raw/*.run.log        every executed command, echoed verbatim
    findings.jsonl       one JSON object per finding, appended live
    findings.json        aggregate report (run meta, counts, all findings)
```

## Findings format

```json
{
  "run_id": "261125-143005",
  "time": "2026-11-25T13:30:07Z",
  "customer": "acme",
  "target": "203.0.113.10",
  "tool": "testssl.sh",
  "scan": "ssl-p443",
  "severity": "medium",
  "id": "cbc-ciphers-supported",
  "title": "3 CBC ciphers supported",
  "detail": "TLS_RSA_WITH_AES_128_CBC_SHA, ...",
  "source_file": "raw/testssl-app.acme.com-p443.json",
  "benchmark": "ASVS 5.0 11.3.2; BSI TR-02102-2 §3.2.2; OWASP Top10-2021 A02"
}
```

Console output and `findings.json` are two renderings of the same stored
data, so they can never disagree.

## Requirements on the scanning host

The binary orchestrates the usual tools; install them on the host that runs
the scans (not needed in the build container):

- required: `nmap`, `testssl.sh` (or `testssl`), `sslscan`
- needed only for the `web` stage: `nikto`
- planned stages will need: `hping3`

`sudo sweep doctor --config <engagement.json>` reports exactly what is
missing plus the interface/route/reachability preflight, and exits non-zero
on failure so you can call it from other tooling.

## Design notes (carried over from the old scripts, by design)

- Stage data flows through parsed nmap XML / testssl JSON, never `egrep`
  over `*.gnmap` or inline Python.
- IPv6 is actually resolved and scanned.
- The CBC cipher aggregation runs in Go; findings files are written fresh
  per run instead of appended to.
- Original config values are never clobbered mid-run.
- Address validation uses `netip.ParseAddr`, not regexes.

## Not ported yet (roadmap)

Each is an adapter away once you confirm you still need it:

- ICMP scan (`icmp_scan.sh`), hping3 IP ID / TCP timestamp / sequence scans
- `nikto` per HTTP port
- Nessus via its REST API (replacing the `nessusAPI.jar` Java dependency)
