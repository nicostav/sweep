# Findings policy

Which tool results become findings (and at what severity) is controlled by a
YAML policy. The repo-root **`policy.yaml` is the single source of truth**:
`make build` copies it over `internal/finding/policy.default.yaml`, which
`go:embed` compiles into the binary — edit one file, no second copy to sync.

At runtime, three tiers, first match wins:

1. `./policy.yaml` in the current directory is used automatically when present
2. `--policy <path>` selects a different file explicitly
3. otherwise the policy **embedded into the binary** is used

A user file is merged over the embedded default: rules with the same `id`
replace the default rule, new ids are appended, `defaults.min_severity` is
overridden when set.

```sh
sweep --policy my-policy.yaml --customer acme --domain app.acme.com
sweep scan --config <dir>/engagement.json --policy my-policy.yaml
```

Inspect or manage the policy without running a scan:

```sh
sweep policy                  # print the effective policy + its source
sweep policy --file x.yaml    # inspect another file (merged over embedded default)
sweep policy --validate       # exit non-zero on any policy error (scriptable)
sweep policy --init           # write the embedded default to ./policy.yaml for editing
```

## Schema

```yaml
version: 1
defaults:
  min_severity: info      # drop findings below this severity
rules:
  - id: cbc-ciphers-supported   # exact id or glob, e.g. "cipher-*"; first match wins
    enabled: false              # false = never stored as a finding
    severity: medium            # optional severity override
    benchmark: "ASVS 5.0 12.1.1; BSI TR-02102-2 §3.2.1"  # copied onto each finding
    verify: "testssl.sh protocol check 'TLS1_1'"          # how the test is proven
```

The policy is applied centrally in the finding store, so filtered results
never reach `findings.jsonl`, the console summary or `findings.json`.

## Shipped test cases

The shipped `policy.yaml` maps the TLS test cases to benchmarks — OWASP
ASVS 5.0 (V11 Cryptography, V12 Secure Communication), BSI TR-02102-2,
PCI DSS v4.0, OWASP Top 10 2021, CIS Controls v8.1, Mozilla Server Side
TLS — covering:

- protocol versions (SSLv2/SSLv3/TLS 1.0/1.1 rejected)
- cipher suites, PFS, CBC aggregation
- known TLS vulnerabilities (Heartbleed, POODLE, ROBOT, LOGJAM, FREAK,
  SWEET32, DROWN, CCS, Ticketbleed, BEAST, LUCKY13, CRIME, BREACH, …)
- certificates/OCSP stapling, HSTS
- the nmap open-port inventory

Finding ids come from the tools: testssl.sh check ids (`TLS1_1`,
`heartbleed`, `cert-*`, …), sslscan ids (`legacy-protocol`,
`accepted-ciphers`), sweep's own `cbc-ciphers-supported`, and nmap's
`tcp-port-*` / `udp-port-*`.
