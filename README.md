# baysoz-telemleak

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-telemleak/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-telemleak/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0a66c2)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Baysöz Labs](https://img.shields.io/badge/made%20by-Bays%C3%B6z%20Labs-111111)](https://github.com/yazilimbaysoz-svg)

Offline telemetry secret & PII leak oracle for **OTLP JSON**, **Prometheus text exposition**, and **structured logs**.  
Deterministic, stdlib-only, CI-friendly. Emits **text / JSON / SARIF 2.1.0** and exits non-zero on policy.

Built by **Baysöz Labs** (<baysozlabs@proton.me>).

## Why

Telemetry is a common accidental exfiltration channel: span attributes, metric labels, exemplars, and structured logs often carry bearer tokens, cloud keys, basic-auth URLs, emails, SSNs, or card numbers. Once exported to collectors and vendors, the blast radius grows fast.

`baysoz-telemleak` gives platform/SRE/security teams a cheap, offline CI gate before telemetry leaves the build.

## Features

- Scans OTLP JSON, Prometheus exposition (`.prom`/metrics), and logs (JSONL/logfmt/plain text)
- 13 deterministic rules for secrets, credentials, and PII
- Sensitive-key name detection (flags non-redacted values under keys like `password`, `token`, `authorization`)
- Stable finding fingerprints + deterministic ordering
- Outputs: `text`, `json`, `sarif` (SARIF 2.1.0)
- CI gate: `--fail-on {none,note,warning,error}`
- Zero runtime dependencies (Python 3.13+ stdlib)
- No network, no LLM, no telemetry upload

## Install

```bash
uv venv
uv pip install -e .
```

Or run with uv directly from source:

```bash
uv run telemleak --help
```

## Usage

```bash
# Scan a file (auto-detect format)
telemleak scan ./capture.json

# Scan Prometheus metrics with SARIF output for CI
telemleak scan ./metrics.prom --output sarif --fail-on warning > telemleak.sarif

# Scan a directory of telemetry artifacts
telemleak scan ./telemetry-fixtures/ --output json

# List rules
telemleak rules
```

### CLI

```text
$ telemleak --help
usage: telemleak [-h] [--version] {scan,rules} ...

Offline telemetry secret & PII leak oracle for OTLP JSON, Prometheus
exposition, and structured logs. Built by Baysöz Labs <baysozlabs@proton.me>.

positional arguments:
  {scan,rules}
    scan        Scan a file or directory for leaked secrets/PII in telemetry.
    rules       List detection rules.

options:
  -h, --help    show this help message and exit
  --version     show program's version number and exit

Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-telemleak
```

```text
$ telemleak --version
baysoz-telemleak 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
```

## Real CLI output

Adversarial OTLP/log capture (`leaky.json`):

```json
{
  "resourceSpans": [{
    "resource": {"attributes": [
      {"key":"service.name","value":{"stringValue":"checkout"}},
      {"key":"db.password","value":{"stringValue":"Sup3rSecret!"}},
      {"key":"http.url","value":{"stringValue":"https://alice:supersecret@example.com/health"}}
    ]},
    "scopeSpans": [{"spans": [{
      "name":"POST /pay",
      "attributes": [
        {"key":"http.request.header.authorization","value":{"stringValue":"Bearer prod_api_token_9f8e7d6c5b4a3210"}},
        {"key":"user.email","value":{"stringValue":"alice@example.com"}},
        {"key":"customer.ssn","value":{"stringValue":"123-45-6789"}}
      ]
    }]}]
  }]
}
```

Command:

```bash
$ telemleak scan leaky.json --output text --fail-on warning
```

```text
baysoz-telemleak 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
target: leaky.json
summary: total=6 error=2 warning=4 note=0
status: FINDINGS
- [ERROR] TL007 basic-auth-in-url @ leaky.json (json:$.resourceSpans[0].resource.attributes[2].attr[http.url]) key=$.resourceSpans[0].resource.attributes[2].attr[http.url] evidence=http*****************************.com
  URL with embedded credentials exposed in telemetry field.
- [ERROR] TL010 us-ssn @ leaky.json (json:$.resourceSpans[0].scopeSpans[0].spans[0].attributes[2].attr[customer.ssn]) key=$.resourceSpans[0].scopeSpans[0].spans[0].attributes[2].attr[customer.ssn] evidence=12*******89
  US Social Security Number (PII) exposed in telemetry field.
- [WARNING] TL013 sensitive-key-name @ leaky.json (json:$.resourceSpans[0].resource.attributes[1].attr[db.password]) key=$.resourceSpans[0].resource.attributes[1].attr[db.password] evidence=Su********t!
  Sensitive key name present in telemetry (value may contain secret). Key carries a non-redacted value.
- [WARNING] TL009 email-address @ leaky.json (json:$.resourceSpans[0].resource.attributes[2].attr[http.url]) key=$.resourceSpans[0].resource.attributes[2].attr[http.url] evidence=supe***************.com
  Email address (PII) exposed in telemetry field.
- [WARNING] TL013 sensitive-key-name @ leaky.json (json:$.resourceSpans[0].scopeSpans[0].spans[0].attributes[0].attr[http.request.header.authorization]) key=$.resourceSpans[0].scopeSpans[0].spans[0].attributes[0].attr[http.request.header.authorization] evidence=Bear******************************3210
  Sensitive key name present in telemetry (value may contain secret). Key carries a non-redacted value.
- [WARNING] TL009 email-address @ leaky.json (json:$.resourceSpans[0].scopeSpans[0].spans[0].attributes[1].attr[user.email]) key=$.resourceSpans[0].scopeSpans[0].spans[0].attributes[1].attr[user.email] evidence=alic*********.com
  Email address (PII) exposed in telemetry field.
```

Exit code is `1` when findings meet `--fail-on` threshold (CI gate).

## Detection rules

| ID | Severity | Confidence | What it catches |
|---|---|---:|---|
| TL001 | error | high | AWS access key IDs (AKIA/ASIA/...) |
| TL002 | error | medium | AWS secret access key assignments |
| TL003 | error | high | GitHub tokens (ghp/gho/ghu/ghs/ghr) |
| TL004 | error | high | Slack tokens (xox*) |
| TL005 | error | high | Private key blocks |
| TL006 | error | high | Bearer/JWT credentials |
| TL007 | error | high | URLs with embedded credentials |
| TL008 | warning | medium | Generic secret/password/token assignments |
| TL009 | warning | high | Email addresses (PII) |
| TL010 | error | high | US SSN (PII) |
| TL011 | error | medium | Payment card numbers (PII) |
| TL012 | note | low | IPv4 addresses (context-sensitive PII) |
| TL013 | warning | low | Sensitive key names with non-redacted values |

## Architecture

```mermaid
flowchart TD
    A[Telemetry artifact<br/>OTLP JSON / Prometheus / Logs] --> B[Format detector]
    B --> C[Parser / field walker]
    C --> D[KV pairs + locations]
    D --> E[Rule engine<br/>regex + key hints + redaction checks]
    E --> F[Deduped findings<br/>stable sort + fingerprint]
    F --> G[Reporter]
    G --> H[text]
    G --> I[json]
    G --> J[SARIF 2.1.0]
    F --> K[fail-on gate<br/>exit 0/1]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for details.

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uvx semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities to <baysozlabs@proton.me>.

## License

MIT — see [LICENSE](LICENSE).

## Attribution

Built and maintained by **Baysöz Labs** (<baysozlabs@proton.me>).  
https://github.com/yazilimbaysoz-svg/baysoz-telemleak
