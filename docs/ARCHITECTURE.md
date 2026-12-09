# Architecture — baysoz-telemleak

**Baysöz Labs** <baysozlabs@proton.me>

## Overview

`baysoz-telemleak` is an offline, deterministic CLI/library that scans telemetry artifacts for secret and PII leakage. It targets three common observability formats:

1. **OTLP JSON** (traces/metrics/logs exports, collector debug captures)
2. **Prometheus text exposition** (`/metrics` snapshots, exemplar lines)
3. **Structured logs** (JSON lines, logfmt/key=value, plain text)

No network access. No LLM. No external services. Runtime is Python stdlib only.

## Components

```
src/baysoz_telemleak/
  __init__.py   # version/identity (Baysöz Labs)
  cli.py        # argparse CLI: scan/rules, text/json/sarif output, fail-on gate
  rules.py      # deterministic rule registry (regex + metadata + key hints)
  engine.py     # format detection, parsers, KV extraction, scan/dedupe/summary
  sarif.py      # SARIF 2.1.0 emitter for GitHub/CI integration
  __main__.py   # python -m support
```

## Data flow

```mermaid
flowchart TD
    A[Input file/dir] --> B[Format detection]
    B -->|OTLP JSON| C[JSON field walker]
    B -->|Prometheus| D[Exposition parser: metric+labels+line]
    B -->|Logs| E[JSONL / logfmt / raw line parser]
    C --> F[KV pairs (key, value, location)]
    D --> F
    E --> F
    F --> G[Rule engine]
    G --> H[Findings + fingerprint dedupe]
    H --> I[Sort: severity/path/location/rule]
    I --> J{Output}
    J -->|text| K[Human report]
    J -->|json| L[Machine report]
    J -->|sarif| M[SARIF 2.1.0]
    I --> N[Fail-on severity gate => exit code]
```

## Rule model

Each rule defines:
- `rule_id` (`TL001`..`TL013`)
- severity (`error`/`warning`/`note`)
- confidence (`high`/`medium`/`low`)
- compiled regex pattern
- optional `key_hints` (applies rule when key context matches, or always for high-signal secrets)
- `value_only` flag (key-name rules inspect key identity)

## Detection strategy

- **Value scanning:** regex patterns over extracted telemetry values/lines.
- **Key-context scanning:** sensitive key names (`password`, `token`, `authorization`, etc.) are flagged when carrying non-redacted values (defense-in-depth).
- **Noise control:** key-hinted PII rules apply when key context matches; high-confidence secret rules apply globally.
- **Redaction awareness:** values like `<redacted>`, `***`, `[filtered]` are not flagged as live leaks for key-name checks.
- **Determinism:** stable sort order and SHA-256 fingerprint dedupe.

## Outputs

- **Text:** human-readable summary + findings.
- **JSON:** tool metadata, summary, finding list (for automation).
- **SARIF 2.1.0:** rules + results + fingerprints for code scanning.

## Exit codes

- `0`: no findings at/above `--fail-on` threshold (or `--fail-on none`)
- `1`: findings at/above threshold
- `2`: usage/input/runtime error

## Security posture

- No `eval`/`exec`, no shelling out, no network.
- Files read as UTF-8 with replacement; malformed JSON falls back to line scan.
- Regexes are anchored/bounded to limit catastrophic backtracking risk.
- Semgrep and ruff S rules enforced in CI.

## Extension points

- Add rules in `rules.py`.
- Add parsers in `engine.py` (e.g. OTLP protobuf/Arrow, journald export) while keeping stdlib-only core.
- Wrap as library via `scan_path`/`scan_text`.

---
Built by Baysöz Labs <baysozlabs@proton.me>.
