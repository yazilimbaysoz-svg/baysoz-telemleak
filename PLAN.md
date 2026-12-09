# Plan — baysoz-telemleak

**Owner:** Baysöz Labs <baysozlabs@proton.me>

## Objective

Deliver a production-grade, offline CLI/library that detects secret and PII leakage in telemetry artifacts (OTLP JSON, Prometheus exposition, structured logs) and emits deterministic CI gates (text/JSON/SARIF 2.1.0).

## Delivered (v0.1.0)

- [x] Market research and architecture docs
- [x] Rule registry (13 deterministic rules: secrets, credentials, PII, sensitive keys)
- [x] Format auto-detection and parsers (OTLP JSON, Prometheus text, JSON/logfmt/plain logs)
- [x] Scan engine with dedupe, stable ordering, severity summary
- [x] CLI (`telemleak` / `baysoz-telemleak`) with `scan` and `rules` commands
- [x] Output formats: text, JSON, SARIF 2.1.0
- [x] Fail-on severity gate for CI
- [x] Pytest suite covering engine, parsers, SARIF, CLI
- [x] Quality gates: ruff (E,F,W,S,B), semgrep (p/default)
- [x] CI workflow (GitHub Actions)
- [x] MIT license and Baysöz Labs attribution across public surfaces

## Next (v0.2+)

- OTLP protobuf/OTLP-HTTP capture decoding (optional dependency)
- OpenMetrics exemplar-specific parsing
- Custom rule packs (YAML/JSON) with schema validation
- Allowlist/suppressions file with fingerprint pinning
- Streaming mode for large log files
- GitHub Actions reusable action wrapper

## Quality bar

- All tests pass (`uv run pytest -q`)
- `ruff check --select E,F,W,S,B .` clean
- `semgrep --config p/default --error .` clean
- CLI live run on adversarial fixture shows expected findings, no stubs

---
Built by Baysöz Labs <baysozlabs@proton.me>.
