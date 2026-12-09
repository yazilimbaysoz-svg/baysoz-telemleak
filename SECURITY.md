# Security Policy — baysoz-telemleak

**Maintainer:** Baysöz Labs <baysozlabs@proton.me>

## Reporting

Report security issues privately to **baysozlabs@proton.me**. Include:
- affected version (`telemleak --version`)
- reproduction input (redacted/minimized)
- expected vs actual behavior
- impact assessment

Do not open public issues for unpatched vulnerabilities.

## Security design

- **Offline by default:** no network calls, no telemetry upload, no remote rule fetch.
- **No code execution:** no `eval`/`exec`, no shell command execution on scanned content.
- **Safe parsing:** malformed JSON falls back to line scanning; file reads use UTF-8 with replacement.
- **Deterministic rules:** regex-based, bounded patterns; no probabilistic LLM inference.
- **Least privilege:** reads input files only; writes only to stdout unless user redirects.
- **Supply chain:** stdlib-only runtime dependencies; dev tools pinned as minimums in `pyproject.toml`.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Limitations

- Pattern-based detection can produce false positives/negatives; treat findings as security signals requiring review.
- The tool detects leaks in *telemetry artifacts*; it does not remediate upstream instrumentation.
- Payment card detection uses a format/brand pattern and is not a full Luhn-validated PAN scanner in v0.1.0.

## Secure use

- Run in CI on telemetry fixtures/exports before publishing.
- Use `--fail-on error` for high-confidence secrets; tune policy per repo.
- Store SARIF output as build artifact; do not include raw secret evidence in public tickets.

---
Built by Baysöz Labs <baysozlabs@proton.me>.
