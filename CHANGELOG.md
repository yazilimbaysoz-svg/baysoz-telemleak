# Changelog — baysoz-telemleak

All notable changes to this project are documented here.

Built by **Baysöz Labs** <baysozlabs@proton.me>.

## [0.1.0] - 2026-12-09

### Added
- Initial release of `baysoz-telemleak` (Baysöz Labs).
- Offline scanner for OTLP JSON, Prometheus text exposition, and structured logs (JSON/logfmt/plain).
- 13 deterministic detection rules covering AWS keys, GitHub/Slack tokens, private keys, JWT/bearer tokens, basic-auth URLs, secret assignments, emails, SSN, card numbers, IPs, and sensitive key names.
- CLI commands: `scan`, `rules`.
- Output formats: text, JSON, SARIF 2.1.0.
- CI gating with `--fail-on {none,note,warning,error}`.
- Deterministic finding fingerprints and stable sorting.
- Pytest suite, ruff configuration, GitHub Actions CI, semgrep gate.
- Documentation: market research, architecture, plan, security policy, README.

