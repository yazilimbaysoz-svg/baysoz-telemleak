# Market Research — baysoz-telemleak

**Author:** Baysöz Labs <baysozlabs@proton.me>  
**Date:** 2026-12-09  
**Domain:** systems-observability / telemetry security / CI guardrails

## Problem

Modern observability pipelines routinely leak secrets and PII into telemetry signals:

- **OTLP traces/metrics/logs** carry resource attributes, span attributes, log bodies, and exemplars that frequently include `Authorization` headers, API keys, DB passwords, session tokens, customer emails, and IPs.
- **Prometheus exposition / exemplars** embed labels and trace IDs in scrape targets; misconfigured exporters expose credentials in `instance`, `__param_*`, or custom labels (e.g. basic-auth URLs, bearer tokens in debug metrics).
- **Structured application logs** (JSON/logfmt) are shipped into collectors and SIEMs with raw secrets, PII, or unredacted request dumps.
- **Cardinality/label incidents** and "just log it" debugging make leakage easy and detection late. Once telemetry is fan-out to SaaS vendors, object stores, or long-retention backends, remediation becomes expensive and incomplete.

This is a systems-observability problem (not just appsec): the leak happens *inside the telemetry contract* and propagates through collectors, gateways, TSDBs, and trace stores.

## Ecosystem scan (2026 reality)

Searched GitHub for adjacent tooling (`gh search repos`): "otel trace validator cli", "prometheus metrics linter cli", "telemetry pii scanner", "prometheus metrics secret leak scanner", "logfmt promtail pipeline validator", "exemplar validator prometheus" — **no established, focused open-source CLI** addresses offline secret/PII leakage across OTLP JSON + Prometheus exposition + logs as a deterministic CI gate.

Observed ecosystem pain points (from GitHub issues / trends):
- **Prometheus** has long-running operational pain around label/cardinality and unsafe metadata patterns (e.g. label-driven explosions and query/memory regressions in `prometheus/prometheus` #6934/#4254/#6968; high-cardinality label concerns across ecosystem).
- **OpenTelemetry** users frequently struggle with context propagation, attribute hygiene, and safe instrumentation; attribute/field misuse is a recurring source of accidental data exposure (propagation/orphan-span issues across OTel-instrumented systems, e.g. context breakage reports in `Azure/azure-sdk-for-python#44744`, `DataDog/dd-trace-rb#2191/#2088`, `edx/edx-arch-experiments#822`).
- **Collector/config drift** and "what exactly is being emitted?" gaps mean teams lack a cheap, offline gate before telemetry reaches backends.

Existing Baysöz Labs portfolio already covers observability conformance (OTel env/config/resource/semconv/metrics/logs/profiles, Prometheus rules/relabel/remote-write/openmetrics, tracing continuity, tail sampling). **Missing piece:** a telemetry *data-loss prevention* oracle that scans emitted telemetry artifacts for secret/PII leakage and blocks CI/release.

## Why this is genuinely needed

- **Shift-left for telemetry:** catch leaks in fixture captures, CI replay bundles, collector debug exports, and `/metrics` snapshots before production fan-out.
- **Deterministic & offline:** no SaaS, no LLM, no network — safe for CI and air-gapped environments.
- **Cross-signal:** one gate for OTLP JSON, Prometheus text exposition, and structured logs (the three most common telemetry artifact formats).
- **Actionable SARIF:** integrates with GitHub code scanning / CI annotations.
- **Low-friction:** single Python 3.13+ CLI, stdlib-only runtime.

## Target users

- Platform/SRE teams operating OTel Collector pipelines
- Security engineers enforcing telemetry DLP
- Service owners exporting Prometheus metrics or OTLP traces
- CI pipelines validating telemetry fixtures/golden captures

## Differentiation

| Capability | Generic secret scanners | Prometheus linters | baysoz-telemleak |
|---|---:|---:|---:|
| OTLP JSON attribute-aware scan | partial | no | yes |
| Prometheus label/line scan | partial | no | yes |
| Structured log (JSON/logfmt) scan | partial | no | yes |
| Telemetry-specific sensitive-key rules | no | no | yes |
| Deterministic SARIF 2.1.0 | varies | rare | yes |
| Offline, stdlib runtime | varies | varies | yes |
| CI fail-on severity gate | varies | varies | yes |

## Scope (v0.1.0)

- Detect high-signal secrets: AWS keys, GitHub/Slack tokens, private keys, JWT/bearer tokens, basic-auth URLs, generic secret assignments.
- Detect common PII: emails, US SSN, payment card numbers, IP addresses (low-confidence/note).
- Detect sensitive telemetry key names carrying non-redacted values.
- Inputs: OTLP JSON, Prometheus exposition, JSON/logfmt/plain logs; file or directory.
- Outputs: text, JSON, SARIF 2.1.0.
- Exit code gating via `--fail-on`.

## Non-goals

- No live scraping, no network calls, no LLM inference.
- No full DLP classification or NLP PII detection (deterministic patterns only).
- No automatic redaction/mutation of source files (report-only).

## Success criteria

- Catches real leak patterns in adversarial fixtures.
- Zero false positives on clean redacted telemetry fixtures in tests.
- Deterministic output ordering/fingerprints.
- Passes pytest, ruff (E,F,W,S,B), and semgrep p/default with zero findings.

---
Built by Baysöz Labs <baysozlabs@proton.me>.
