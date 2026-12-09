from __future__ import annotations

import json
from pathlib import Path

from baysoz_telemleak.engine import detect_format, scan_text, summarize
from baysoz_telemleak.sarif import to_sarif


def test_detects_aws_key_in_otlp_json() -> None:
    payload = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "cloud.account.id", "value": {"stringValue": "123"}},
                        {"key": "aws.access_key", "value": {"stringValue": "AKIAIOSFODNN7EXAMPLE"}},
                    ]
                }
            }
        ]
    }
    findings = scan_text(json.dumps(payload), path="trace.json", fmt="otlp_json")
    ids = {f.rule_id for f in findings}
    assert "TL001" in ids
    assert any("AKIA" in f.evidence or "****" in f.evidence for f in findings)


def test_detects_bearer_jwt_in_log_line() -> None:
    line = (
        "level=error msg=\"upstream failed\" "
        "authorization=\"Bearer eyJabcDEF1234567890.eyJpayload123456.ABCDEF_signature12345\""
    )
    findings = scan_text(line + "\n", path="app.log", fmt="logs")
    assert any(f.rule_id == "TL006" for f in findings)


def test_detects_basic_auth_url_in_prometheus_label() -> None:
    prom = (
        'probe_success{instance="https://alice:supersecret@example.com/health",'
        'job="blackbox"} 1\n'
    )
    findings = scan_text(prom, path="metrics.prom", fmt="prometheus")
    assert any(f.rule_id == "TL007" for f in findings)
    assert any(f.key == "label.instance" for f in findings if f.rule_id == "TL007")


def test_detects_email_pii() -> None:
    log = '{"ts":"2026-01-01T00:00:00Z","user.email":"alice@example.com","msg":"login"}\n'
    findings = scan_text(log, path="app.log", fmt="logs")
    assert any(f.rule_id == "TL009" for f in findings)


def test_detects_ssn() -> None:
    log = "user_id=42 ssn=123-45-6789 action=export\n"
    findings = scan_text(log, path="audit.log", fmt="logs")
    assert any(f.rule_id == "TL010" for f in findings)


def test_detects_credit_card() -> None:
    log = '{"payment":{"card":"4111 1111 1111 1111"}}'
    findings = scan_text(log, path="pay.json", fmt="otlp_json")
    assert any(f.rule_id == "TL011" for f in findings)


def test_detects_private_key_block() -> None:
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBAL...\n-----END RSA PRIVATE KEY-----\n"
    findings = scan_text(text, path="dump.log", fmt="logs")
    assert any(f.rule_id == "TL005" for f in findings)


def test_detects_sensitive_key_name_with_value() -> None:
    payload = {"attributes": {"password": "hunter2", "service": "api"}}
    findings = scan_text(json.dumps(payload), path="otel.json", fmt="otlp_json")
    assert any(f.rule_id == "TL013" for f in findings)
    assert any(f.key.endswith("password") for f in findings if f.rule_id == "TL013")


def test_redacted_value_not_flagged_as_sensitive_key() -> None:
    payload = {"attributes": {"password": "<redacted>", "token": "***"}}
    findings = scan_text(json.dumps(payload), path="otel.json", fmt="otlp_json")
    assert not any(f.rule_id == "TL013" for f in findings)


def test_detect_format_heuristics() -> None:
    assert detect_format(Path("a.json"), "{}") == "otlp_json"
    assert detect_format(Path("a.prom"), "up 1") == "prometheus"
    assert detect_format(Path("a.log"), "hello") == "logs"
    assert detect_format(Path("mystery.txt"), "http_requests_total{job=\"a\"} 1\n") == "prometheus"


def test_summary_counts() -> None:
    prom = (
        'http_requests_total{user_email="a@b.com",'
        'token="ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"} 1\n'
    )
    findings = scan_text(prom, path="m.prom", fmt="prometheus")
    summary = summarize(findings)
    assert summary["total"] == len(findings)
    assert summary["by_severity"]["error"] >= 1


def test_sarif_structure() -> None:
    prom = (
        'x{authorization="Bearer eyJabcDEF1234567890.'
        'eyJpayload123456.ABCDEF_signature12345"} 1\n'
    )
    findings = [f.to_dict() for f in scan_text(prom, path="m.prom", fmt="prometheus")]
    sarif = to_sarif(findings, source_name="m.prom")
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "baysoz-telemleak"
    assert sarif["runs"][0]["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert isinstance(sarif["runs"][0]["results"], list)
    assert sarif["runs"][0]["results"]
    assert sarif["runs"][0]["results"][0]["ruleId"].startswith("TL")
