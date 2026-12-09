"""Detection rules for telemetry secret and PII leakage.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Pattern


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    description: str
    severity: str  # error | warning | note
    confidence: str  # high | medium | low
    pattern: Pattern[str]
    key_hints: tuple[str, ...] = ()
    value_only: bool = True


def _c(pattern: str) -> Pattern[str]:
    return re.compile(pattern)


RULES: tuple[Rule, ...] = (
    Rule(
        rule_id="TL001",
        name="aws-access-key-id",
        description="AWS access key ID exposed in telemetry field.",
        severity="error",
        confidence="high",
        pattern=_c(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    ),
    Rule(
        rule_id="TL002",
        name="aws-secret-access-key",
        description="Potential AWS secret access key assignment exposed in telemetry.",
        severity="error",
        confidence="medium",
        pattern=_c(
            r"(?i)\b(?:aws_secret_access_key|aws_secret|secret_access_key)\b\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"
        ),
        key_hints=("aws_secret_access_key", "secret_access_key", "aws_secret"),
    ),
    Rule(
        rule_id="TL003",
        name="github-token",
        description="GitHub token exposed in telemetry field.",
        severity="error",
        confidence="high",
        pattern=_c(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b"),
    ),
    Rule(
        rule_id="TL004",
        name="slack-token",
        description="Slack token exposed in telemetry field.",
        severity="error",
        confidence="high",
        pattern=_c(r"\b(?:xoxb|xoxp|xoxa|xoxr|xoxs)-[A-Za-z0-9-]{10,}\b"),
    ),
    Rule(
        rule_id="TL005",
        name="private-key-block",
        description="Private key material exposed in telemetry field.",
        severity="error",
        confidence="high",
        pattern=_c(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    Rule(
        rule_id="TL006",
        name="jwt-or-bearer-token",
        description="Bearer/JWT credential exposed in telemetry field.",
        severity="error",
        confidence="high",
        pattern=_c(
            r"\b(?:Bearer\s+eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
        ),
    ),
    Rule(
        rule_id="TL007",
        name="basic-auth-in-url",
        description="URL with embedded credentials exposed in telemetry field.",
        severity="error",
        confidence="high",
        pattern=_c(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:([^@\s/]{3,})@[^/\s]+"),
        key_hints=("url", "uri", "endpoint", "target", "http.url", "db.connection_string"),
    ),
    Rule(
        rule_id="TL008",
        name="secret-assignment",
        description="Secret/password/token assignment pattern exposed in telemetry.",
        severity="warning",
        confidence="medium",
        pattern=_c(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|session[_-]?token)\b\s*[:=]\s*['\"]?([^\s'\",]{6,})['\"]?"
        ),
        key_hints=(
            "password",
            "passwd",
            "pwd",
            "secret",
            "token",
            "api_key",
            "apikey",
            "authorization",
            "auth",
            "cookie",
            "set-cookie",
            "client_secret",
        ),
    ),
    Rule(
        rule_id="TL009",
        name="email-address",
        description="Email address (PII) exposed in telemetry field.",
        severity="warning",
        confidence="high",
        pattern=_c(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        key_hints=("email", "user.email", "mail", "principal", "username"),
    ),
    Rule(
        rule_id="TL010",
        name="us-ssn",
        description="US Social Security Number (PII) exposed in telemetry field.",
        severity="error",
        confidence="high",
        pattern=_c(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        key_hints=("ssn", "social_security", "tax_id"),
    ),
    Rule(
        rule_id="TL011",
        name="credit-card-number",
        description="Potential payment card number (PII) exposed in telemetry field.",
        severity="error",
        confidence="medium",
        pattern=_c(
            r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))"
            r"[- ]?\d{4}[- ]?\d{4}[- ]?\d{1,4}\b"
        ),
        key_hints=("card", "pan", "cc", "credit_card", "payment"),
    ),
    Rule(
        rule_id="TL012",
        name="ipv4-address",
        description="IPv4 address exposed in telemetry field (PII/context sensitive).",
        severity="note",
        confidence="low",
        pattern=_c(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
        ),
        key_hints=("ip", "client.ip", "src_ip", "dst_ip", "remote_addr", "x-forwarded-for"),
    ),
    Rule(
        rule_id="TL013",
        name="sensitive-key-name",
        description="Sensitive key name present in telemetry (value may contain secret).",
        severity="warning",
        confidence="low",
        pattern=_c(r"(?i)^(?:password|passwd|pwd|secret|api_key|apikey|access_token|refresh_token|authorization|cookie|set-cookie|private_key|client_secret|session_token|db_password)$"),
        value_only=False,
        key_hints=(),
    ),
)

RULE_INDEX = {r.rule_id: r for r in RULES}
SEVERITY_ORDER = {"error": 0, "warning": 1, "note": 2}
