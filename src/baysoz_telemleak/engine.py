"""Scanning engine for telemetry secret and PII leakage.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable

from .rules import RULES, SEVERITY_ORDER, Rule


@dataclass(frozen=True)
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    confidence: str
    path: str
    location: str
    key: str
    message: str
    evidence: str
    fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _mask(value: str) -> str:
    v = value.strip().replace("\n", "\\n")
    if len(v) <= 8:
        return "*" * len(v)
    if len(v) <= 16:
        return v[:2] + "*" * (len(v) - 4) + v[-2:]
    return v[:4] + "*" * (len(v) - 8) + v[-4:]


def _fingerprint(rule_id: str, path: str, location: str, key: str, evidence: str) -> str:
    raw = f"{rule_id}|{path}|{location}|{key}|{evidence}".encode("utf-8", "ignore")
    return hashlib.sha256(raw).hexdigest()[:20]


def _normalize_key_name(name: str) -> str:
    lowered = name.strip().lower().strip("\"'")
    # handle attr[foo.bar] synthetic keys (possibly partial like "password]")
    if lowered.startswith("attr[") and lowered.endswith("]"):
        lowered = lowered[5:-1]
    if lowered.endswith("]") and "[" not in lowered:
        lowered = lowered[:-1]
    # take last segment for dotted names
    if "." in lowered:
        lowered = lowered.rsplit(".", 1)[-1]
    return lowered


def _is_sensitive_key_name(name: str) -> bool:
    lowered = _normalize_key_name(name)
    sensitive = {
        "password",
        "passwd",
        "pwd",
        "secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "set-cookie",
        "private_key",
        "client_secret",
        "session_token",
        "db_password",
        "token",
    }
    return lowered in sensitive


def _should_apply_rule(rule: Rule, key: str) -> bool:
    if not rule.key_hints:
        return True
    k = key.lower()
    if any(h in k for h in rule.key_hints):
        return True
    # High-confidence patterns are safe to apply globally (low false-positive risk).
    return rule.confidence == "high"


def _otlp_attr_value(value: Any) -> str | None:
    """Extract primitive value from an OTLP anyValue-style dict."""
    if not isinstance(value, dict):
        return None
    for k in ("stringValue", "intValue", "doubleValue", "boolValue", "bytesValue"):
        if k in value and not isinstance(value[k], (dict, list)):
            return str(value[k])
    return None


def _iter_json_fields(value: Any, prefix: str = "$") -> Iterable[tuple[str, str]]:
    if isinstance(value, dict):
        # OTLP attribute shape: {"key": "foo", "value": {"stringValue": "bar"}}
        is_otlp_attr = (
            isinstance(value.get("key"), str)
            and "value" in value
            and isinstance(value.get("value"), (dict, str, int, float, bool))
        )
        if is_otlp_attr:
            attr_name = str(value["key"])
            attr_val = value["value"]
            if isinstance(attr_val, dict):
                prim = _otlp_attr_value(attr_val)
                if prim is not None:
                    yield f"{prefix}.attr[{attr_name}]", prim
                else:
                    # complex anyValue (arrayValue/kvlistValue) - walk it
                    yield from _iter_json_fields(attr_val, f"{prefix}.attr[{attr_name}]")
            elif not isinstance(attr_val, (dict, list)):
                yield f"{prefix}.attr[{attr_name}]", str(attr_val)
            # skip raw key/value primitive children to avoid duplicate findings
            for k, v in value.items():
                if k in {"key", "value"}:
                    continue
                key = str(k)
                child = f"{prefix}.{key}" if prefix else key
                if isinstance(v, (dict, list)):
                    yield from _iter_json_fields(v, child)
                else:
                    yield child, "" if v is None else str(v)
            return
        for k, v in value.items():
            key = str(k)
            child = f"{prefix}.{key}" if prefix else key
            if isinstance(v, (dict, list)):
                yield from _iter_json_fields(v, child)
            else:
                yield child, "" if v is None else str(v)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            child = f"{prefix}[{i}]"
            if isinstance(v, (dict, list)):
                yield from _iter_json_fields(v, child)
            else:
                yield child, "" if v is None else str(v)
    else:
        yield prefix, "" if value is None else str(value)


_REDACTED = {"<redacted>", "redacted", "***", "*****", "null", "none", "[filtered]"}


def _scan_text_value(
    *,
    rule: Rule,
    text: str,
    path: str,
    location: str,
    key: str,
) -> list[Finding]:
    findings: list[Finding] = []
    if rule.value_only:
        haystack = text
        matches = list(rule.pattern.finditer(haystack))
        for m in matches:
            evidence = m.group(0)
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    path=path,
                    location=location,
                    key=key,
                    message=rule.description,
                    evidence=_mask(evidence),
                    fingerprint=_fingerprint(rule.rule_id, path, location, key, evidence),
                )
            )
    else:
        key_name = key.rsplit(".", 1)[-1].rsplit("[", 1)[0]
        if rule.pattern.match(key_name):
            raw = text.strip()
            if raw and raw.lower() not in _REDACTED:
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        rule_name=rule.name,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        path=path,
                        location=location,
                        key=key,
                        message=(
                            f"{rule.description} Key '{key_name}' carries a non-redacted value."
                        ),
                        evidence=_mask(raw),
                        fingerprint=_fingerprint(rule.rule_id, path, location, key, raw),
                    )
                )
    return findings


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[str] = set()
    out: list[Finding] = []
    for f in findings:
        if f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        out.append(f)
    return out


def scan_kv_pairs(
    pairs: Iterable[tuple[str, str]], *, path: str, location_prefix: str
) -> list[Finding]:
    findings: list[Finding] = []
    for key, value in pairs:
        location = f"{location_prefix}:{key}"
        base_name = key.rsplit(".", 1)[-1]
        if _is_sensitive_key_name(base_name):
            raw = value.strip()
            if raw and raw.lower() not in _REDACTED:
                findings.append(
                    Finding(
                        rule_id="TL013",
                        rule_name="sensitive-key-name",
                        severity="warning",
                        confidence="low",
                        path=path,
                        location=location,
                        key=key,
                        message=(
                            "Sensitive key name present in telemetry (value may contain secret). "
                            "Key carries a non-redacted value."
                        ),
                        evidence=_mask(raw),
                        fingerprint=_fingerprint("TL013", path, location, key, raw),
                    )
                )
        for rule in RULES:
            if rule.rule_id == "TL013":
                continue
            if not _should_apply_rule(rule, key):
                continue
            findings.extend(
                _scan_text_value(rule=rule, text=value, path=path, location=location, key=key)
            )
    return _dedupe(findings)


def _parse_prometheus_text(text: str, *, path: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{([^}]*)\})?\s+.*$", stripped)
        if not m:
            findings.extend(
                scan_kv_pairs([("line", stripped)], path=path, location_prefix=f"line {lineno}")
            )
            continue
        metric = m.group(1)
        labels_raw = m.group(3) or ""
        pairs: list[tuple[str, str]] = [("metric", metric)]
        for lm in re.finditer(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*"((?:\\.|[^"\\])*)"', labels_raw):
            pairs.append((f"label.{lm.group(1)}", lm.group(2)))
        pairs.append(("line", stripped))
        findings.extend(scan_kv_pairs(pairs, path=path, location_prefix=f"line {lineno}"))
    return _dedupe(findings)


def _parse_log_text(text: str, *, path: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.rstrip("\n")
        if not stripped.strip():
            continue
        json_obj: Any = None
        try:
            json_obj = json.loads(stripped)
        except Exception:
            json_obj = None
        if isinstance(json_obj, (dict, list)):
            pairs = list(_iter_json_fields(json_obj))
            findings.extend(scan_kv_pairs(pairs, path=path, location_prefix=f"line {lineno}"))
            continue
        kv_pairs: list[tuple[str, str]] = []
        for m in re.finditer(r"""(?P<k>[A-Za-z0-9_.-]+)=(?P<v>"[^"]*"|'[^']*'|[^\s]+)""", stripped):
            k = m.group("k")
            v = m.group("v").strip("'\"")
            kv_pairs.append((k, v))
        if kv_pairs:
            kv_pairs.append(("line", stripped))
            findings.extend(scan_kv_pairs(kv_pairs, path=path, location_prefix=f"line {lineno}"))
        else:
            findings.extend(
                scan_kv_pairs([("line", stripped)], path=path, location_prefix=f"line {lineno}")
            )
    return _dedupe(findings)


def _parse_otlp_json(text: str, *, path: str) -> list[Finding]:
    obj = json.loads(text)
    pairs = list(_iter_json_fields(obj))
    return scan_kv_pairs(pairs, path=path, location_prefix="json")


def detect_format(path: Path, text: str) -> str:
    name = path.name.lower()
    if name.endswith((".json", ".otlp.json")):
        return "otlp_json"
    if name.endswith((".prom", ".prometheus", ".metrics", ".exposition")):
        return "prometheus"
    if name.endswith(".log") or name.endswith(".txt"):
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if re.match(r"^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^}]*\})?\s+-?\d", s):
                return "prometheus"
            break
        return "logs"
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            json.loads(text)
            return "otlp_json"
        except Exception:
            return "logs"
    prom_lines = 0
    total = 0
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        total += 1
        if s.startswith("#") or re.match(r"^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^}]*\})?\s+", s):
            prom_lines += 1
    if total > 0 and prom_lines / total >= 0.6:
        return "prometheus"
    return "logs"


def scan_text(text: str, *, path: str, fmt: str = "auto") -> list[Finding]:
    fmt_used = detect_format(Path(path), text) if fmt == "auto" else fmt
    if fmt_used == "otlp_json":
        try:
            return _parse_otlp_json(text, path=path)
        except Exception:
            # fall back to log-line scanning for robustness
            return _parse_log_text(text, path=path)
    if fmt_used == "prometheus":
        return _parse_prometheus_text(text, path=path)
    if fmt_used == "logs":
        return _parse_log_text(text, path=path)
    raise ValueError(f"Unsupported format: {fmt_used}")


def scan_file(path: Path, *, fmt: str = "auto") -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return scan_text(text, path=str(path), fmt=fmt)


def scan_path(target: Path, *, fmt: str = "auto") -> list[Finding]:
    if target.is_file():
        return scan_file(target, fmt=fmt)
    findings: list[Finding] = []
    allowed = {".json", ".log", ".txt", ".prom", ".metrics", ".exposition", ".otlp"}
    for p in sorted(target.rglob("*")):
        if not p.is_file():
            continue
        if p.suffix.lower() not in allowed:
            if p.suffix:
                continue
        try:
            findings.extend(scan_file(p, fmt=fmt))
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
            continue
    return _dedupe(findings)


def summarize(findings: list[Finding]) -> dict[str, Any]:
    by_sev: dict[str, int] = {"error": 0, "warning": 0, "note": 0}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
    return {
        "total": len(findings),
        "by_severity": by_sev,
        "by_rule": dict(sorted(by_rule.items())),
    }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 9),
            f.path,
            f.location,
            f.rule_id,
            f.evidence,
        ),
    )
