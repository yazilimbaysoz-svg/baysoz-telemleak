"""SARIF 2.1.0 output for telemleak findings.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from typing import Any

from . import __version__
from .rules import RULES


_SEV_TO_LEVEL = {
    "error": "error",
    "warning": "warning",
    "note": "note",
}


def to_sarif(findings: list[dict[str, Any]], *, source_name: str) -> dict[str, Any]:
    rules = []
    for r in RULES:
        rules.append(
            {
                "id": r.rule_id,
                "name": r.name,
                "shortDescription": {"text": r.name},
                "fullDescription": {"text": r.description},
                "defaultConfiguration": {"level": _SEV_TO_LEVEL.get(r.severity, "warning")},
                "properties": {
                    "confidence": r.confidence,
                    "tags": ["security", "telemetry", "secrets", "pii", "observability"],
                },
            }
        )

    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": _SEV_TO_LEVEL.get(f["severity"], "warning"),
                "message": {"text": f"{f['message']} Evidence: {f['evidence']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["path"]},
                            "region": {"startLine": _extract_line(f.get("location", ""))},
                        },
                        "logicalLocations": [
                            {
                                "name": f.get("key", ""),
                                "kind": "telemetry-field",
                                "fullyQualifiedName": f.get("location", ""),
                            }
                        ],
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": f.get("fingerprint", ""),
                },
                "properties": {
                    "confidence": f.get("confidence", ""),
                    "telemetryKey": f.get("key", ""),
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-telemleak",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-telemleak",
                        "organization": "Baysöz Labs",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "commandLine": f"telemleak scan {source_name}",
                    }
                ],
                "results": results,
            }
        ],
    }


def _extract_line(location: str) -> int:
    # formats: "line 12:..." or "json:$..."
    if location.startswith("line "):
        try:
            rest = location.split(":", 1)[0]
            return int(rest.split()[1])
        except Exception:
            return 1
    return 1
