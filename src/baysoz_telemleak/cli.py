"""CLI for baysoz-telemleak.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from . import __author__, __email__, __version__
from .engine import scan_path, sort_findings, summarize
from .sarif import to_sarif

BANNER = f"baysoz-telemleak {__version__} — {__author__} <{__email__}>"

SEVERITY_RANK = {"none": 99, "note": 2, "warning": 1, "error": 0}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="telemleak",
        description=(
            "Offline telemetry secret & PII leak oracle for OTLP JSON, Prometheus exposition, "
            "and structured logs. Built by Baysöz Labs <baysozlabs@proton.me>."
        ),
        epilog="Baysöz Labs <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg/baysoz-telemleak",
    )
    p.add_argument("--version", action="version", version=BANNER)

    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="Scan a file or directory for leaked secrets/PII in telemetry.",
        description=(
            "Scan telemetry artifacts and emit deterministic findings. Built by Baysöz Labs."
        ),
    )
    scan.add_argument("target", help="File or directory to scan.")
    scan.add_argument(
        "--format",
        choices=["auto", "otlp_json", "prometheus", "logs"],
        default="auto",
        help="Input format (default: auto-detect).",
    )
    scan.add_argument(
        "--output",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    scan.add_argument(
        "--fail-on",
        choices=["none", "note", "warning", "error"],
        default="warning",
        help="Exit non-zero when findings at or above this severity exist (default: warning).",
    )
    scan.add_argument(
        "--max-findings",
        type=int,
        default=500,
        help="Maximum findings to emit (default: 500).",
    )
    scan.add_argument(
        "--list-rules",
        action="store_true",
        help="List detection rules and exit.",
    )

    rules = sub.add_parser("rules", help="List detection rules.")
    rules.add_argument("--output", choices=["text", "json"], default="text")

    return p


def _rules_payload() -> list[dict[str, Any]]:
    from .rules import RULES

    out = []
    for r in RULES:
        out.append(
            {
                "id": r.rule_id,
                "name": r.name,
                "severity": r.severity,
                "confidence": r.confidence,
                "description": r.description,
            }
        )
    return out


def _print_rules_text() -> None:
    print(BANNER)
    print()
    for r in _rules_payload():
        print(f"{r['id']} [{r['severity']}/{r['confidence']}] {r['name']}: {r['description']}")


def _render_text(findings: list[dict[str, Any]], summary: dict[str, Any], target: str) -> str:
    lines: list[str] = []
    lines.append(BANNER)
    lines.append(f"target: {target}")
    lines.append(
        "summary: "
        f"total={summary['total']} "
        f"error={summary['by_severity'].get('error', 0)} "
        f"warning={summary['by_severity'].get('warning', 0)} "
        f"note={summary['by_severity'].get('note', 0)}"
    )
    if not findings:
        lines.append("status: PASS (no findings)")
        return "\n".join(lines)
    lines.append("status: FINDINGS")
    for f in findings:
        lines.append(
            f"- [{f['severity'].upper()}] {f['rule_id']} {f['rule_name']} "
            f"@ {f['path']} ({f['location']}) key={f['key']} evidence={f['evidence']}"
        )
        lines.append(f"  {f['message']}")
    return "\n".join(lines)


def _should_fail(findings: list[dict[str, Any]], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_RANK[fail_on]
    for f in findings:
        if SEVERITY_RANK.get(f["severity"], 99) <= threshold:
            return True
    return False


def cmd_scan(args: argparse.Namespace) -> int:
    if args.list_rules:
        _print_rules_text()
        return 0

    target = Path(args.target)
    if not target.exists():
        print(f"error: target not found: {target}", file=sys.stderr)
        return 2

    try:
        findings = sort_findings(scan_path(target, fmt=args.format))
    except Exception as exc:
        print(f"error: scan failed: {exc}", file=sys.stderr)
        return 2

    if args.max_findings >= 0:
        findings = findings[: args.max_findings]
    payload = [f.to_dict() for f in findings]
    summary = summarize(findings)

    if args.output == "json":
        out = {
            "tool": "baysoz-telemleak",
            "version": __version__,
            "author": __author__,
            "email": __email__,
            "target": str(target),
            "summary": summary,
            "findings": payload,
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
    elif args.output == "sarif":
        print(json.dumps(to_sarif(payload, source_name=str(target)), indent=2, ensure_ascii=False))
    else:
        print(_render_text(payload, summary, str(target)))

    return 1 if _should_fail(payload, args.fail_on) else 0


def cmd_rules(args: argparse.Namespace) -> int:
    if args.output == "json":
        payload = {"tool": "baysoz-telemleak", "version": __version__, "rules": _rules_payload()}
        print(json.dumps(payload, indent=2))
    else:
        _print_rules_text()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "rules":
        return cmd_rules(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
