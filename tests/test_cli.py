from __future__ import annotations

import json
from pathlib import Path

from baysoz_telemleak.cli import main


def test_cli_rules_json(capsys) -> None:
    rc = main(["rules", "--output", "json"])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["tool"] == "baysoz-telemleak"
    assert any(r["id"] == "TL001" for r in data["rules"])


def test_cli_scan_clean_file(tmp_path: Path, capsys) -> None:
    p = tmp_path / "clean.log"
    p.write_text('level=info msg="ok" service=api request_id=abc123\n', encoding="utf-8")
    rc = main(["scan", str(p), "--output", "json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["total"] == 0


def test_cli_scan_finds_secret_and_fails(tmp_path: Path, capsys) -> None:
    p = tmp_path / "leak.json"
    p.write_text('{"token":"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"}', encoding="utf-8")
    rc = main(["scan", str(p), "--output", "json", "--fail-on", "error"])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["total"] >= 1
    assert any(f["rule_id"] == "TL003" for f in data["findings"])


def test_cli_scan_fail_on_none(tmp_path: Path, capsys) -> None:
    p = tmp_path / "leak.json"
    p.write_text('{"token":"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"}', encoding="utf-8")
    rc = main(["scan", str(p), "--output", "text", "--fail-on", "none"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "TL003" in out
    assert "Baysöz Labs" in out


def test_cli_sarif_output(tmp_path: Path, capsys) -> None:
    p = tmp_path / "metrics.prom"
    p.write_text('api_requests_total{user="alice@example.com"} 1\n', encoding="utf-8")
    rc = main(["scan", str(p), "--output", "sarif", "--fail-on", "error"])
    assert rc == 0  # email is warning by default rule? TL009 is warning
    data = json.loads(capsys.readouterr().out)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "baysoz-telemleak"


def test_cli_directory_scan(tmp_path: Path, capsys) -> None:
    (tmp_path / "a.log").write_text("password=hunter2\n", encoding="utf-8")
    (tmp_path / "b.json").write_text('{"ok": true}', encoding="utf-8")
    rc = main(["scan", str(tmp_path), "--output", "json", "--fail-on", "warning"])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["total"] >= 1


def test_cli_version(capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as e:
        assert e.code == 0
    out = capsys.readouterr().out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out
