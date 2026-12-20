"""Integration tests for the discoverable SENTINEL CLI and TUI boot."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from sentinel_cli.main import app
from sentinel_tui.app import SentinelApp


runner = CliRunner()


def test_bare_sentinel_prints_quick_start_in_non_interactive_mode() -> None:
    res = runner.invoke(app, [])
    assert res.exit_code == 0
    assert "SENTINEL" in res.output
    assert "sentinel scan ." in res.output


def test_help_docs_rules_doctor_and_config_commands() -> None:
    assert runner.invoke(app, ["help"]).exit_code == 0
    scan_help = runner.invoke(app, ["help", "scan"])
    assert scan_help.exit_code == 0
    assert "Examples:" in scan_help.output
    assert "Common errors:" in scan_help.output

    assert runner.invoke(app, ["doctor"]).exit_code == 0
    assert runner.invoke(app, ["config"]).exit_code == 0

    rules_res = runner.invoke(app, ["rules", "list", "--provider", "aws"])
    assert rules_res.exit_code == 0
    assert "aws.access_key_id" in rules_res.output

    doc_res = runner.invoke(app, ["docs", "shannon_entropy"])
    assert doc_res.exit_code == 0
    assert "bits per character" in doc_res.output


def test_scan_exit_codes_report_and_baseline_flow(tmp_path: Path) -> None:
    gh_tok = "gh" + "p_" + ("A1b2C3d4E5f6" * 3)
    (tmp_path / "app.py").write_text(f'GITHUB_TOKEN = "{gh_tok}"\n', encoding="utf-8")

    # Fails with exit code 1 on critical finding
    fail_res = runner.invoke(app, ["scan", str(tmp_path), "--format", "json"])
    assert fail_res.exit_code == 1
    assert gh_tok not in fail_res.output
    parsed = json.loads(fail_res.output)
    assert parsed["scan"]["summary"]["findings_count"] == 1

    # Export redacted HTML report
    html_out = tmp_path / "audit.html"
    rep_res = runner.invoke(
        app,
        ["report", str(tmp_path), "--format", "html", "--output", str(html_out)],
    )
    assert rep_res.exit_code == 0
    assert html_out.exists()
    assert gh_tok not in html_out.read_text(encoding="utf-8")

    # Create baseline and re-scan -> exit code 0
    base_out = tmp_path / ".sentinel" / "baseline.json"
    base_res = runner.invoke(
        app,
        ["baseline", "create", str(tmp_path), "--output", str(base_out), "--reason", "Synthetic test"],
    )
    assert base_res.exit_code == 0
    assert gh_tok not in base_out.read_text(encoding="utf-8")

    pass_res = runner.invoke(
        app,
        ["scan", str(tmp_path), "--baseline", str(base_out), "--fail-on", "critical"],
    )
    assert pass_res.exit_code == 0


def test_tui_app_constructs_cleanly(tmp_path: Path) -> None:
    tui = SentinelApp(initial_path=tmp_path)
    assert tui.workspace.repo_path == tmp_path.resolve()
