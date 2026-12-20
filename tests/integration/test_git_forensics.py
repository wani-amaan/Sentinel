"""Integration tests for safe Git diff scanning and commit history forensics."""

from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

from sentinel_engine import SentinelScanner
from sentinel_git_analysis import (
    GitNotARepositoryError,
    analyze_git_history,
    enrich_findings_with_history,
    is_git_repository,
    scan_git_diff,
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        shell=False,
        check=True,
        capture_output=True,
        text=True,
    )


def test_non_git_directory_raises_clean_error(tmp_path: Path) -> None:
    assert is_git_repository(tmp_path) is False
    with pytest.raises(GitNotARepositoryError):
        scan_git_diff(SentinelScanner(), tmp_path, staged=True)


def test_git_history_detects_added_deleted_reappeared_and_staged(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-b", "main")
    _git(tmp_path, "config", "user.name", "Sentinel Test")
    _git(tmp_path, "config", "user.email", "test@example.invalid")

    gh_old = "gh" + "p_" + ("A1b2C3d4E5f6" * 3)
    stripe_staged = "sk_" + "live_" + ("9z8Y7x6W5v4U3t2S1r0Q9p8O")
    cfg = tmp_path / "config.py"

    # Commit 1: expose synthetic GitHub token
    cfg.write_text(f'TOKEN = "{gh_old}"\n', encoding="utf-8")
    _git(tmp_path, "add", "config.py")
    _git(tmp_path, "commit", "-m", "add config")

    # Commit 2: remove token from working tree
    cfg.write_text("TOKEN = ''\n", encoding="utf-8")
    _git(tmp_path, "add", "config.py")
    _git(tmp_path, "commit", "-m", "remove token")

    # Commit 3: reintroduce token
    cfg.write_text(f'TOKEN = "{gh_old}"\n', encoding="utf-8")
    _git(tmp_path, "add", "config.py")
    _git(tmp_path, "commit", "-m", "restore config")

    # Staged uncommitted change: add synthetic Stripe key on line 2
    cfg.write_text(
        f'TOKEN = "{gh_old}"\nSTRIPE_KEY = "{stripe_staged}"\n',
        encoding="utf-8",
    )
    _git(tmp_path, "add", "config.py")

    scanner = SentinelScanner()
    staged_findings = scan_git_diff(scanner, tmp_path, staged=True)
    assert any(
        f.rule_id == "stripe.live_secret_key" and f.location.line_number == 2
        for f in staged_findings
    )
    assert stripe_staged not in str([f.to_dict() for f in staged_findings])

    wt = scanner.scan_path(tmp_path)
    wt_fps = {f.fingerprint for f in wt.findings}
    history = analyze_git_history(
        scanner,
        tmp_path,
        working_tree_fingerprints=wt_fps,
    )

    assert history.commits_inspected == 3
    assert history.cancelled is False
    gh_exposures = [
        e for e in history.exposures if e.rule_id == "github.personal_access_token"
    ]
    assert len(gh_exposures) == 1
    exp = gh_exposures[0]
    assert exp.reappeared is True
    assert exp.in_working_tree is True
    assert "main" in exp.affected_branches
    assert gh_old not in str(exp.to_dict())

    enriched = enrich_findings_with_history(wt.findings, history.exposures)
    gh_enriched = next(
        f for f in enriched if f.rule_id == "github.personal_access_token"
    )
    assert gh_enriched.first_seen_commit == exp.first_seen_commit
    assert gh_enriched.latest_seen_commit == exp.latest_seen_commit
