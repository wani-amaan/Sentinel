"""Phase 7 regression tests: ACLs, placeholder demotion, hunk multiline history, narrow TUI."""

from __future__ import annotations

import asyncio
from pathlib import Path
import subprocess

from textual.widgets import Button

from sentinel_engine import SentinelScanner
from sentinel_git_analysis import analyze_git_history
from sentinel_shared import ConfidenceLevel, FingerprintKeyManager
from sentinel_shared.security import _restrict_key_file_permissions
from sentinel_tui.app import FindingsScreen, HomeScreen, SentinelApp


def _git(repo: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, f"git {args} failed: {proc.stderr}"


def test_placeholder_test_prefix_demotes_without_hiding(tmp_path: Path) -> None:
    scanner = SentinelScanner(key_manager=FingerprintKeyManager.load_or_create(tmp_path / ".sentinel"))
    sample = (
        'GEMINI_API_KEY = "test-gemini-key"\n'
        'GROQ_API_KEY = "test-groq-key"\n'
        'IP_HASH_SALT = "test-salt-value"\n'
    )
    findings, err = scanner.scan_text(sample, "app.ts")
    assert err is None
    assert len(findings) >= 1
    for f in findings:
        assert f.confidence == ConfidenceLevel.LOW
        assert any(
            "placeholder" in s.detail.lower() or "placeholder" in f.explanation.lower()
            for s in f.signals
        )


def test_restrict_key_file_permissions_is_safe(tmp_path: Path) -> None:
    key_file = tmp_path / "fingerprint.key"
    key_file.write_text("00" * 32, encoding="utf-8")
    _restrict_key_file_permissions(key_file)
    assert key_file.exists()


def test_git_history_scans_contiguous_added_hunk_multiline(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "Sentinel Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "README.md").write_text("# init\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "init")

    hdr = "-----BEGIN " + "PRIVATE KEY-----"
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7test\n" * 2
    ftr = "-----END " + "PRIVATE KEY-----"
    py_file = repo / "cfg.py"
    py_file.write_text(f'CERT_DATA = """\n{hdr}\n{body}{ftr}\n"""\n', encoding="utf-8")
    _git(repo, "add", "cfg.py")
    _git(repo, "commit", "-m", "add multiline pem in python")

    py_file.unlink()
    _git(repo, "add", "-u")
    _git(repo, "commit", "-m", "delete cfg")

    scanner = SentinelScanner(key_manager=FingerprintKeyManager.load_or_create(repo / ".sentinel"))
    hist = analyze_git_history(scanner, repo, working_tree_fingerprints=set())
    assert len(hist.exposures) >= 1
    assert any(e.was_deleted and "does NOT revoke" in e.exposure_note for e in hist.exposures)


def test_tui_narrow_80x30_renders_cleanly(tmp_path: Path) -> None:
    async def exercise() -> None:
        app = SentinelApp(initial_path=tmp_path)
        async with app.run_test(size=(80, 30)) as pilot:
            await pilot.pause(0.1)
            assert isinstance(app.screen, HomeScreen)
            assert app.screen.has_class("narrow")
            await pilot.press("f")
            await pilot.pause(0.1)
            assert isinstance(app.screen, FindingsScreen)
            for bid in (
                "#tab_findings",
                "#tab_exposures",
                "#exp_toggle_sup",
                "#sev_all",
                "#sev_critical",
                "#sev_high",
                "#sev_medium",
                "#sev_low",
                "#mark_confirmed",
                "#mark_fp",
                "#mark_ar",
                "#mark_resolved",
                "#toggle_tech",
                "#go_back",
            ):
                assert app.screen.query_one(bid, Button) is not None

    asyncio.run(exercise())


def test_git_history_catches_secret_straddling_chunk_boundary(tmp_path: Path) -> None:
    repo = tmp_path / "big_repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "Sentinel Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "README.md").write_text("# init\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "init")

    # Place a multiline PEM strictly straddling the 2,000-line chunk flush boundary.
    padding_before = "".join(f"LINE_{i} = {i}\n" for i in range(1, 1999))
    hdr = "-----BEGIN " + "PRIVATE KEY-----"
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7test\n" * 6
    ftr = "-----END " + "PRIVATE KEY-----"
    padding_after = "".join(f"AFTER_{i} = {i}\n" for i in range(1, 100))

    big_file = repo / "big.py"
    big_file.write_text(f"{padding_before}PEM = \"\"\"\n{hdr}\n{body}{ftr}\n\"\"\"\n{padding_after}", encoding="utf-8")
    _git(repo, "add", "big.py")
    _git(repo, "commit", "-m", "add large file with boundary-straddling pem")

    big_file.unlink()
    _git(repo, "add", "-u")
    _git(repo, "commit", "-m", "remove large file")

    scanner = SentinelScanner(key_manager=FingerprintKeyManager.load_or_create(repo / ".sentinel"))
    hist = analyze_git_history(scanner, repo, working_tree_fingerprints=set())
    assert len(hist.exposures) >= 1
    assert any(e.was_deleted for e in hist.exposures)
