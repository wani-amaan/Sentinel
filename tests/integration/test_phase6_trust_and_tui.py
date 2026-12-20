"""Phase 6 regression tests: integrity, persistence, Git index accuracy, security, and TUI."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import time

import pytest
from textual.widgets import Button, DataTable, Header, Input, Static
from typer.testing import CliRunner

from apps.api.database import FindingRow, GitExposureRow, ScanRow, build_session_factory
from sentinel_cli.main import app as cli_app
from sentinel_engine import SentinelScanner
from sentinel_git_analysis import GitExposure, analyze_git_history, scan_git_index
from sentinel_intelligence import (
    BaselineLoadError,
    BaselineStore,
    ScanHistoryStore,
    default_history_db_path,
    suggest_next_actions,
)
from sentinel_shared import (
    ConfidenceLevel,
    DetectionMethod,
    DetectionSignal,
    ExposureStatus,
    Finding,
    FindingStatus,
    FingerprintKeyError,
    FingerprintKeyManager,
    Location,
    ScanResult,
    ScanScope,
    ScanSummary,
    Severity,
    rebuild_scan_result,
)
from sentinel_tui.app import (
    FindingsScreen,
    ReportScreen,
    ScanScreen,
    SentinelApp,
    ShortcutsModal,
    sanitize_report_basename,
)


def _synth_aws_key() -> str:
    return "AKIA" + "TESTKEY012345678"


def _synth_gh_token() -> str:
    return "ghp_" + ("A1b2C3d4" * 4) + "X9y8"


def _synth_rsa_pem() -> str:
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    body = "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2y8x\n" * 3
    footer = "-----END " + "RSA PRIVATE KEY-----"
    return f"{header}\n{body}{footer}\n"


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
    assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr}"


def _init_temp_git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "Sentinel Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "README.md").write_text("# Test repo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial commit")
    return repo


def _sample_finding(
    *,
    finding_id: str = "SNT-0000000000000001",
    fingerprint: str = "hmac-sha256:abc123",
    severity: Severity = Severity.CRITICAL,
    file_path: str = "config.py",
    line_number: int = 10,
    exposure_status: ExposureStatus | None = ExposureStatus.CURRENT_ONLY,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        fingerprint=fingerprint,
        rule_id="aws.access_key_id",
        title="AWS Access Key ID",
        provider="aws",
        category="cloud",
        severity=severity,
        confidence=ConfidenceLevel.HIGH,
        confidence_score=0.92,
        redacted_value="AKI[redacted:15 chars]78",
        location=Location(
            file_path=file_path,
            line_number=line_number,
            column_start=1,
            column_end=21,
            variable_name="AWS_KEY",
            context_snippet='AWS_KEY = "AKI[redacted:15 chars]78"',
        ),
        signals=(
            DetectionSignal(
                method=DetectionMethod.SIGNATURE,
                signal_id="aws.access_key_id",
                label="Signature match",
                detail="Matched synthetic AWS access key format.",
                weight=0.8,
            ),
        ),
        explanation="Detected synthetic AWS access key.",
        remediation="Rotate and move to environment variables.",
        exposure_status=exposure_status,
    )


def _sample_result(target: Path, findings: tuple[Finding, ...], scope: ScanScope = ScanScope.WORKING_TREE) -> ScanResult:
    summary = ScanSummary(
        files_discovered=5,
        files_scanned=5,
        files_skipped_binary=0,
        files_skipped_size=0,
        files_skipped_excluded=0,
        error_count=0,
        findings_count=99,  # Deliberately poisoned before rebuild.
        findings_by_severity={"critical": 3, "high": 0, "medium": 13, "low": 0},
        elapsed_seconds=0.12,
    )
    raw = ScanResult(
        scan_id="SCN-TEST00000001",
        target_path=str(target),
        scope=scope,
        started_at="2026-12-20T00:00:00+00:00",
        completed_at="2026-12-20T00:00:01+00:00",
        findings=findings,
        errors=(),
        summary=summary,
    )
    return rebuild_scan_result(raw)


def test_rebuild_scan_result_enforces_summary_invariant(tmp_path: Path) -> None:
    empty_res = _sample_result(tmp_path, (), scope=ScanScope.STAGED)
    assert empty_res.summary.findings_count == 0
    assert empty_res.summary.findings_by_severity == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    f1 = _sample_finding(severity=Severity.CRITICAL)
    f2 = _sample_finding(finding_id="SNT-2", fingerprint="hmac-sha256:def456", severity=Severity.MEDIUM)
    res = _sample_result(tmp_path, (f1, f2))
    assert res.summary.findings_count == 2
    assert res.summary.findings_by_severity["critical"] == 1
    assert res.summary.findings_by_severity["medium"] == 1
    assert sum(res.summary.findings_by_severity.values()) == len(res.findings)


def test_hmac_key_persistence_redaction_and_no_silent_regen(tmp_path: Path) -> None:
    state_dir = tmp_path / ".sentinel"
    km1 = FingerprintKeyManager.load_or_create(state_dir)
    key_hex = km1.key_bytes.hex()
    assert key_hex not in repr(km1)
    assert key_hex not in str(km1)

    km2 = FingerprintKeyManager.load_or_create(state_dir)
    assert km1.fingerprint("synthetic-value") == km2.fingerprint("synthetic-value")

    # Record a baseline entry, then delete fingerprint.key -> must refuse silent regeneration.
    baseline_path = state_dir / "baseline.json"
    bstore = BaselineStore()
    bstore.record_decision(_sample_finding(fingerprint=km1.fingerprint("synthetic-value")), FindingStatus.FALSE_POSITIVE, "test reason")
    bstore.save(baseline_path)

    key_path = state_dir / "fingerprint.key"
    key_path.unlink()
    with pytest.raises(FingerprintKeyError):
        FingerprintKeyManager.load_or_create(state_dir)
    assert not key_path.exists()

    # Corrupt key file -> must raise and never overwrite.
    key_path.write_text("not-valid-hex!!!", encoding="utf-8")
    with pytest.raises(FingerprintKeyError):
        FingerprintKeyManager.load_or_create(state_dir)
    assert key_path.read_text(encoding="utf-8") == "not-valid-hex!!!"

    # Empty key file -> must raise.
    key_path.write_text("", encoding="utf-8")
    with pytest.raises(FingerprintKeyError):
        FingerprintKeyManager.load_or_create(state_dir)

    # load_existing on empty directory must never create a key file.
    with pytest.raises(FingerprintKeyError):
        FingerprintKeyManager.load_existing(tmp_path / "fresh_state")
    assert not (tmp_path / "fresh_state" / "fingerprint.key").exists()


def test_baseline_load_errors_on_corrupt_or_empty_files(tmp_path: Path) -> None:
    corrupt = tmp_path / "baseline.json"
    corrupt.write_text("{broken json", encoding="utf-8")
    with pytest.raises(BaselineLoadError):
        BaselineStore.load(corrupt)

    corrupt.write_text("", encoding="utf-8")
    with pytest.raises(BaselineLoadError):
        BaselineStore.load(corrupt)

    corrupt.write_text(json.dumps({"entries": [{"fingerprint": "only-fp"}]}), encoding="utf-8")
    with pytest.raises(BaselineLoadError):
        BaselineStore.load(corrupt)


def test_history_store_persists_across_restart_and_matches_api_schema(tmp_path: Path) -> None:
    repo = tmp_path / "proj"
    repo.mkdir()
    secret_val = _synth_gh_token()
    km = FingerprintKeyManager.load_or_create(repo / ".sentinel")
    fp_active = km.fingerprint(secret_val)
    fp_deleted = km.fingerprint(_synth_aws_key())

    finding = _sample_finding(fingerprint=fp_active, exposure_status=ExposureStatus.CURRENT_AND_HISTORICAL)
    result = _sample_result(repo, (finding,), scope=ScanScope.FULL)
    exposure = GitExposure(
        fingerprint=fp_deleted,
        rule_id="aws.access_key_id",
        first_seen_commit="aaa1111",
        first_seen_date="2026-12-01T00:00:00+00:00",
        first_seen_author="Sentinel Test",
        latest_seen_commit="bbb2222",
        latest_seen_date="2026-12-02T00:00:00+00:00",
        affected_commits=(),
        affected_branches=("main",),
        file_paths=("old.env",),
        in_working_tree=False,
        was_deleted=True,
        reappeared=False,
        exposure_note="Deleted from working tree, still in Git history. Deletion does NOT revoke.",
        exposure_status=ExposureStatus.HISTORICAL_DELETED,
    )

    db_path = default_history_db_path(repo)
    ScanHistoryStore(db_path).save_scan(result, exposures=(exposure,))

    # Ensure raw secret never landed in SQLite bytes.
    assert secret_val.encode("utf-8") not in db_path.read_bytes()

    # Simulate restart with brand-new store instance.
    reopened = ScanHistoryStore(db_path)
    entries = reopened.list_scans(repo_path=repo)
    assert len(entries) == 1
    assert entries[0].scan_id == result.scan_id
    assert entries[0].findings_count == 1
    assert entries[0].exposures_count == 1

    loaded_res, loaded_exps = reopened.load_scan(result.scan_id)
    assert loaded_res.summary.findings_count == 1
    assert loaded_res.summary.findings_by_severity["critical"] == 1
    assert len(loaded_exps) == 1
    assert loaded_exps[0].exposure_status == ExposureStatus.HISTORICAL_DELETED
    assert loaded_exps[0].was_deleted is True

    # Persist triage update and reload.
    updated = reopened.update_finding_status(
        result.scan_id,
        finding.finding_id,
        FindingStatus.FALSE_POSITIVE,
        "Synthetic unit-test fixture",
        reviewed_by="tester",
        propagate_fingerprint=True,
    )
    assert updated == 1
    reloaded_res, _ = reopened.load_scan(result.scan_id)
    assert reloaded_res.findings[0].status == FindingStatus.FALSE_POSITIVE
    assert reloaded_res.findings[0].suppressed is True

    # Verify exact SQLAlchemy API compatibility against same SQLite file.
    engine, factory = build_session_factory(db_path)
    try:
        with factory() as session:
            assert session.query(ScanRow).count() == 1
            assert session.query(FindingRow).count() == 1
            assert session.query(GitExposureRow).count() == 1
    finally:
        engine.dispose()  # type: ignore[attr-defined]


def test_scan_git_index_all_staging_edge_cases(tmp_path: Path) -> None:
    repo = _init_temp_git_repo(tmp_path)
    scanner = SentinelScanner(key_manager=FingerprintKeyManager.load_or_create(repo / ".sentinel"))

    # 1) Newly staged clean file -> files_scanned == 1, findings == 0
    clean = repo / "clean.py"
    clean.write_text("VALUE = 'hello world'\n", encoding="utf-8")
    _git(repo, "add", "clean.py")
    res_clean = scan_git_index(scanner, repo)
    assert res_clean.scope == ScanScope.STAGED
    assert res_clean.summary.files_scanned == 1
    assert res_clean.summary.findings_count == 0
    assert sum(res_clean.summary.findings_by_severity.values()) == 0

    # 2) Add unstaged secret to already-staged clean file -> index scanner MUST NOT see it.
    clean.write_text(f'TOKEN = "{_synth_gh_token()}"\n', encoding="utf-8")
    res_unstaged_only = scan_git_index(scanner, repo)
    assert res_unstaged_only.summary.findings_count == 0

    # 3) Stage secret, then REMOVE it from working tree -> index scanner MUST still catch it!
    staged_secret = repo / "staged_only.py"
    staged_secret.write_text(f'AWS_KEY = "{_synth_aws_key()}"\n', encoding="utf-8")
    _git(repo, "add", "staged_only.py")
    staged_secret.write_text("AWS_KEY = None\n", encoding="utf-8")
    res_removed_wt = scan_git_index(scanner, repo)
    assert res_removed_wt.summary.findings_count >= 1
    assert any(f.exposure_status == ExposureStatus.STAGED_INDEX for f in res_removed_wt.findings)
    assert res_removed_wt.summary.findings_count == len(res_removed_wt.findings)
    assert sum(res_removed_wt.summary.findings_by_severity.values()) == len(res_removed_wt.findings)

    # 4) Commit staged changes cleanly after restoring, then test deleted staged file.
    _git(repo, "reset", "HEAD", "staged_only.py")
    staged_secret.unlink()
    clean.write_text("VALUE = 'committed clean'\n", encoding="utf-8")
    _git(repo, "add", "clean.py")
    _git(repo, "commit", "-m", "add clean file")

    # Modified staged secret
    clean.write_text(f'TOKEN = "{_synth_gh_token()}"\n', encoding="utf-8")
    _git(repo, "add", "clean.py")
    res_mod = scan_git_index(scanner, repo)
    assert res_mod.summary.findings_count >= 1
    _git(repo, "reset", "HEAD", "clean.py")
    _git(repo, "checkout", "--", "clean.py")

    # Deleted staged file
    _git(repo, "rm", "README.md")
    res_del = scan_git_index(scanner, repo)
    assert res_del.summary.error_count == 0
    assert res_del.summary.files_skipped_excluded >= 1
    _git(repo, "reset", "HEAD", "README.md")
    _git(repo, "checkout", "--", "README.md")

    # Renamed staged file with multiline private key
    pem_file = repo / "old_key.pem"
    pem_file.write_text(_synth_rsa_pem(), encoding="utf-8")
    _git(repo, "add", "old_key.pem")
    _git(repo, "commit", "-m", "add pem")
    _git(repo, "mv", "old_key.pem", "renamed_key.pem")
    res_rename = scan_git_index(scanner, repo)
    assert any(f.location.file_path == "renamed_key.pem" for f in res_rename.findings)


def test_git_history_classifies_deleted_and_reappeared_secrets(tmp_path: Path) -> None:
    repo = _init_temp_git_repo(tmp_path)
    km = FingerprintKeyManager.load_or_create(repo / ".sentinel")
    scanner = SentinelScanner(key_manager=km)

    aws_val = _synth_aws_key()
    gh_val = _synth_gh_token()

    secret_file = repo / "secrets.env"
    secret_file.write_text(f"AWS_ACCESS_KEY_ID={aws_val}\n", encoding="utf-8")
    _git(repo, "add", "secrets.env")
    _git(repo, "commit", "-m", "add aws key")

    secret_file.write_text(f"GITHUB_TOKEN={gh_val}\n", encoding="utf-8")
    _git(repo, "add", "secrets.env")
    _git(repo, "commit", "-m", "replace aws with gh")

    secret_file.write_text("CLEAN=true\n", encoding="utf-8")
    _git(repo, "add", "secrets.env")
    _git(repo, "commit", "-m", "remove gh")

    secret_file.write_text(f"GITHUB_TOKEN={gh_val}\n", encoding="utf-8")
    _git(repo, "add", "secrets.env")
    _git(repo, "commit", "-m", "reintroduce gh")

    wt_result = scanner.scan_path(repo)
    hist = analyze_git_history(
        scanner,
        repo,
        working_tree_fingerprints={f.fingerprint for f in wt_result.findings},
    )
    by_rule = {e.rule_id: e for e in hist.exposures}
    assert "aws.access_key_id" in by_rule
    aws_exp = by_rule["aws.access_key_id"]
    assert aws_exp.exposure_status == ExposureStatus.HISTORICAL_DELETED
    assert aws_exp.was_deleted is True
    assert aws_exp.in_working_tree is False
    assert "does NOT revoke" in aws_exp.exposure_note
    assert "UNVERIFIED" in aws_exp.exposure_note

    assert "github.personal_access_token" in by_rule
    gh_exp = by_rule["github.personal_access_token"]
    assert gh_exp.exposure_status == ExposureStatus.REAPPEARED
    assert gh_exp.reappeared is True


def test_suggest_next_actions_respects_scope_and_ignores_stale_summary(tmp_path: Path) -> None:
    poisoned_empty = ScanResult(
        scan_id="SCN-POISON",
        target_path=str(tmp_path),
        scope=ScanScope.STAGED,
        started_at="2026-12-20T00:00:00+00:00",
        completed_at="2026-12-20T00:00:00+00:00",
        findings=(),
        errors=(),
        summary=ScanSummary(1, 1, 0, 0, 0, 0, 0, {"critical": 3, "high": 0, "medium": 13, "low": 0}, 0.01),
    )
    actions = suggest_next_actions(poisoned_empty)
    assert not any("3 critical/high" in a.label for a in actions)
    assert not any("--staged" in a.command for a in actions)

    full_with_finding = _sample_result(tmp_path, (_sample_finding(),), scope=ScanScope.FULL)
    full_actions = suggest_next_actions(full_with_finding)
    assert not any("--history" in a.command for a in full_actions)


def test_sanitize_report_basename_blocks_traversal() -> None:
    assert sanitize_report_basename("my-audit_2026") == "my-audit_2026"
    assert sanitize_report_basename("   ") == "sentinel-report"
    for bad in ("../outside", "sub/report", "sub\\report", "CON", "NUL.html", "bad:name", "dot."):
        with pytest.raises(ValueError):
            sanitize_report_basename(bad)


def test_cli_rejects_conflicting_flags_and_missing_key(tmp_path: Path) -> None:
    runner = CliRunner()
    res1 = runner.invoke(cli_app, ["scan", str(tmp_path), "--staged", "--unstaged"])
    assert res1.exit_code == 2

    res2 = runner.invoke(cli_app, ["scan", str(tmp_path), "--staged", "--history"])
    assert res2.exit_code == 2

    # Missing key with populated baseline must fail closed (exit 2).
    state_dir = tmp_path / ".sentinel"
    km = FingerprintKeyManager.load_or_create(state_dir)
    store = BaselineStore()
    store.record_decision(_sample_finding(fingerprint=km.fingerprint("x")), FindingStatus.ACCEPTED_RISK, "existing")
    store.save(state_dir / "baseline.json")
    (state_dir / "fingerprint.key").unlink()

    res3 = runner.invoke(cli_app, ["scan", str(tmp_path)])
    assert res3.exit_code == 2
    assert not (state_dir / "fingerprint.key").exists()


def test_tui_home_scan_staged_findings_and_report_safety(tmp_path: Path) -> None:
    repo = _init_temp_git_repo(tmp_path)
    # Stage a clean file, leave a secret unstaged.
    clean = repo / "app.py"
    clean.write_text("X = 1\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    clean.write_text(f'TOKEN = "{_synth_gh_token()}"\n', encoding="utf-8")

    async def exercise() -> None:
        app = SentinelApp(initial_path=repo)
        async def click_visible(pilot_obj, selector: str) -> None:
            widget = app.screen.query_one(selector)
            widget.scroll_visible(animate=False)
            await pilot_obj.pause(0.05)
            await pilot_obj.click(selector)

        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause(0.1)
            # Single clean top bar (no duplicate Header widget).
            assert len(app.screen.query(Header)) == 0

            # Shortcuts modal opens centered and closes on Escape.
            await pilot.press("question_mark")
            await pilot.pause(0.05)
            assert isinstance(app.screen, ShortcutsModal)
            await pilot.press("escape")
            await pilot.pause(0.05)

            # Open ScanScreen: Cancel Scan starts disabled.
            await pilot.press("s")
            await pilot.pause(0.1)
            assert isinstance(app.screen, ScanScreen)
            assert app.screen.query_one("#cancel_scan", Button).disabled is True

            # Trigger staged index scan and wait for background worker.
            await click_visible(pilot, "#run_staged")
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                await pilot.pause(0.1)
                if app.workspace.latest_result is not None and not app.screen._scanning:  # type: ignore[attr-defined]
                    break

            res = app.workspace.latest_result
            assert res is not None
            assert res.scope == ScanScope.STAGED
            assert res.summary.files_scanned == 1
            assert res.summary.findings_count == 0
            assert sum(res.summary.findings_by_severity.values()) == 0
            assert app.screen.query_one("#cancel_scan", Button).disabled is True

            # Persistent history table recorded the scan.
            htable = app.screen.query_one("#history_table", DataTable)
            assert htable.row_count == 1

            # Load FindingsScreen with a synthetic finding + deleted exposure to verify filters & tabs.
            app.workspace.latest_result = _sample_result(repo, (_sample_finding(),))
            app.workspace.exposures = (
                GitExposure(
                    fingerprint="hmac-sha256:deleted999",
                    rule_id="aws.access_key_id",
                    first_seen_commit="111aaaa",
                    first_seen_date="2026-12-01T00:00:00+00:00",
                    first_seen_author="Tester",
                    latest_seen_commit="222bbbb",
                    latest_seen_date="2026-12-02T00:00:00+00:00",
                    affected_commits=(),
                    affected_branches=("main",),
                    file_paths=("gone.env",),
                    in_working_tree=False,
                    was_deleted=True,
                    reappeared=False,
                    exposure_note="Deleted from working tree, still in Git history. Deletion does NOT revoke.",
                    exposure_status=ExposureStatus.HISTORICAL_DELETED,
                ),
            )
            await click_visible(pilot, "#open_findings")
            await pilot.pause(0.1)
            assert isinstance(app.screen, FindingsScreen)

            # Empty reason refuses False Positive triage.
            await click_visible(pilot, "#mark_fp")
            await pilot.pause(0.05)
            status_text = str(app.screen.query_one("#triage_status", Static).render())
            assert "written reason" in status_text.lower()

            # Switch to Historical Deleted tab and verify deleted secret is shown clearly.
            await click_visible(pilot, "#tab_exposures")
            await pilot.pause(0.05)
            detail_text = str(app.screen.query_one("#finding_detail", Static).render())
            assert "does not revoke" in detail_text.lower()
            assert "UNVERIFIED" in detail_text

            # Return and test ReportScreen path-traversal rejection.
            await pilot.press("escape")
            await pilot.pause(0.05)
            await click_visible(pilot, "#open_report")
            await pilot.pause(0.05)
            assert isinstance(app.screen, ReportScreen)
            app.screen.query_one("#rep_base", Input).value = "../../outside"
            await click_visible(pilot, "#exp_json")
            await pilot.pause(0.05)
            rep_status = str(app.screen.query_one("#rep_status", Static).render())
            assert "invalid filename" in rep_status.lower()
            assert not (tmp_path.parent / "outside.json").exists()

    asyncio.run(exercise())
