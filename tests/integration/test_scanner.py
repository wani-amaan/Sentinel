"""Integration tests for end-to-end local scanning, safety guards, and redaction."""

from __future__ import annotations

import threading

from sentinel_engine import ScanConfig, SentinelScanner
from sentinel_shared import ConfidenceLevel, DetectionMethod, Severity


def test_end_to_end_scan_correlates_signals_skips_binary_and_redacts(tmp_path) -> None:
    gh_token = "gh" + "p_" + ("A1b2C3d4E5f6" * 3)
    split_a = "X7y8Z9a0B1c2"
    split_b = "D3e4F5g6H7i8"

    prod_dir = tmp_path / "deploy" / "prod"
    prod_dir.mkdir(parents=True)
    (prod_dir / "settings.py").write_text(
        "\n".join(
            [
                "import os",
                f'GITHUB_TOKEN = "{gh_token}"',
                f'AUTH_TOKEN = "{split_a}" + "{split_b}"',
                "DB_PASS = os.getenv('DB_PASS')",
            ]
        ),
        encoding="utf-8",
    )

    docs_dir = tmp_path / "docs"
    docs_dir.mkdir()
    (docs_dir / "guide.md").write_text(
        'EXAMPLE_API_KEY = "example_placeholder_value_12345"\n',
        encoding="utf-8",
    )

    excluded_dir = tmp_path / ".venv"
    excluded_dir.mkdir()
    (excluded_dir / "ignored.py").write_text(
        f'GITHUB_TOKEN = "{gh_token}"\n',
        encoding="utf-8",
    )

    (tmp_path / "blob.dat").write_bytes(b"header\x00binarycontent")
    (tmp_path / "huge.txt").write_text("a" * 5000, encoding="utf-8")

    scanner = SentinelScanner(config=ScanConfig(max_file_bytes=2000))
    result = scanner.scan_path(tmp_path)
    payload = result.to_dict()

    # Zero raw secret leakage anywhere in serialized output.
    serialized = str(payload)
    assert gh_token not in serialized
    assert (split_a + split_b) not in serialized

    assert result.cancelled is False
    assert result.summary.files_skipped_binary == 1
    assert result.summary.files_skipped_size == 1
    assert result.summary.files_skipped_excluded >= 1

    gh_findings = [f for f in result.findings if f.rule_id == "github.personal_access_token"]
    assert len(gh_findings) == 1
    gh_f = gh_findings[0]
    assert gh_f.severity == Severity.CRITICAL
    assert gh_f.confidence == ConfidenceLevel.HIGH
    methods = {s.method for s in gh_f.signals}
    assert DetectionMethod.SIGNATURE in methods
    assert DetectionMethod.CONTEXT in methods
    assert DetectionMethod.AST in methods

    # Concatenated token caught by AST analysis without duplicating safe env var.
    ast_findings = [f for f in result.findings if f.rule_id == "ast.python.sensitive_literal"]
    assert len(ast_findings) == 1
    assert all(f.location.variable_name != "DB_PASS" for f in result.findings)

    # Doc placeholder stays visible with lowered confidence rather than dropped.
    doc_findings = [f for f in result.findings if f.location.file_path == "docs/guide.md"]
    assert len(doc_findings) == 1
    assert doc_findings[0].confidence == ConfidenceLevel.LOW


def test_scanner_supports_cancellation(tmp_path) -> None:
    for i in range(5):
        (tmp_path / f"file_{i}.py").write_text(f"X = {i}\n", encoding="utf-8")

    cancel = threading.Event()
    cancel.set()

    result = SentinelScanner().scan_path(tmp_path, cancel_event=cancel)
    assert result.cancelled is True
    assert result.summary.files_scanned == 0


def test_scanner_handles_broken_python_syntax_without_crashing(tmp_path) -> None:
    (tmp_path / "broken.py").write_text("def oops(:\n  pass\n", encoding="utf-8")
    result = SentinelScanner().scan_path(tmp_path)
    assert result.summary.files_scanned == 1
    assert any(e.error_type == "PythonParseWarning" for e in result.errors)
