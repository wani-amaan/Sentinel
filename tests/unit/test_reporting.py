"""Unit and security tests for JSON, SARIF, Markdown, and HTML report exporters."""

from __future__ import annotations

import json
from pathlib import Path

from sentinel_engine import SentinelScanner
from sentinel_reporting import SupportedFormat, export_report, render_html
from sentinel_shared import (
    ConfidenceLevel,
    DetectionMethod,
    DetectionSignal,
    Finding,
    Location,
    ScanResult,
    ScanScope,
    ScanSummary,
    Severity,
)


def test_all_report_formats_redact_secrets_and_write_files(tmp_path: Path) -> None:
    gh_tok = "gh" + "p_" + ("A1b2C3d4E5f6" * 3)
    src = tmp_path / "app.py"
    src.write_text(f'GITHUB_TOKEN = "{gh_tok}"\n', encoding="utf-8")

    scanner = SentinelScanner()
    result = scanner.scan_path(src)

    for fmt, ext in (
        (SupportedFormat.JSON, "json"),
        (SupportedFormat.SARIF, "sarif"),
        (SupportedFormat.MARKDOWN, "md"),
        (SupportedFormat.HTML, "html"),
    ):
        out_path = tmp_path / f"report.{ext}"
        rendered = export_report(
            result,
            fmt,
            output_path=out_path,
            rules=scanner.registry.rules,
        )
        assert out_path.exists()
        assert gh_tok not in rendered

        if fmt == SupportedFormat.JSON:
            parsed = json.loads(rendered)
            assert parsed["scan"]["summary"]["findings_count"] == 1
        elif fmt == SupportedFormat.SARIF:
            sarif = json.loads(rendered)
            assert sarif["version"] == "2.1.0"
            assert len(sarif["runs"][0]["results"]) == 1
            assert "sentinelHmacV1" in sarif["runs"][0]["results"][0]["partialFingerprints"]
        elif fmt == SupportedFormat.MARKDOWN:
            assert "SENTINEL Security Scan Report" in rendered
            assert result.findings[0].finding_id in rendered
        elif fmt == SupportedFormat.HTML:
            assert "<!doctype html>" in rendered
            assert "#F7F7F4" in rendered


def test_html_report_escapes_untrusted_repository_strings() -> None:
    xss = "<script>alert('xss')</script>"
    finding = Finding(
        finding_id="SNT-TESTXSS",
        fingerprint="hmac-sha256:abc",
        rule_id="test.xss",
        title=f"Title {xss}",
        provider="test",
        category="generic_secret",
        severity=Severity.HIGH,
        confidence=ConfidenceLevel.MEDIUM,
        confidence_score=0.55,
        redacted_value="tok[redacted:10 chars]",
        location=Location(
            file_path=f"dir/{xss}.py",
            line_number=1,
            column_start=1,
            column_end=10,
            context_snippet=f'TOKEN = "{xss}"',
        ),
        signals=(
            DetectionSignal(
                method=DetectionMethod.SIGNATURE,
                signal_id="sig.test",
                label="Test",
                detail=f"Detail {xss}",
                weight=0.5,
            ),
        ),
        explanation=f"Explanation {xss}",
        remediation="Rotate if real.",
    )
    scan = ScanResult(
        scan_id="SCN-XSS",
        target_path="repo",
        scope=ScanScope.WORKING_TREE,
        started_at="2026-12-20T00:00:00+00:00",
        completed_at="2026-12-20T00:00:01+00:00",
        findings=(finding,),
        errors=(),
        summary=ScanSummary(1, 1, 0, 0, 0, 0, 1, {"high": 1}, 0.01),
    )

    rendered = render_html(scan)
    assert "<script>" not in rendered
    assert "&lt;script&gt;" in rendered
