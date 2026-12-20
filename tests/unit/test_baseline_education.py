"""Unit tests for baseline persistence, suppression rules, and built-in docs."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel_engine import SentinelScanner
from sentinel_intelligence import (
    BaselineStore,
    explain_finding_next_step,
    get_doc,
    list_docs,
    search_docs,
    suggest_next_actions,
)
from sentinel_shared import FindingStatus


def test_baseline_requires_reason_and_never_stores_raw_secret(tmp_path: Path) -> None:
    secret = "gh" + "p_" + ("Z9y8X7w6V5u4" * 3)
    target = tmp_path / "app.py"
    target.write_text(f'GITHUB_TOKEN = "{secret}"\n', encoding="utf-8")

    result = SentinelScanner().scan_path(target)
    finding = result.findings[0]

    store = BaselineStore()
    with pytest.raises(ValueError):
        store.record_decision(finding, FindingStatus.FALSE_POSITIVE, "   ")

    store.record_decision(
        finding,
        FindingStatus.FALSE_POSITIVE,
        "Verified synthetic fixture value.",
        reviewed_by="amaan",
    )
    out_file = store.save(tmp_path / "baseline.json")
    raw_json = out_file.read_text(encoding="utf-8")
    assert secret not in raw_json

    loaded = BaselineStore.load(out_file)
    applied, counts = loaded.apply_to_findings(result.findings)
    assert counts["suppressed"] == 1
    assert applied[0].suppressed is True
    assert applied[0].status == FindingStatus.FALSE_POSITIVE
    assert "fixture" in (applied[0].suppression_reason or "")
    assert loaded.filter_new_findings(result.findings) == []


def test_education_docs_cover_required_concepts_and_search() -> None:
    required = {
        "shannon_entropy",
        "credential_signatures",
        "detection_confidence",
        "security_severity",
        "false_positives",
        "git_historical_exposure",
        "secret_rotation",
        "repository_baselines",
    }
    ids = {t.topic_id for t in list_docs()}
    assert required <= ids

    assert get_doc("shannon_entropy") is not None
    hits = search_docs("rotation history")
    assert hits
    assert any(h.topic_id in ("secret_rotation", "git_historical_exposure") for h in hits)


def test_guided_actions_reflect_real_scan_results(tmp_path: Path) -> None:
    clean_file = tmp_path / "clean.py"
    clean_file.write_text("VALUE = 42\n", encoding="utf-8")
    clean_result = SentinelScanner().scan_path(clean_file)
    clean_actions = suggest_next_actions(clean_result)
    assert any("history" in a.command for a in clean_actions)

    secret = "sk_" + "live_" + ("9z8Y7x6W5v4U3t2S1r0Q9p8O")
    dirty_file = tmp_path / "billing.py"
    dirty_file.write_text(f'STRIPE_KEY = "{secret}"\n', encoding="utf-8")
    dirty_result = SentinelScanner().scan_path(dirty_file)
    dirty_actions = suggest_next_actions(dirty_result)
    assert any("report" in a.command for a in dirty_actions)
    assert "rotate" in explain_finding_next_step(dirty_result.findings[0]).lower()
