"""Security invariants and regression tests across scanner, Git, exports, and API."""

import json
import subprocess
import threading
from pathlib import Path

from fastapi.testclient import TestClient

from sentinel_api.main import create_app
from sentinel_engine.scanner import SentinelScanner
from sentinel_reporting.exporters import render_html, render_json, render_markdown, render_sarif


def _synthetic_gh_token() -> str:
    return "gh" + "p_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gF9eD8c"


def test_raw_secret_never_appears_in_results_or_exports(tmp_path: Path) -> None:
    secret = _synthetic_gh_token()
    target = tmp_path / "app.py"
    target.write_text(f'GITHUB_TOKEN = "{secret}"\n', encoding="utf-8")

    result = SentinelScanner().scan_path(tmp_path)
    assert result.summary.findings_count >= 1

    rendered_outputs = [
        json.dumps(result.to_dict()),
        render_json(result),
        render_markdown(result),
        render_html(result),
        render_sarif(result),
    ]
    for output in rendered_outputs:
        assert secret not in output


def test_raw_secret_never_persisted_to_sqlite(tmp_path: Path) -> None:
    repo = tmp_path / "sample_repo"
    repo.mkdir()
    secret = _synthetic_gh_token()
    (repo / "config.py").write_text(f'TOKEN = "{secret}"\n', encoding="utf-8")

    db_path = tmp_path / "sentinel_sec.db"
    client = TestClient(create_app(db_path=db_path))

    created = client.post("/api/repositories", json={"path": str(repo), "name": "sample"})
    assert created.status_code == 201
    repo_id = created.json()["id"]

    scanned = client.post(
        "/api/scans",
        json={"repository_id": repo_id, "scope": "working_tree", "include_history": False},
    )
    assert scanned.status_code == 201
    assert scanned.json()["summary"]["findings_count"] >= 1

    raw_bytes = db_path.read_bytes()
    assert secret.encode("utf-8") not in raw_bytes


def test_prefixed_secret_assignment_regression(tmp_path: Path) -> None:
    sample = tmp_path / "docs.md"
    val = "v9K2mP7qR4tW8xY3zB6nM1cD5fG0hJ2k"
    sample.write_text(f'EXAMPLE_API_KEY = "{val}"\n', encoding="utf-8")

    result = SentinelScanner().scan_path(tmp_path)
    assert any(f.rule_id == "generic.secret_assignment" for f in result.findings)


def test_preset_cancel_event_marks_cancelled(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    cancel = threading.Event()
    cancel.set()

    result = SentinelScanner().scan_path(tmp_path, cancel_event=cancel)
    assert result.cancelled is True


def test_git_branch_name_no_shell_injection(tmp_path: Path) -> None:
    repo = tmp_path / "git_safe"
    repo.mkdir()
    marker = tmp_path / "pwned_marker.txt"

    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True, shell=False)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, shell=False)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, shell=False)

    # Filename with harmless punctuation valid on Windows; verifies shell=False handling
    (repo / "notes & info.txt").write_text("hello world\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, shell=False)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", f"msg & echo x > {marker}"], check=True, shell=False)

    db_path = tmp_path / "git_safe.db"
    client = TestClient(create_app(db_path=db_path))
    created = client.post("/api/repositories", json={"path": str(repo), "name": "safe"})
    assert created.status_code == 201
    scanned = client.post(
        "/api/scans",
        json={"repository_id": created.json()["id"], "scope": "full", "include_history": True},
    )
    assert scanned.status_code == 201
    assert not marker.exists()
