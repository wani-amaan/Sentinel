"""Integration tests for the FastAPI + SQLite SENTINEL backend."""

from __future__ import annotations

from pathlib import Path
import subprocess

from fastapi.testclient import TestClient

from sentinel_api.main import create_app


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        shell=False,
        check=True,
        capture_output=True,
        text=True,
    )


def test_api_end_to_end_repo_scan_findings_history_reports_and_redaction(tmp_path: Path) -> None:
    db_path = tmp_path / "state" / "test.db"
    client = TestClient(create_app(db_path=db_path))

    # Health & empty overview (no fabricated data)
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["rules_loaded"] >= 18

    empty_ov = client.get("/api/overview").json()
    assert empty_ov["repositories_count"] == 0
    assert empty_ov["unresolved_count"] == 0

    # Reject non-existent path
    bad_repo = client.post("/api/repositories", json={"path": str(tmp_path / "missing")})
    assert bad_repo.status_code == 400

    # Create a real synthetic Git repo
    repo_dir = tmp_path / "sample-repo"
    repo_dir.mkdir()
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.name", "Sentinel Test")
    _git(repo_dir, "config", "user.email", "test@example.invalid")

    gh_tok = "gh" + "p_" + ("A1b2C3d4E5f6" * 3)
    (repo_dir / "config.py").write_text(f'GITHUB_TOKEN = "{gh_tok}"\n', encoding="utf-8")
    _git(repo_dir, "add", "config.py")
    _git(repo_dir, "commit", "-m", "initial commit")

    reg = client.post("/api/repositories", json={"path": str(repo_dir), "name": "sample-repo"})
    assert reg.status_code == 201
    repo_id = reg.json()["id"]
    assert reg.json()["is_git_repo"] is True

    # Full scan including Git history
    scan_res = client.post(
        "/api/scans",
        json={"repository_id": repo_id, "scope": "full", "include_history": True},
    )
    assert scan_res.status_code == 201
    scan_id = scan_res.json()["id"]
    assert scan_res.json()["summary"]["findings_count"] == 1

    # Findings list & redaction guarantee
    findings_res = client.get("/api/findings", params={"q": "github", "repository_id": repo_id})
    assert findings_res.status_code == 200
    assert gh_tok not in findings_res.text
    items = findings_res.json()["items"]
    assert len(items) == 1
    fid = items[0]["id"]

    # Finding detail includes linked Git exposure
    detail_res = client.get(f"/api/findings/{fid}")
    assert detail_res.status_code == 200
    assert gh_tok not in detail_res.text
    assert detail_res.json()["git_exposure"] is not None

    # Suppressing status requires explicit reason
    bad_patch = client.patch(
        f"/api/findings/{fid}/status",
        json={"status": "false_positive", "reason": "   "},
    )
    assert bad_patch.status_code == 400

    good_patch = client.patch(
        f"/api/findings/{fid}/status",
        json={"status": "false_positive", "reason": "Synthetic test token.", "reviewed_by": "amaan"},
    )
    assert good_patch.status_code == 200
    assert good_patch.json()["suppressed"] is True

    # Overview reflects resolved/suppressed count honestly
    ov = client.get("/api/overview").json()
    assert ov["repositories_count"] == 1
    assert ov["unresolved_count"] == 0
    assert ov["suppressed_count"] == 1

    # History, rules, docs, reports, settings
    assert len(client.get("/api/history").json()) == 1
    assert len(client.get("/api/rules").json()) >= 18
    assert len(client.get("/api/docs", params={"q": "entropy"}).json()) >= 1

    sarif_res = client.get(f"/api/reports/{scan_id}", params={"format": "sarif"})
    assert sarif_res.status_code == 200
    assert gh_tok not in sarif_res.text
    assert '"version": "2.1.0"' in sarif_res.text

    html_res = client.get(f"/api/reports/{scan_id}", params={"format": "html"})
    assert html_res.status_code == 200
    assert gh_tok not in html_res.text

    set_res = client.put("/api/settings/theme", json={"value": "dark"})
    assert set_res.status_code == 200
    assert set_res.json()["theme"] == "dark"

    # Delete cascades cleanly
    del_res = client.delete(f"/api/repositories/{repo_id}")
    assert del_res.status_code == 200
    assert client.get("/api/repositories").json() == []
