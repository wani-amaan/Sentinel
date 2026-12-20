# SENTINEL Local API Reference

Start the local FastAPI backend from the repository root:

    .\.venv\Scripts\uvicorn.exe sentinel_api.main:app --host 127.0.0.1 --port 8000

CORS is restricted to `http://localhost:3000` and `http://127.0.0.1:3000`. Data is stored locally in `.sentinel/sentinel.db` using SQLAlchemy 2.x (with `PRAGMA foreign_keys=ON`) and Alembic migrations under `apps/api/migrations/`.

## Endpoints

- `GET /api/health` — Service status, version, loaded rule count, database path.
- `GET /api/overview` — Aggregate counts, severity breakdown, scan trends, urgent findings, repository comparison.
- `GET /api/repositories` — List registered local repositories with scan and finding totals.
- `POST /api/repositories` — Register an absolute local directory (`{"path": "...", "name": "..."}`).
- `DELETE /api/repositories/{repository_id}` — Remove repository and cascade-delete associated records.
- `GET /api/scans` — List recorded scans (optional `?repository_id=`).
- `POST /api/scans` — Run a working-tree, staged, unstaged, or full (working tree + Git history) scan.
- `GET /api/findings` — Search, filter (`severity`, `status`, `repository_id`, `q`), sort, and paginate findings.
- `GET /api/findings/{id}` — Full redacted finding detail with evidence signals and Git exposure timeline.
- `PATCH /api/findings/{id}/status` — Update review status (`confirmed`, `false_positive`, `accepted_risk`, `resolved`, `needs_investigation`). Suppressing statuses require an explicit non-empty `reason`.
- `GET /api/history` — Historical Git exposure timelines (optional `?repository_id=`).
- `GET /api/rules` — Metadata for all loaded YAML detection rules.
- `GET /api/docs` / `GET /api/docs/{topic_id}` — Searchable built-in security concepts and operational guides.
- `GET /api/reports/{scan_id}?format=html|markdown|json|sarif` — Export redacted report.
- `GET /api/settings` / `PUT /api/settings/{key}` — Persist UI theme, default thresholds, and scan options.

## Shared SQLite Schema Compatibility (Phase 6)

`apps/api/` and `apps/api/database.py` were kept intact without schema changes. The CLI/TUI `ScanHistoryStore` (`packages/intelligence/history_store.py`) writes directly to the exact same 5-table `.sentinel/sentinel.db` schema (`repositories`, `scans`, `findings`, `git_exposures`, `settings`), verified against SQLAlchemy ORM models in `tests/integration/test_phase6_trust_and_tui.py`.
