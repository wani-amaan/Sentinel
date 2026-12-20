# SENTINEL — Project Status

Last updated: 2026-12-20

## Status Summary

All planned core phases are implemented, verified locally, and committed on `main`:

- **Phase 1 — Foundation & Core Detectors**: Shared models (no raw secret field), redaction, domain-separated HMAC-SHA256 fingerprinting, Shannon entropy, 18 modular YAML rules, context analysis, stdlib Python AST detector, and safe `SentinelScanner`.
- **Phase 2 — Intelligence & Reporting**: Non-shell Git diff/history forensics, HMAC baseline store, 14 built-in educational docs topics, and JSON / SARIF 2.1.0 / Markdown / HTML-escaped exporters.
- **Phase 3 — Interfaces**: Discoverable Typer + Rich CLI, structured help catalog, interactive Textual TUI (6-step skippable onboarding, live scan + cancel, progressive disclosure, `?` shortcuts), and FastAPI + SQLAlchemy 2.x + SQLite backend.
- **Phase 4 — Web Console**: Editorial Next.js 16 + React + TypeScript + Tailwind v4 console (`apps/web/`) connected to the local FastAPI API with light/charcoal-dark theme persistence.
- **Phase 5 — Production Readiness**: Alembic migrations (`0001_initial_schema.py` matching ORM metadata 1:1), GitHub Actions workflow, GitLab CI template, `.pre-commit-hooks.yaml`, safe non-destructive Git pre-commit hook helper (`packages/integrations/hooks.py`), synthetic runtime-assembled benchmark (`scripts/benchmark.py`), security/regression tests, and complete `docs/` + `README.md`.

## Verified Checks

- Python test suite: **48 passed, 1 harmless Starlette warning in 8.18s** (Python 3.14.2, pytest 9.2.0).
- Alembic migrations: `upgrade head` -> metadata/index equality -> `downgrade base` -> `upgrade head` passed.
- Web console: `npm run typecheck` and `npm run build` (Next.js 16.5.3 / Turbopack) passed with 0 errors.
- Self-scan: `apps` **32/32 files, 0 findings (exit 0)**; `packages` **19/19 files, 0 findings (exit 0)**.
- Synthetic benchmark (18 files, 0.0385s, 467.37 files/s): 10/10 exact rule hits; Actionable (M/H) P=1.0000 / R=1.0000 / F1=1.0000; All findings P=0.9091 / R=1.0000 / F1=0.9524.

## Known Minor Notes

- `StarletteDeprecationWarning`: `fastapi.testclient` prefers `httpx2` over `httpx` in the test environment (harmless warning).
- Scanning the entire repo root flags the regex pattern definitions in `rules/providers/private_keys.yaml` and synthetic strings inside `tests/` and `scripts/benchmark.py`. CI scans `apps` and `packages` directly.

## Phase 6 - Trust, Forensics, Persistence & TUI Hardening (Complete)

- **Summary invariant:** Added `ExposureStatus`, `count_findings_by_severity()`, `recompute_scan_summary()`, and `rebuild_scan_result()` to prevent stale severity counts.
- **True Git index scanning:** Added `scan_git_index()` inspecting exact staged blobs via `git diff --cached --name-status -z --find-renames` and `git show :<path>`, wrapping `scan_text()` errors in `ScanError`.
- **Persistent SQLite scan history:** Added stdlib `sqlite3` `ScanHistoryStore` matching `apps/api/database.py` schema 1:1 (5 tables, foreign keys on, parameterized queries, no raw secrets).
- **HMAC key & baseline safety:** Hardened `FingerprintKeyManager` (redacted repr/str, atomic `0o600` write, corrupt/empty checks, refuses silent regeneration when baseline entries exist) and strict `BaselineStore.load()` validation.
- **Historical exposure & CLI/TUI:** Classified `HISTORICAL_DELETED` / `REAPPEARED` / `CURRENT_AND_HISTORICAL` with `UNVERIFIED` revocation notes, added conflicting-flag and fail-closed CLI guards, removed duplicate TUI `Header`, added background workers, Scan History table, expanded Findings Inspector (`Findings` / `Historical Deleted` tabs + custom-reason triage), and `sanitize_report_basename()` traversal checks.
- **Verification:** `58 passed, 1 warning in 17.71s`; self-scans `apps` (32/32) and `packages` (20/20) exit `0` with 0 findings; benchmark 10/10 exact hits (actionable F1 `1.0`).
- **Known limitations:** Windows uses NTFS ACLs instead of POSIX `0o600`; revocation status stays `UNVERIFIED` offline; history diff multiline detection covers PEM blocks; `ScanScreen` bottom buttons scroll slightly past row 40 on smaller terminals.
