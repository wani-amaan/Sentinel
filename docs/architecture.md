# SENTINEL Architecture

SENTINEL follows a modular, local-first, layered architecture where core `packages/*` remain pure Python (stdlib + `PyYAML`).

## Layers

```text
Sentinel/
|-- apps/
|   |-- cli/              # Typer + Rich CLI (`sentinel` subcommands)
|   |-- tui/              # Textual TUI (default `sentinel`, background workers)
|   |-- api/              # FastAPI + SQLAlchemy 2.x + Alembic (optional, schema shared 1:1)
|   `-- web/              # Next.js 16 frontend (optional, untouched in Phases 6-7)
`-- packages/
    |-- shared/           # Models, ExposureStatus, summary invariants, HMAC key manager
    |-- detectors/        # YAML rule loader, signatures, entropy, context, Python AST
    |-- engine/           # Multi-signal SentinelScanner orchestrator
    |-- git_analysis/     # True Git index scanner, diff scanner, history forensics
    |-- intelligence/     # BaselineStore, SQLite ScanHistoryStore, 14 offline docs, guidance
    |-- reporting/        # Redacted HTML, Markdown, JSON, SARIF 2.1.0 exporters
    `-- integrations/     # Safe non-destructive Git pre-commit hook helper
```

## Key Trust & Consistency Invariants

1. **No Raw Secret Storage:** Findings store redacted snippets and domain-separated HMAC-SHA256 fingerprints only.
2. **Single-Source Summary Integrity:** `count_findings_by_severity()`, `recompute_scan_summary()`, and `rebuild_scan_result()` in `packages/shared/models.py` guarantee displayed counts always match actual loaded findings across scans, baseline suppression, and SQLite reload.
3. **True Git Index Scanning:** `scan_git_index()` inspects exact staged blobs via `git diff --cached --name-status -z --find-renames`, `git cat-file -s :<path>`, and `git show :<path>` (NUL-safe, `shell=False`, binary/size guarded).
4. **Shared SQLite Persistence:** `ScanHistoryStore` (`packages/intelligence/history_store.py`) uses stdlib `sqlite3` against `.sentinel/sentinel.db`, matching `apps/api/database.py` 1:1 across all 5 tables (`repositories`, `scans`, `findings`, `git_exposures`, `settings`) with foreign keys enabled and parameterized queries.
5. **Fail-Closed Key & Baseline Handling:** `FingerprintKeyManager` redacts key material in `repr`/`str`, writes atomically (`0o600` POSIX + best-effort Windows `icacls` user-only `(R,W)`), rejects corrupt/empty/symlink/directory files, and refuses to silently regenerate a key when `baseline.json` has entries. `BaselineStore.load()` raises `BaselineLoadError` on empty/corrupt/invalid files.
6. **Safe Filename Exports:** `sanitize_report_basename()` blocks path traversal (`..`, `/`, `\`), invalid characters, and Windows reserved device names.
