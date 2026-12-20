# SENTINEL

**Know what you've exposed. Detect. Understand. Prevent.**

SENTINEL is an independent, local-first secret detection, repository security, and exposure intelligence platform. It scans local files, staged/unstaged Git diffs, and historical Git commits while keeping raw secrets out of findings, logs, databases, baselines, and reports.

## Highlights

- **Multi-signal detection**: 18 modular YAML signature rules, Shannon entropy analysis, context inspection, and stdlib Python AST analysis (never executing scanned code).
- **No silent suppression**: Placeholder and low-confidence matches stay visible at reduced confidence; baseline/review suppressions require an explicit reason and keyed HMAC-SHA256 fingerprints.
- **Git historical exposure**: Non-shell (`shell=False`) Git history forensics tracking first/latest commits, deletions, reappearances, and containing branches — with explicit reminders that removal does not revoke credentials.
- **Discoverable interfaces**: Typer + Rich CLI, interactive Textual TUI (with 6-step skippable onboarding, progressive disclosure, and `?` shortcut help), FastAPI + SQLite + Alembic backend, and editorial Next.js 16 web console.
- **Zero fabricated metrics**: Empty states stay empty; no fake telemetry, fake progress bars, or hardcoded demo findings.
- **Safe exports**: Redacted JSON, SARIF 2.1.0, Markdown, and HTML-escaped offline reports.

## Quick Start (Windows PowerShell)

### 1. Python Environment (CLI, TUI, API, Tests)

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install --upgrade pip
    .\.venv\Scripts\python.exe -m pip install -e ".[all]"

### 2. CLI & Interactive TUI

    .\.venv\Scripts\sentinel.exe                     # Opens interactive TUI
    .\.venv\Scripts\sentinel.exe scan .              # Working-tree scan
    .\.venv\Scripts\sentinel.exe scan . --staged     # Staged Git diff additions
    .\.venv\Scripts\sentinel.exe scan . --history    # Include Git commit history
    .\.venv\Scripts\sentinel.exe docs                # Built-in security documentation
    .\.venv\Scripts\sentinel.exe doctor              # Environment and rule check
    .\.venv\Scripts\sentinel.exe help scan           # Detailed manual entry

### 3. Local FastAPI Backend

    .\.venv\Scripts\uvicorn.exe sentinel_api.main:app --host 127.0.0.1 --port 8000

Optional explicit Alembic migration check:

    .\.venv\Scripts\alembic.exe upgrade head

### 4. Web Console (Next.js 16)

In a second terminal:

    Push-Location apps\web
    npm install
    npm run dev
    Pop-Location

Open `http://127.0.0.1:3000`.

### 5. Tests & Synthetic Benchmark

    .\.venv\Scripts\python.exe -m pytest -v
    .\.venv\Scripts\python.exe scripts/benchmark.py

Latest measured results:
- **48/48 pytest tests passed** (1 harmless Starlette `httpx`/`httpx2` warning).
- **Web console** `typecheck` and `next build` passed with 0 errors.
- **Synthetic benchmark** (18 files, 10 pos / 8 neg, 0.0385s, 467.37 files/s): 10/10 exact rule hits; Actionable (M/H) F1 **1.0000**; All findings F1 **0.9524** (1 intentional low-confidence placeholder). See `docs/testing.md` for honest limitations.

## Documentation

- `docs/architecture.md` — Layout and privacy/security boundaries
- `docs/detection-methodology.md` — Signals, correlation, and Git forensics
- `docs/rules.md` — All 18 YAML detection rules
- `docs/cli-and-tui.md` — CLI commands, exit codes, and TUI guide
- `docs/api.md` — Local FastAPI endpoints and SQLite persistence
- `docs/ci-cd.md` — GitHub Actions, GitLab CI, pre-commit, and hook helper
- `docs/testing.md` — Test suite, benchmark results, and self-scan notes
- `SECURITY.md` — Privacy and vulnerability reporting policy

## Honest Limitations

- Detection is local and offline: SENTINEL does **not** perform live network validation against cloud/SaaS providers (`verification_status` remains unverified).
- Only Python has an AST detector today; other languages rely on signatures, entropy, and context analysis.
- The synthetic benchmark covers 18 curated files and does not substitute for evaluation on large real-world repositories.
- Local API mode is intended for single-user desktop use (`127.0.0.1`), not public multi-tenant hosting.

## License

MIT License — see `LICENSE`.
