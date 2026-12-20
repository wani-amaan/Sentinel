# SENTINEL — Project Status

Last updated: 2026-12-20

## Environment
- OS: Windows (PowerShell 5.1)
- Path: C:\Users\amaan\Documents\DOCUMENTS-REPO\Sentinel
- Remote: https://github.com/wani-amaan/Sentinel.git (main)
- Python: 3.14.2 (pytest 9.2.0, typer 0.29.5, rich 15.0.0, textual 8.2.8, fastapi 0.168.3, sqlalchemy 2.1.10, alembic 1.20.1)
- Node.js: v26.14.0 (npm 12.2.3)
- Git: 2.56.1.windows.2

## Completed
- [x] Repository scaffold, core models, redaction, keyed HMAC fingerprinting, log scrubbing
- [x] Shannon entropy detector + charset classifier + statistical short-sample caveats
- [x] 18 modular YAML credential signature rules + exclusions + RuleRegistry + SignatureDetector
- [x] Context analyzer + Python AST analyzer + candidate correlator + safe filesystem scanner
- [x] Safe Git forensics (staged/unstaged diffs, streaming commit history, deletion/reappearance tracking, branch mapping)
- [x] HMAC-fingerprinted baseline store + built-in educational concepts & guided actions
- [x] Redacted report exporters: JSON, SARIF 2.1.0, Markdown, XSS-escaped offline HTML
- [x] Discoverable `sentinel` CLI + comprehensive help catalog + interactive Textual TUI with onboarding & searchable docs
- [x] FastAPI + SQLAlchemy 2.x + SQLite backend (`apps/api/`) with real CRUD, scan persistence, filtering/sorting/pagination, status reviews, Git exposures, downloadable reports, docs/rules/settings endpoints

## In Progress
- [ ] Phase 4: Next.js + TypeScript + Tailwind editorial web console (`apps/web/`)

## Remaining Phases
- [ ] Phase 5: Alembic migrations, CI/CD workflows (GitHub Actions, GitLab CI, pre-commit), synthetic benchmark corpus (Precision/Recall/F1), final docs & security audit

## Known Limitations
- AST analysis covers Python only; other languages use signature, entropy, and context analysis.
- Web console is being built in Phase 4.

## Test Results
- 39 passed, 1 Starlette httpx deprecation warning in 5.77s.
