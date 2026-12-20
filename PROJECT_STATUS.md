# SENTINEL — Project Status

Last updated: 2026-12-20

## Environment
- OS: Windows (PowerShell)
- Path: C:\Users\amaan\Documents\DOCUMENTS-REPO\Sentinel
- Python: 3.14.2 (pip 25.3, venv)
- Node.js: v26.14.0 (npm 12.2.3)
- Git: 2.56.1.windows.2

## Completed
- [x] Repository initialized on main
- [x] Monorepo directory structure (apps/, packages/, rules/, tests/, docs/, scripts/)
- [x] pyproject.toml with decoupled core vs cli/tui/api/dev extras
- [x] .gitignore, LICENSE, README.md, SECURITY.md, CONTRIBUTING.md

## In Progress
- [ ] Phase 1: Core models, redaction, keyed HMAC fingerprinting, Shannon entropy, modular YAML rules, initial scanner & unit tests

## Remaining Phases
- [ ] Phase 2: Context analysis, Python AST analysis, candidate correlation, risk/confidence model, Git forensics, baselines
- [ ] Phase 3: Discoverable CLI, interactive TUI (sentinel entry point, onboarding, contextual help, built-in docs), reports (JSON/SARIF/MD/HTML), FastAPI + SQLite/Alembic backend
- [ ] Phase 4: Next.js + TypeScript web console (editorial light theme, real API data)
- [ ] Phase 5: Repository comparison, CI/CD integrations, synthetic benchmark corpus (Precision/Recall/F1), full documentation & security review

## Architectural Decisions
1. Zero-bloat core engine: Core packages use stdlib dataclasses/enums + PyYAML, keeping CLI/engine fast and independent of API/web dependencies.
2. Explicit package-dir mapping: Preserves the apps/ and packages/ directory tree while installing cleanly via pip install -e . on Python 3.14.
3. Discoverability first: Running sentinel with no arguments launches an interactive TUI with progressive disclosure, optional onboarding, contextual explanations, keyboard shortcuts, and searchable built-in docs.
4. Honest reporting: No fabricated metrics, confidence calibration caveats documented, and removal from working tree always distinguished from credential revocation.

## Known Limitations
- Core scanning modules are not yet implemented (Phase 1 starts next).

## Test Results
- Not yet run (test suite begins in Phase 1).
