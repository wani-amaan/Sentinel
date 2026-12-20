# SENTINEL — Project Status

Last updated: 2026-12-20

## Environment
- OS: Windows (PowerShell 5.1)
- Path: C:\Users\amaan\Documents\DOCUMENTS-REPO\Sentinel
- Remote: https://github.com/wani-amaan/Sentinel.git (main)
- Python: 3.14.2 (pip 26.3.1, pytest 9.2.0, typer 0.29.5, rich 15.0.0, textual 8.2.8, venv)
- Node.js: v26.14.0 (npm 12.2.3)
- Git: 2.56.1.windows.2

## Completed
- [x] Repository initialized and pushed to GitHub (origin/main)
- [x] Monorepo directory structure and SPDX license metadata in pyproject.toml
- [x] Core data models and enums (packages/shared/models.py) with severity vs confidence separation
- [x] Secret redaction, keyed HMAC-SHA256 fingerprinting, and log redaction filter (packages/shared/security.py)
- [x] Shannon entropy calculator and character-set classifier with short-sample caveats (packages/detectors/entropy.py)
- [x] Modular YAML rules (18 rules across AWS, GitHub, Google, Slack, Stripe, private keys, generic credentials) + exclusions
- [x] RuleRegistry loader and SignatureDetector (single-line and multiline, no silent dropping)
- [x] Context analyzer (packages/detectors/context.py) adjusting confidence transparently
- [x] Python AST analyzer (packages/detectors/python_ast.py)
- [x] Core filesystem scanner & multi-signal correlator (packages/engine/scanner.py)
- [x] Safe Git forensics (packages/git_analysis/forensics.py)
- [x] Baseline & human review suppression store (packages/intelligence/baseline.py)
- [x] Built-in educational concepts, documentation search, and safe guided next actions (packages/intelligence/education.py)
- [x] Redacted report exporters: JSON, SARIF 2.1.0, Markdown, and XSS-escaped offline HTML (packages/reporting/exporters.py)
- [x] Discoverable CLI (`apps/cli/main.py`, `help_catalog.py`): scan, report, baseline, rules, docs, doctor, config, help, tui
- [x] Interactive TUI (`apps/tui/app.py`): home menu, 6-step skippable onboarding, live scan runner, findings inspector with progressive disclosure, searchable built-in docs, rules explorer, report exporter, global shortcut modal

## In Progress
- [ ] Phase 3D: FastAPI + SQLAlchemy + SQLite backend service

## Remaining Phases
- [ ] Phase 4: Next.js + TypeScript web console (editorial light theme, real API data)
- [ ] Phase 5: Repository comparison, CI/CD integrations, synthetic benchmark corpus (Precision/Recall/F1), full documentation & security review

## Known Limitations
- AST analysis covers Python only; other languages use signature, entropy, and context analysis.
- Backend API and web console are being implemented next.

## Test Results
- 38 passed (unit + Git forensics + reporting XSS + CLI/TUI integration tests).
