# SENTINEL — Project Status

Last updated: 2026-12-20

## Environment
- OS: Windows (PowerShell 5.1)
- Path: C:\Users\amaan\Documents\DOCUMENTS-REPO\Sentinel
- Remote: https://github.com/wani-amaan/Sentinel.git (main)
- Python: 3.14.2 (pip 26.3.1, pytest 9.2.0, venv)
- Node.js: v26.14.0 (npm 12.2.3)
- Git: 2.56.1.windows.2

## Completed
- [x] Repository initialized and pushed to GitHub (origin/main)
- [x] Monorepo directory structure and SPDX license metadata in pyproject.toml
- [x] Core data models and enums (packages/shared/models.py) with severity vs confidence separation
- [x] Secret redaction, keyed HMAC-SHA256 fingerprinting, and log redaction filter (packages/shared/security.py)
- [x] Shannon entropy calculator and character-set classifier with short-sample caveats (packages/detectors/entropy.py)
- [x] Modular YAML rules across AWS, GitHub, Google, Slack, Stripe, private keys, generic credentials, and exclusions
- [x] RuleRegistry loader and SignatureDetector (single-line and multiline, no silent dropping)
- [x] Context analyzer (packages/detectors/context.py) adjusting confidence transparently
- [x] Python AST analyzer (packages/detectors/python_ast.py)
- [x] Core filesystem scanner & multi-signal correlator (packages/engine/scanner.py)
- [x] Safe Git forensics (packages/git_analysis/forensics.py): staged/unstaged diffs, streaming commit history, deletion/reappearance tracking, branch mapping
- [x] Baseline & human review suppression store (packages/intelligence/baseline.py) storing keyed HMAC fingerprints only
- [x] Built-in educational concepts, documentation search, and safe guided next actions (packages/intelligence/education.py)

## In Progress
- [ ] Phase 3A: Redacted report exporters (JSON, SARIF 2.1.0, Markdown, offline HTML)

## Remaining Phases
- [ ] Phase 3B: Discoverable CLI (`sentinel scan`, `report`, `baseline`, `rules`, `docs`, `doctor`, `config`) with rich contextual `--help`
- [ ] Phase 3C: Interactive TUI launched by bare `sentinel` (home menu, optional first-run onboarding, contextual explanations, keyboard shortcuts, searchable docs)
- [ ] Phase 3D: FastAPI + SQLite + Alembic backend service
- [ ] Phase 4: Next.js + TypeScript web console (editorial light theme, real API data)
- [ ] Phase 5: Repository comparison, CI/CD integrations, synthetic benchmark corpus (Precision/Recall/F1), full documentation & security review

## Architectural Decisions
1. Zero-bloat core engine: stdlib dataclasses/enums + PyYAML only.
2. Explicit package-dir mapping for clean editable installs on Python 3.14.
3. No raw secret persistence; keyed HMAC-SHA256 fingerprints everywhere.
4. No silent suppression; baselines require an explicit written reason.
5. Safe Git execution via argument lists (shell=False) and streaming stdout parsing.
6. Test-first commit gate: code is always tested before committing and pushing.

## Known Limitations
- AST analysis covers Python only; other languages use signature, entropy, and context analysis.
- Reports, CLI/TUI, API, and web console are being implemented in Phases 3–4.

## Test Results
- 32 passed in 3.11s (all unit and integration tests including real Git history forensics).
