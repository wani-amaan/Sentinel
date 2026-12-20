# SENTINEL — Project Status

Last updated: 2026-12-20

## Environment
- OS: Windows (PowerShell 5.1)
- Path: C:\Users\amaan\Documents\DOCUMENTS-REPO\Sentinel
- Python: 3.14.2 (pip 26.3.1, venv)
- Node.js: v26.14.0 (npm 12.2.3)
- Git: 2.56.1.windows.2

## Completed
- [x] Repository initialized on main (root commit afeb4b0)
- [x] Monorepo directory structure and SPDX license metadata in pyproject.toml
- [x] .gitignore, .gitattributes, LICENSE, README.md, SECURITY.md, CONTRIBUTING.md
- [x] Core data models and enums (packages/shared/models.py) with strict severity vs confidence separation
- [x] Secret redaction, keyed HMAC-SHA256 fingerprinting, and log redaction filter (packages/shared/security.py)
- [x] Shannon entropy calculator and character-set classifier with short-sample caveats (packages/detectors/entropy.py)
- [x] Unit tests for shared security helpers and Shannon entropy

## In Progress
- [ ] Phase 1.2: Modular YAML credential signature rules (rules/providers/, rules/generic/, rules/exclusions/) and rule loader/detector

## Remaining Phases
- [ ] Phase 1.3: Core scanning engine (safe file traversal, binary/size limits, redaction, cancellation)
- [ ] Phase 2: Context analysis, Python AST analysis, candidate correlation, risk/confidence model, Git forensics, baselines
- [ ] Phase 3: Discoverable CLI, interactive TUI (sentinel entry point, onboarding, contextual help, built-in docs), reports (JSON/SARIF/MD/HTML), FastAPI + SQLite/Alembic backend
- [ ] Phase 4: Next.js + TypeScript web console (editorial light theme, real API data)
- [ ] Phase 5: Repository comparison, CI/CD integrations, synthetic benchmark corpus (Precision/Recall/F1), full documentation & security review

## Architectural Decisions
1. Zero-bloat core engine: Core packages use stdlib dataclasses/enums + PyYAML, keeping CLI/engine fast and independent of API/web dependencies.
2. Explicit package-dir mapping: Preserves the apps/ and packages/ directory tree while installing cleanly via pip install -e . on Python 3.14.
3. No raw secret persistence: Finding dataclass has no raw secret field; correlation uses keyed HMAC-SHA256.
4. Discoverability first: Running sentinel with no arguments will launch an interactive TUI with progressive disclosure, optional onboarding, contextual explanations, keyboard shortcuts, and searchable built-in docs.

## Known Limitations
- Signature rules, AST/context analyzers, Git forensics, CLI/TUI, API, and web console are not yet implemented.

## Test Results
- Phase 1.1 unit tests recorded on next pytest run.
