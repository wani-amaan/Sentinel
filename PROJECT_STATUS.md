# SENTINEL — Project Status

Last updated: 2026-12-20

## Environment
- OS: Windows (PowerShell 5.1)
- Path: C:\Users\amaan\Documents\DOCUMENTS-REPO\Sentinel
- Remote: https://github.com/wani-amaan/Sentinel.git (main)
- Python: 3.14.2 (pip 26.3.1, venv)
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
- [x] Python AST analyzer (packages/detectors/python_ast.py) for assignments, dicts, kwargs, concatenation, env lookups
- [x] Core filesystem scanner & multi-signal correlator (packages/engine/scanner.py) with path safety, binary/size limits, and cancellation

## In Progress
- [ ] Phase 2: Git forensics, baseline & suppression store, educational concepts & guided actions

## Remaining Phases
- [ ] Phase 3: Reports (JSON/SARIF/MD/HTML), discoverable CLI, interactive TUI (sentinel entry point, onboarding, contextual help, built-in docs), FastAPI + SQLite/Alembic backend
- [ ] Phase 4: Next.js + TypeScript web console (editorial light theme, real API data)
- [ ] Phase 5: Repository comparison, CI/CD integrations, synthetic benchmark corpus (Precision/Recall/F1), full documentation & security review

## Architectural Decisions
1. Zero-bloat core engine: stdlib dataclasses/enums + PyYAML only.
2. Explicit package-dir mapping for clean editable installs on Python 3.14.
3. No raw secret persistence; Finding has no raw secret field and uses keyed HMAC-SHA256.
4. No silent suppression: low-entropy and placeholder-like rule matches stay visible with metadata flags.
5. Runtime-assembled synthetic test fixtures to avoid triggering GitHub Push Protection.
6. Test-first commit gate: code is always tested before committing and pushing.

## Known Limitations
- AST analysis currently covers Python only; other languages use signature, entropy, and text context analysis.
- Git forensics, CLI/TUI, reports, API, and web console are not yet implemented.

## Test Results
- 27 passed in 0.62s (unit: entropy, shared security, signature detector, context & AST; integration: scanner).
