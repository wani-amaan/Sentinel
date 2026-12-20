# Contributing to SENTINEL

## Engineering Rules

- Keep the core engine (`packages/`) independent from the API and web frontend.
- Add unit tests alongside every detector, rule, and analysis module.
- Use synthetic test credentials only — never commit live secrets.
- Every finding must explain what signals triggered it and distinguish detection confidence from security severity.
- Update `PROJECT_STATUS.md` at meaningful milestones.

## Commit Style

- `feat:` new functionality
- `fix:` bug fix
- `test:` tests or fixtures
- `docs:` documentation updates
- `chore:` scaffolding, tooling, configuration

## Running Checks

    .\.venv\Scripts\Activate.ps1
    pytest

## Phase 7 Checklist

- Keep core `packages/*` dependency-free beyond stdlib and `PyYAML`.
- Never commit real credentials or local `.sentinel/` state files (`.sentinel/fingerprint.key`, `.sentinel/sentinel.db`).
- Run `pytest -v` (currently 63 tests), `sentinel scan apps --fail-on high`, `sentinel scan packages --fail-on high`, and `scripts/benchmark.py` before pushing.
- Assemble synthetic secrets dynamically in tests/benchmarks so push protection stays clean.
- Use pure ASCII characters in PowerShell-generated Markdown/CLI titles to avoid Windows codepage `?` artifacts.
