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
