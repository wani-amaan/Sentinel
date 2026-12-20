# SENTINEL Architecture

SENTINEL is a local-first, modular secret detection and exposure intelligence platform. All core scanning, redaction, fingerprinting, Git analysis, reporting, and education logic lives in pure Python packages under `packages/`, decoupled from every user interface under `apps/`.

## Repository Layout

    packages/
      shared/          Data models, enums, redaction, HMAC-SHA256 fingerprinting
      detectors/       YAML signature loader, Shannon entropy, context analysis, Python AST
      engine/          Safe filesystem traversal, multi-signal correlation, dedup, cancellation
      git_analysis/    Non-shell Git diff & history forensics, branch/deletion tracking
      intelligence/    HMAC baseline store & built-in educational docs catalog
      reporting/       JSON, SARIF 2.1.0, Markdown, and HTML-escaped offline exporters
      integrations/    Safe, non-destructive Git pre-commit hook helper

    apps/
      cli/             Discoverable Typer + Rich CLI and structured help catalog
      tui/             Interactive Textual workspace with onboarding & progressive disclosure
      api/             FastAPI + SQLAlchemy 2.x + Alembic SQLite backend
      web/             Next.js 16 + React + TypeScript + Tailwind editorial console

    rules/
      providers/       Modular provider & private-key YAML rules
      generic/         Generic credential assignment, URL, JWT, and bearer rules
      exclusions/      Default directory, extension, placeholder, and test-path policies

    scripts/
      benchmark.py     Synthetic runtime-assembled accuracy and throughput benchmark

    tests/
      unit/            Fast unit tests across core detectors, security, and integrations
      integration/     Scanner, Git forensics, CLI, API, migrations, and security regressions

## Privacy & Security Boundaries

- No raw secrets are persisted in findings, baselines, SQLite databases, logs, or exported reports.
- Deduplication and baseline tracking use domain-separated keyed HMAC-SHA256 fingerprints (`sentinel:v1:`).
- Git subprocesses execute exclusively with argument lists and `shell=False`.
- Filesystem scanning enforces `follow_symlinks=False`, null-byte binary skipping, file size limits, and path-traversal guards.
- HTML reports escape all untrusted repository strings via `html.escape(..., quote=True)`.
