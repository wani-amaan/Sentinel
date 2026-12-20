# SENTINEL

> **Know what you've exposed.**
> Detect. Understand. Prevent.

SENTINEL is a local-first secret detection, repository security, and exposure intelligence platform. It helps developers discover accidentally exposed credentials, understand why a value was flagged, trace historical exposure in Git, and remediate risks safely.

## Status

Active early development (Phase 1: core engine scaffold). See `PROJECT_STATUS.md` for completed features, active work, and known limitations.

## Architecture

    Sentinel/
      apps/
        cli/            # Discoverable CLI entry point (`sentinel`)
        tui/            # Interactive terminal workspace, onboarding & built-in docs
        api/            # FastAPI backend + SQLite persistence
        web/            # Next.js + TypeScript web console
      packages/
        shared/         # Core models, redaction, keyed HMAC fingerprinting
        detectors/      # Signatures, Shannon entropy, context, AST analysis
        engine/         # Safe traversal, scanning, candidate correlation
        git_analysis/   # Safe Git subprocess forensics & timelines
        intelligence/   # Severity, confidence, baselines, remediation
        reporting/      # Redacted JSON, SARIF, Markdown, HTML exporters
        integrations/   # CI/CD workflows & Git hook helpers
      rules/
        providers/      # Per-provider credential signatures
        generic/        # Generic token & connection string patterns
        exclusions/     # Placeholder & path exclusion guidance
      tests/            # Unit, integration, regression & synthetic fixtures
      docs/             # Architecture, rules, API & security documentation

## Privacy & Local-First Design

- Scans run locally on your machine; source code is never uploaded automatically.
- Normal output, reports, logs, and API responses redact detected values by default.
- Findings use keyed HMAC fingerprints for correlation instead of raw secret persistence.

## Development Setup

    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -e ".[dev]"
    pytest

## License

MIT — see `LICENSE`.
