# CI/CD and Pre-Commit Integrations

## GitHub Actions

`.github/workflows/sentinel.yml` runs on pushes and pull requests to `main`:

1. Installs `sentinel-sec[all]` and runs the full `pytest` suite.
2. Smoke-tests Alembic migrations (`upgrade head` -> `downgrade base` -> `upgrade head`).
3. Scans `apps` and `packages` separately (producing SARIF 2.1.0 artifacts) so rule regex definitions in `rules/` and synthetic test fixtures do not cause false self-scan failures.
4. Installs `apps/web` dependencies with `npm ci`, runs `npm run typecheck`, and verifies `npm run build`.

## GitLab CI

A ready-to-copy template lives at `docs/integrations/gitlab-ci.yml`.

## Pre-Commit Framework

`.pre-commit-hooks.yaml` defines the `sentinel-staged` hook running:

    sentinel scan . --staged --fail-on high

## Local Git Pre-Commit Hook Helper

`packages/integrations/hooks.py` provides safe, non-destructive installation and removal backed by the `# SENTINEL_PRE_COMMIT_HOOK_V1` marker:

    from sentinel_integrations import install_pre_commit_hook, uninstall_pre_commit_hook

    install_pre_commit_hook(".", fail_on="high")
    uninstall_pre_commit_hook(".")

Existing custom hooks are never overwritten unless `force=True`, and unmanaged hooks are never deleted.

## Phase 6-7 Verification Note

CI continues to scan `apps` and `packages` separately (avoiding self-matches on `rules/providers/private_keys.yaml` and synthetic `tests/` fixtures). The CLI now rejects conflicting flags (`--staged`/`--unstaged`/`--history`) and fails closed with exit code `2` on missing/corrupt HMAC keys (when a baseline exists) or corrupt baselines.
