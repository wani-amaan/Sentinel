"""Safe, non-destructive Git pre-commit hook rendering and installation."""

import os
import stat
import subprocess
from pathlib import Path

HOOK_MARKER = "# SENTINEL_PRE_COMMIT_HOOK_V1"
VALID_FAIL_ON = frozenset({"none", "low", "medium", "high", "critical"})


class HookInstallError(RuntimeError):
    """Raised when a Git hook cannot be safely installed or removed."""


def render_pre_commit_hook(fail_on: str = "high") -> str:
    """Render a POSIX shell pre-commit hook compatible with Linux, macOS, and Git Bash."""
    threshold = fail_on.strip().lower()
    if threshold not in VALID_FAIL_ON:
        raise ValueError(f"Invalid fail_on threshold: {fail_on!r}")

    return "\n".join(
        [
            "#!/usr/bin/env sh",
            HOOK_MARKER,
            "# Installed by SENTINEL. Remove safely with uninstall_pre_commit_hook().",
            "set -eu",
            "",
            'if [ -x ".venv/Scripts/sentinel.exe" ]; then',
            '  SENTINEL_BIN=".venv/Scripts/sentinel.exe"',
            'elif [ -x ".venv/bin/sentinel" ]; then',
            '  SENTINEL_BIN=".venv/bin/sentinel"',
            "elif command -v sentinel >/dev/null 2>&1; then",
            '  SENTINEL_BIN="sentinel"',
            "else",
            '  echo "SENTINEL: executable not found; install sentinel-sec or activate .venv." >&2',
            "  exit 1",
            "fi",
            "",
            f'exec "$SENTINEL_BIN" scan . --staged --fail-on {threshold}',
            "",
        ]
    )


def _resolve_hooks_dir(repo_path: Path) -> Path:
    proc = subprocess.run(
        ["git", "-C", str(repo_path), "rev-parse", "--git-path", "hooks"],
        capture_output=True,
        text=True,
        check=False,
        shell=False,
    )
    if proc.returncode != 0:
        raise HookInstallError(f"Not a Git repository: {repo_path}")
    raw = proc.stdout.strip()
    hooks_dir = Path(raw)
    if not hooks_dir.is_absolute():
        hooks_dir = repo_path / hooks_dir
    return hooks_dir


def install_pre_commit_hook(
    repo_path: str | Path,
    *,
    fail_on: str = "high",
    force: bool = False,
) -> Path:
    """Install the SENTINEL staged-diff pre-commit hook without clobbering foreign hooks."""
    target_repo = Path(repo_path).resolve()
    hooks_dir = _resolve_hooks_dir(target_repo)
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    if hook_path.exists() and not force:
        existing = hook_path.read_text(encoding="utf-8", errors="ignore")
        if HOOK_MARKER not in existing:
            raise HookInstallError(
                f"Existing pre-commit hook at {hook_path} is not managed by SENTINEL. "
                "Pass force=True to overwrite it."
            )

    content = render_pre_commit_hook(fail_on=fail_on)
    hook_path.write_text(content, encoding="utf-8", newline="\n")

    if os.name != "nt":
        current = hook_path.stat().st_mode
        hook_path.chmod(current | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    return hook_path


def uninstall_pre_commit_hook(repo_path: str | Path) -> bool:
    """Remove the pre-commit hook only if it contains the SENTINEL marker."""
    target_repo = Path(repo_path).resolve()
    hooks_dir = _resolve_hooks_dir(target_repo)
    hook_path = hooks_dir / "pre-commit"

    if not hook_path.exists():
        return False

    existing = hook_path.read_text(encoding="utf-8", errors="ignore")
    if HOOK_MARKER not in existing:
        raise HookInstallError(
            f"Refusing to delete unmanaged pre-commit hook at {hook_path}."
        )

    hook_path.unlink()
    return True
