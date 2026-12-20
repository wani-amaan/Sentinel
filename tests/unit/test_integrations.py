"""Unit tests for safe Git pre-commit hook installation and removal."""

import subprocess
from pathlib import Path

import pytest

from sentinel_integrations import (
    HOOK_MARKER,
    HookInstallError,
    install_pre_commit_hook,
    render_pre_commit_hook,
    uninstall_pre_commit_hook,
)


def _init_git_repo(path: Path) -> None:
    subprocess.run(["git", "init", str(path)], check=True, capture_output=True, shell=False)


def test_render_pre_commit_hook_validates_threshold() -> None:
    script = render_pre_commit_hook("critical")
    assert HOOK_MARKER in script
    assert "--staged --fail-on critical" in script
    with pytest.raises(ValueError):
        render_pre_commit_hook("invalid_level")


def test_install_and_uninstall_sentinel_hook(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)

    hook_path = install_pre_commit_hook(repo, fail_on="high")
    assert hook_path.exists()
    content = hook_path.read_text(encoding="utf-8")
    assert HOOK_MARKER in content
    assert "--fail-on high" in content

    # Re-installing over our own hook succeeds without force
    install_pre_commit_hook(repo, fail_on="medium")
    assert "--fail-on medium" in hook_path.read_text(encoding="utf-8")

    assert uninstall_pre_commit_hook(repo) is True
    assert not hook_path.exists()
    assert uninstall_pre_commit_hook(repo) is False


def test_refuses_to_overwrite_or_delete_foreign_hook(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo)

    foreign = repo / ".git" / "hooks" / "pre-commit"
    foreign.parent.mkdir(parents=True, exist_ok=True)
    foreign.write_text("#!/bin/sh\necho custom hook\n", encoding="utf-8")

    with pytest.raises(HookInstallError):
        install_pre_commit_hook(repo)

    with pytest.raises(HookInstallError):
        uninstall_pre_commit_hook(repo)

    assert "custom hook" in foreign.read_text(encoding="utf-8")

    install_pre_commit_hook(repo, force=True)
    assert HOOK_MARKER in foreign.read_text(encoding="utf-8")
