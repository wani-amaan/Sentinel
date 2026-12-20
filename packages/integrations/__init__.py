"""Developer workflow and CI/CD integrations for SENTINEL."""

from .hooks import (
    HOOK_MARKER,
    HookInstallError,
    install_pre_commit_hook,
    render_pre_commit_hook,
    uninstall_pre_commit_hook,
)

__all__ = [
    "HOOK_MARKER",
    "HookInstallError",
    "install_pre_commit_hook",
    "render_pre_commit_hook",
    "uninstall_pre_commit_hook",
]
