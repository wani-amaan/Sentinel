"""Safe Git subprocess forensics and historical exposure timeline analysis."""

from sentinel_git_analysis.forensics import (
    GitAnalysisError,
    GitCommitRef,
    GitExposure,
    GitNotARepositoryError,
    HistoryScanResult,
    analyze_git_history,
    enrich_findings_with_history,
    get_repo_root,
    is_git_repository,
    scan_git_diff,
    scope_label,
)

__all__ = [
    "GitAnalysisError",
    "GitCommitRef",
    "GitExposure",
    "GitNotARepositoryError",
    "HistoryScanResult",
    "analyze_git_history",
    "enrich_findings_with_history",
    "get_repo_root",
    "is_git_repository",
    "scan_git_diff",
    "scope_label",
]
