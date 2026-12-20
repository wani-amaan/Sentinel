"""Safe Git subprocess forensics and historical exposure timeline analysis."""

from sentinel_git_analysis.forensics import (
    GitAnalysisError,
    GitCommitRef,
    GitExposure,
    GitNotARepositoryError,
    HistoryScanResult,
    StagedIndexEntry,
    analyze_git_history,
    enrich_findings_with_history,
    get_repo_root,
    is_git_repository,
    list_staged_index_entries,
    scan_git_diff,
    scan_git_index,
    scope_label,
)

__all__ = [
    "GitAnalysisError",
    "GitCommitRef",
    "GitExposure",
    "GitNotARepositoryError",
    "HistoryScanResult",
    "StagedIndexEntry",
    "analyze_git_history",
    "enrich_findings_with_history",
    "get_repo_root",
    "is_git_repository",
    "list_staged_index_entries",
    "scan_git_diff",
    "scan_git_index",
    "scope_label",
]
