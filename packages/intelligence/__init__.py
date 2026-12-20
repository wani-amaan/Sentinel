"""Risk classification, confidence calibration, baselines, history, and remediation."""

from sentinel_intelligence.baseline import BaselineEntry, BaselineLoadError, BaselineStore
from sentinel_intelligence.education import (
    DOC_TOPICS,
    DocTopic,
    GuidedAction,
    explain_finding_next_step,
    get_doc,
    list_docs,
    search_docs,
    suggest_next_actions,
)
from sentinel_intelligence.history_store import (
    HistoryStoreError,
    ScanHistoryEntry,
    ScanHistoryStore,
    StoredGitExposure,
    default_history_db_path,
)

__all__ = [
    "BaselineEntry",
    "BaselineLoadError",
    "BaselineStore",
    "DOC_TOPICS",
    "DocTopic",
    "GuidedAction",
    "HistoryStoreError",
    "ScanHistoryEntry",
    "ScanHistoryStore",
    "StoredGitExposure",
    "default_history_db_path",
    "explain_finding_next_step",
    "get_doc",
    "list_docs",
    "search_docs",
    "suggest_next_actions",
]
