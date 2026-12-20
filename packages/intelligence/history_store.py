"""Persistent local SQLite scan-history store shared by CLI, TUI, and API.

Uses Python's standard-library sqlite3 against the exact schema defined in
apps/api/database.py (repositories, scans, findings, git_exposures, settings).
Privacy guarantee: stores only redacted previews, redacted context snippets,
and keyed HMAC fingerprints — never raw credential values.
"""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Sequence

from sentinel_shared.models import (
    ConfidenceLevel,
    DetectionMethod,
    DetectionSignal,
    ExposureStatus,
    Finding,
    FindingStatus,
    Location,
    ScanError,
    ScanResult,
    ScanScope,
    ScanSummary,
    Severity,
    VerificationStatus,
    count_findings_by_severity,
    utc_now_iso,
)
from sentinel_shared.security import find_repo_state_dir


_SCHEMA_DDL = """
CREATE TABLE IF NOT EXISTS repositories (
    id VARCHAR(32) PRIMARY KEY NOT NULL,
    name VARCHAR(200) NOT NULL,
    path VARCHAR(1024) UNIQUE NOT NULL,
    is_git_repo BOOLEAN NOT NULL DEFAULT 0,
    created_at VARCHAR(64) NOT NULL,
    last_scanned_at VARCHAR(64)
);

CREATE TABLE IF NOT EXISTS scans (
    id VARCHAR(32) PRIMARY KEY NOT NULL,
    repository_id VARCHAR(32) NOT NULL,
    scope VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL,
    started_at VARCHAR(64) NOT NULL,
    completed_at VARCHAR(64),
    files_discovered INTEGER NOT NULL DEFAULT 0,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    files_skipped_binary INTEGER NOT NULL DEFAULT 0,
    files_skipped_size INTEGER NOT NULL DEFAULT 0,
    files_skipped_excluded INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    findings_by_severity_json TEXT NOT NULL,
    errors_json TEXT NOT NULL DEFAULT '[]',
    elapsed_seconds FLOAT NOT NULL DEFAULT 0.0,
    cancelled BOOLEAN NOT NULL DEFAULT 0,
    error_message TEXT,
    FOREIGN KEY(repository_id) REFERENCES repositories(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_scans_repository_id ON scans (repository_id);

CREATE TABLE IF NOT EXISTS findings (
    id VARCHAR(64) PRIMARY KEY NOT NULL,
    scan_id VARCHAR(32) NOT NULL,
    repository_id VARCHAR(32) NOT NULL,
    finding_code VARCHAR(32) NOT NULL,
    fingerprint VARCHAR(128) NOT NULL,
    rule_id VARCHAR(128) NOT NULL,
    title VARCHAR(256) NOT NULL,
    provider VARCHAR(64) NOT NULL,
    category VARCHAR(64) NOT NULL,
    severity VARCHAR(32) NOT NULL,
    confidence VARCHAR(32) NOT NULL,
    confidence_score FLOAT NOT NULL,
    redacted_value VARCHAR(256) NOT NULL,
    file_path VARCHAR(1024) NOT NULL,
    line_number INTEGER NOT NULL,
    column_start INTEGER NOT NULL,
    column_end INTEGER NOT NULL,
    variable_name VARCHAR(128),
    context_snippet TEXT NOT NULL DEFAULT '',
    signals_json TEXT NOT NULL DEFAULT '[]',
    explanation TEXT NOT NULL,
    remediation TEXT NOT NULL,
    status VARCHAR(32) NOT NULL,
    verification_status VARCHAR(32) NOT NULL,
    first_seen_commit VARCHAR(64),
    latest_seen_commit VARCHAR(64),
    in_working_tree BOOLEAN NOT NULL DEFAULT 1,
    suppressed BOOLEAN NOT NULL DEFAULT 0,
    suppression_reason TEXT,
    reviewed_by VARCHAR(128),
    created_at VARCHAR(64) NOT NULL,
    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY(repository_id) REFERENCES repositories(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_findings_scan_id ON findings (scan_id);
CREATE INDEX IF NOT EXISTS ix_findings_repository_id ON findings (repository_id);
CREATE INDEX IF NOT EXISTS ix_findings_finding_code ON findings (finding_code);
CREATE INDEX IF NOT EXISTS ix_findings_fingerprint ON findings (fingerprint);
CREATE INDEX IF NOT EXISTS ix_findings_rule_id ON findings (rule_id);
CREATE INDEX IF NOT EXISTS ix_findings_severity ON findings (severity);
CREATE INDEX IF NOT EXISTS ix_findings_status ON findings (status);

CREATE TABLE IF NOT EXISTS git_exposures (
    id VARCHAR(64) PRIMARY KEY NOT NULL,
    scan_id VARCHAR(32) NOT NULL,
    repository_id VARCHAR(32) NOT NULL,
    fingerprint VARCHAR(128) NOT NULL,
    rule_id VARCHAR(128) NOT NULL,
    first_seen_commit VARCHAR(64) NOT NULL,
    first_seen_date VARCHAR(64) NOT NULL,
    first_seen_author VARCHAR(200) NOT NULL,
    latest_seen_commit VARCHAR(64) NOT NULL,
    latest_seen_date VARCHAR(64) NOT NULL,
    affected_commits_json TEXT NOT NULL DEFAULT '[]',
    affected_branches_json TEXT NOT NULL DEFAULT '[]',
    file_paths_json TEXT NOT NULL DEFAULT '[]',
    in_working_tree BOOLEAN NOT NULL DEFAULT 1,
    was_deleted BOOLEAN NOT NULL DEFAULT 0,
    reappeared BOOLEAN NOT NULL DEFAULT 0,
    exposure_note TEXT NOT NULL,
    FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY(repository_id) REFERENCES repositories(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_git_exposures_scan_id ON git_exposures (scan_id);
CREATE INDEX IF NOT EXISTS ix_git_exposures_repository_id ON git_exposures (repository_id);
CREATE INDEX IF NOT EXISTS ix_git_exposures_fingerprint ON git_exposures (fingerprint);

CREATE TABLE IF NOT EXISTS settings (
    key VARCHAR(128) PRIMARY KEY NOT NULL,
    value_json TEXT NOT NULL,
    updated_at VARCHAR(64) NOT NULL
);
"""

_SUPPRESSING_STATUSES = frozenset(
    {
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.RESOLVED,
    }
)


class HistoryStoreError(RuntimeError):
    """Raised when persistent SQLite scan history cannot be read or written."""


@dataclass(slots=True, frozen=True)
class ScanHistoryEntry:
    """Lightweight summary row for browsing persisted scans across restarts."""

    scan_id: str
    repository_id: str
    repository_name: str
    repository_path: str
    scope: ScanScope
    status: str
    started_at: str
    completed_at: str
    files_discovered: int
    files_scanned: int
    findings_count: int
    findings_by_severity: dict[str, int]
    error_count: int
    exposures_count: int
    elapsed_seconds: float
    cancelled: bool


@dataclass(slots=True, frozen=True)
class StoredGitExposure:
    """Schema-compatible exposure record reloaded from SQLite."""

    fingerprint: str
    rule_id: str
    first_seen_commit: str
    first_seen_date: str
    first_seen_author: str
    latest_seen_commit: str
    latest_seen_date: str
    affected_commits: tuple[dict[str, str], ...]
    affected_branches: tuple[str, ...]
    file_paths: tuple[str, ...]
    in_working_tree: bool
    was_deleted: bool
    reappeared: bool
    exposure_note: str
    exposure_status: ExposureStatus = ExposureStatus.CURRENT_AND_HISTORICAL

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "first_seen_commit": self.first_seen_commit,
            "first_seen_date": self.first_seen_date,
            "first_seen_author": self.first_seen_author,
            "latest_seen_commit": self.latest_seen_commit,
            "latest_seen_date": self.latest_seen_date,
            "affected_commits": [dict(c) for c in self.affected_commits],
            "affected_branches": list(self.affected_branches),
            "file_paths": list(self.file_paths),
            "in_working_tree": self.in_working_tree,
            "was_deleted": self.was_deleted,
            "reappeared": self.reappeared,
            "exposure_status": self.exposure_status.value,
            "exposure_note": self.exposure_note,
        }


def default_history_db_path(target_path: str | Path) -> Path:
    """Return the shared .sentinel/sentinel.db path for a target repository."""
    return find_repo_state_dir(Path(target_path)) / "sentinel.db"


def _repo_id_for_path(normalized_path: str) -> str:
    digest = hashlib.sha256(normalized_path.encode("utf-8")).hexdigest()[:12].upper()
    return f"REP-{digest}"


def _derive_exposure_status(
    *,
    scope: ScanScope,
    first_seen_commit: str | None,
    latest_seen_commit: str | None,
    in_working_tree: bool,
    exposure_row: sqlite3.Row | None,
) -> ExposureStatus:
    if exposure_row is not None:
        if bool(exposure_row["reappeared"]):
            return ExposureStatus.REAPPEARED
        if bool(exposure_row["was_deleted"]) or not bool(exposure_row["in_working_tree"]):
            return ExposureStatus.HISTORICAL_DELETED
        return ExposureStatus.CURRENT_AND_HISTORICAL
    if scope == ScanScope.STAGED:
        return ExposureStatus.STAGED_INDEX
    if scope == ScanScope.UNSTAGED:
        return ExposureStatus.UNSTAGED_DIFF
    if first_seen_commit or latest_seen_commit:
        return (
            ExposureStatus.CURRENT_AND_HISTORICAL
            if in_working_tree
            else ExposureStatus.HISTORICAL_DELETED
        )
    return ExposureStatus.CURRENT_ONLY


def _exposure_status_from_flags(
    *,
    in_working_tree: bool,
    was_deleted: bool,
    reappeared: bool,
) -> ExposureStatus:
    if reappeared:
        return ExposureStatus.REAPPEARED
    if was_deleted or not in_working_tree:
        return ExposureStatus.HISTORICAL_DELETED
    return ExposureStatus.CURRENT_AND_HISTORICAL


def _serialize_exposure_commits(commits: Sequence[Any]) -> list[dict[str, str]]:
    serialized: list[dict[str, str]] = []
    for item in commits:
        if hasattr(item, "to_dict"):
            serialized.append(dict(item.to_dict()))
        elif isinstance(item, dict):
            serialized.append({str(k): str(v) for k, v in item.items()})
    return serialized


def _detect_git_repo(path: Path) -> bool:
    check_dir = path if path.is_dir() else path.parent
    return any((cand / ".git").exists() for cand in (check_dir, *check_dir.parents))


class ScanHistoryStore:
    """Transactional SQLite store compatible with SENTINEL API and Alembic migrations."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
        conn.executescript(_SCHEMA_DDL)
        return conn

    def save_scan(
        self,
        result: ScanResult,
        exposures: Sequence[Any] = (),
        *,
        error_message: str | None = None,
    ) -> str:
        """Persist a ScanResult, its redacted findings, and Git exposures atomically."""
        resolved_target = Path(result.target_path).resolve()
        norm_path = str(resolved_target)
        repo_name = resolved_target.name or norm_path
        is_git = _detect_git_repo(resolved_target)
        now_iso = utc_now_iso()
        status_text = "cancelled" if result.cancelled else ("failed" if error_message else "completed")
        severity_counts = count_findings_by_severity(result.findings)
        errors_payload = [e.to_dict() for e in result.errors]

        try:
            with closing(self._connect()) as conn:
                with conn:
                    existing_repo = conn.execute(
                        "SELECT id FROM repositories WHERE path = ?",
                        (norm_path,),
                    ).fetchone()
                    if existing_repo is not None:
                        repo_id = str(existing_repo["id"])
                        conn.execute(
                            """
                            UPDATE repositories
                            SET name = ?, is_git_repo = ?, last_scanned_at = ?
                            WHERE id = ?
                            """,
                            (repo_name[:200], int(is_git), result.completed_at or now_iso, repo_id),
                        )
                    else:
                        repo_id = _repo_id_for_path(norm_path)
                        conn.execute(
                            """
                            INSERT INTO repositories (id, name, path, is_git_repo, created_at, last_scanned_at)
                            VALUES (?, ?, ?, ?, ?, ?)
                            """,
                            (repo_id, repo_name[:200], norm_path, int(is_git), now_iso, result.completed_at or now_iso),
                        )

                    # Replace previous scan payload with same scan_id cleanly.
                    conn.execute("DELETE FROM scans WHERE id = ?", (result.scan_id,))
                    conn.execute(
                        """
                        INSERT INTO scans (
                            id, repository_id, scope, status, started_at, completed_at,
                            files_discovered, files_scanned, files_skipped_binary,
                            files_skipped_size, files_skipped_excluded, error_count,
                            findings_count, findings_by_severity_json, errors_json,
                            elapsed_seconds, cancelled, error_message
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            result.scan_id[:32],
                            repo_id,
                            result.scope.value,
                            status_text,
                            result.started_at,
                            result.completed_at,
                            result.summary.files_discovered,
                            result.summary.files_scanned,
                            result.summary.files_skipped_binary,
                            result.summary.files_skipped_size,
                            result.summary.files_skipped_excluded,
                            len(result.errors),
                            len(result.findings),
                            json.dumps(severity_counts),
                            json.dumps(errors_payload),
                            float(result.summary.elapsed_seconds),
                            int(result.cancelled),
                            error_message,
                        ),
                    )

                    seen_row_ids: set[str] = set()
                    for idx, finding in enumerate(result.findings):
                        base_row_id = f"{result.scan_id[:20]}:{finding.finding_id[:32]}"
                        row_id = base_row_id
                        if row_id in seen_row_ids:
                            row_id = f"{result.scan_id[:16]}:{idx}:{finding.finding_id[:24]}"
                        seen_row_ids.add(row_id)

                        conn.execute(
                            """
                            INSERT INTO findings (
                                id, scan_id, repository_id, finding_code, fingerprint,
                                rule_id, title, provider, category, severity, confidence,
                                confidence_score, redacted_value, file_path, line_number,
                                column_start, column_end, variable_name, context_snippet,
                                signals_json, explanation, remediation, status,
                                verification_status, first_seen_commit, latest_seen_commit,
                                in_working_tree, suppressed, suppression_reason,
                                reviewed_by, created_at
                            )
                            VALUES (
                                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                            )
                            """,
                            (
                                row_id[:64],
                                result.scan_id[:32],
                                repo_id,
                                finding.finding_id[:32],
                                finding.fingerprint[:128],
                                finding.rule_id[:128],
                                finding.title[:256],
                                finding.provider[:64],
                                finding.category[:64],
                                finding.severity.value,
                                finding.confidence.value,
                                float(finding.confidence_score),
                                finding.redacted_value[:256],
                                finding.location.file_path.replace("\\", "/")[:1024],
                                int(finding.location.line_number),
                                int(finding.location.column_start),
                                int(finding.location.column_end),
                                finding.location.variable_name[:128]
                                if finding.location.variable_name
                                else None,
                                finding.location.context_snippet,
                                json.dumps([s.to_dict() for s in finding.signals]),
                                finding.explanation,
                                finding.remediation,
                                finding.status.value,
                                finding.verification_status.value,
                                finding.first_seen_commit[:64]
                                if finding.first_seen_commit
                                else None,
                                finding.latest_seen_commit[:64]
                                if finding.latest_seen_commit
                                else None,
                                int(finding.in_working_tree),
                                int(finding.suppressed),
                                finding.suppression_reason,
                                None,
                                result.completed_at or now_iso,
                            ),
                        )

                    for idx, exp in enumerate(exposures):
                        fp = str(getattr(exp, "fingerprint", ""))
                        fp_hash = hashlib.sha256(fp.encode("utf-8")).hexdigest()[:20].upper()
                        exp_row_id = f"{result.scan_id[:20]}:{fp_hash}:{idx}"[:64]
                        commits = _serialize_exposure_commits(getattr(exp, "affected_commits", ()))
                        branches = [str(b) for b in getattr(exp, "affected_branches", ())]
                        paths = [str(p).replace("\\", "/") for p in getattr(exp, "file_paths", ())]
                        conn.execute(
                            """
                            INSERT INTO git_exposures (
                                id, scan_id, repository_id, fingerprint, rule_id,
                                first_seen_commit, first_seen_date, first_seen_author,
                                latest_seen_commit, latest_seen_date,
                                affected_commits_json, affected_branches_json,
                                file_paths_json, in_working_tree, was_deleted,
                                reappeared, exposure_note
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                exp_row_id,
                                result.scan_id[:32],
                                repo_id,
                                fp[:128],
                                str(getattr(exp, "rule_id", ""))[:128],
                                str(getattr(exp, "first_seen_commit", ""))[:64],
                                str(getattr(exp, "first_seen_date", ""))[:64],
                                str(getattr(exp, "first_seen_author", ""))[:200],
                                str(getattr(exp, "latest_seen_commit", ""))[:64],
                                str(getattr(exp, "latest_seen_date", ""))[:64],
                                json.dumps(commits),
                                json.dumps(branches),
                                json.dumps(paths),
                                int(bool(getattr(exp, "in_working_tree", False))),
                                int(bool(getattr(exp, "was_deleted", False))),
                                int(bool(getattr(exp, "reappeared", False))),
                                str(getattr(exp, "exposure_note", "")),
                            ),
                        )
        except sqlite3.Error as exc:
            raise HistoryStoreError(
                f"Failed to persist scan '{result.scan_id}' to '{self.db_path}': {exc}"
            ) from exc

        return result.scan_id

    def list_scans(
        self,
        *,
        repo_path: str | Path | None = None,
        limit: int = 50,
    ) -> list[ScanHistoryEntry]:
        """List recent scans ordered newest-first."""
        if limit <= 0:
            return []
        try:
            with closing(self._connect()) as conn:
                if repo_path is not None:
                    norm_path = str(Path(repo_path).resolve())
                    rows = conn.execute(
                        """
                        SELECT s.*, r.name AS repo_name, r.path AS repo_path,
                               (SELECT COUNT(*) FROM git_exposures g WHERE g.scan_id = s.id) AS exposures_count
                        FROM scans s
                        JOIN repositories r ON r.id = s.repository_id
                        WHERE r.path = ?
                        ORDER BY s.started_at DESC, s.id DESC
                        LIMIT ?
                        """,
                        (norm_path, int(limit)),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT s.*, r.name AS repo_name, r.path AS repo_path,
                               (SELECT COUNT(*) FROM git_exposures g WHERE g.scan_id = s.id) AS exposures_count
                        FROM scans s
                        JOIN repositories r ON r.id = s.repository_id
                        ORDER BY s.started_at DESC, s.id DESC
                        LIMIT ?
                        """,
                        (int(limit),),
                    ).fetchall()
        except sqlite3.Error as exc:
            raise HistoryStoreError(
                f"Failed to list scan history from '{self.db_path}': {exc}"
            ) from exc

        entries: list[ScanHistoryEntry] = []
        for row in rows:
            try:
                sev_map = json.loads(row["findings_by_severity_json"])
                if not isinstance(sev_map, dict):
                    sev_map = {}
            except (json.JSONDecodeError, TypeError):
                sev_map = {}
            try:
                scope = ScanScope(row["scope"])
            except ValueError:
                scope = ScanScope.WORKING_TREE
            entries.append(
                ScanHistoryEntry(
                    scan_id=str(row["id"]),
                    repository_id=str(row["repository_id"]),
                    repository_name=str(row["repo_name"]),
                    repository_path=str(row["repo_path"]),
                    scope=scope,
                    status=str(row["status"]),
                    started_at=str(row["started_at"]),
                    completed_at=str(row["completed_at"] or row["started_at"]),
                    files_discovered=int(row["files_discovered"]),
                    files_scanned=int(row["files_scanned"]),
                    findings_count=int(row["findings_count"]),
                    findings_by_severity={str(k): int(v) for k, v in sev_map.items()},
                    error_count=int(row["error_count"]),
                    exposures_count=int(row["exposures_count"]),
                    elapsed_seconds=float(row["elapsed_seconds"]),
                    cancelled=bool(row["cancelled"]),
                )
            )
        return entries

    def load_scan(self, scan_id: str) -> tuple[ScanResult, tuple[StoredGitExposure, ...]]:
        """Reload a persisted ScanResult and its Git exposures from SQLite."""
        try:
            with closing(self._connect()) as conn:
                scan_row = conn.execute(
                    """
                    SELECT s.*, r.path AS repo_path
                    FROM scans s
                    JOIN repositories r ON r.id = s.repository_id
                    WHERE s.id = ?
                    """,
                    (scan_id,),
                ).fetchone()
                if scan_row is None:
                    raise HistoryStoreError(f"Scan '{scan_id}' was not found in history.")

                finding_rows = conn.execute(
                    "SELECT * FROM findings WHERE scan_id = ? ORDER BY file_path ASC, line_number ASC, id ASC",
                    (scan_id,),
                ).fetchall()
                exposure_rows = conn.execute(
                    "SELECT * FROM git_exposures WHERE scan_id = ? ORDER BY first_seen_date ASC, id ASC",
                    (scan_id,),
                ).fetchall()
        except sqlite3.Error as exc:
            raise HistoryStoreError(
                f"Failed to load scan '{scan_id}' from '{self.db_path}': {exc}"
            ) from exc

        try:
            scope = ScanScope(scan_row["scope"])
        except ValueError:
            scope = ScanScope.WORKING_TREE

        exp_by_fp: dict[str, sqlite3.Row] = {str(r["fingerprint"]): r for r in exposure_rows}
        exposures: list[StoredGitExposure] = []
        for erow in exposure_rows:
            commits_raw = _safe_json_list(erow["affected_commits_json"])
            branches_raw = _safe_json_list(erow["affected_branches_json"])
            paths_raw = _safe_json_list(erow["file_paths_json"])
            in_wt = bool(erow["in_working_tree"])
            was_del = bool(erow["was_deleted"])
            reapp = bool(erow["reappeared"])
            exposures.append(
                StoredGitExposure(
                    fingerprint=str(erow["fingerprint"]),
                    rule_id=str(erow["rule_id"]),
                    first_seen_commit=str(erow["first_seen_commit"]),
                    first_seen_date=str(erow["first_seen_date"]),
                    first_seen_author=str(erow["first_seen_author"]),
                    latest_seen_commit=str(erow["latest_seen_commit"]),
                    latest_seen_date=str(erow["latest_seen_date"]),
                    affected_commits=tuple(
                        {str(k): str(v) for k, v in c.items()}
                        for c in commits_raw
                        if isinstance(c, dict)
                    ),
                    affected_branches=tuple(str(b) for b in branches_raw),
                    file_paths=tuple(str(p) for p in paths_raw),
                    in_working_tree=in_wt,
                    was_deleted=was_del,
                    reappeared=reapp,
                    exposure_note=str(erow["exposure_note"]),
                    exposure_status=_exposure_status_from_flags(
                        in_working_tree=in_wt,
                        was_deleted=was_del,
                        reappeared=reapp,
                    ),
                )
            )

        findings: list[Finding] = []
        for frow in finding_rows:
            signals_list: list[DetectionSignal] = []
            for sdict in _safe_json_list(frow["signals_json"]):
                if not isinstance(sdict, dict):
                    continue
                try:
                    method = DetectionMethod(str(sdict.get("method", "signature")))
                except ValueError:
                    method = DetectionMethod.SIGNATURE
                signals_list.append(
                    DetectionSignal(
                        method=method,
                        signal_id=str(sdict.get("signal_id", "")),
                        label=str(sdict.get("label", "")),
                        detail=str(sdict.get("detail", "")),
                        weight=float(sdict.get("weight", 0.0)),
                        metadata=dict(sdict.get("metadata", {}))
                        if isinstance(sdict.get("metadata"), dict)
                        else {},
                    )
                )

            in_wt = bool(frow["in_working_tree"])
            exp_row = exp_by_fp.get(str(frow["fingerprint"]))
            findings.append(
                Finding(
                    finding_id=str(frow["finding_code"]),
                    fingerprint=str(frow["fingerprint"]),
                    rule_id=str(frow["rule_id"]),
                    title=str(frow["title"]),
                    provider=str(frow["provider"]),
                    category=str(frow["category"]),
                    severity=Severity(str(frow["severity"])),
                    confidence=ConfidenceLevel(str(frow["confidence"])),
                    confidence_score=float(frow["confidence_score"]),
                    redacted_value=str(frow["redacted_value"]),
                    location=Location(
                        file_path=str(frow["file_path"]),
                        line_number=int(frow["line_number"]),
                        column_start=int(frow["column_start"]),
                        column_end=int(frow["column_end"]),
                        variable_name=frow["variable_name"],
                        context_snippet=str(frow["context_snippet"]),
                    ),
                    signals=tuple(signals_list),
                    explanation=str(frow["explanation"]),
                    remediation=str(frow["remediation"]),
                    status=FindingStatus(str(frow["status"])),
                    verification_status=VerificationStatus(str(frow["verification_status"])),
                    first_seen_commit=frow["first_seen_commit"],
                    latest_seen_commit=frow["latest_seen_commit"],
                    in_working_tree=in_wt,
                    suppressed=bool(frow["suppressed"]),
                    suppression_reason=frow["suppression_reason"],
                    exposure_status=_derive_exposure_status(
                        scope=scope,
                        first_seen_commit=frow["first_seen_commit"],
                        latest_seen_commit=frow["latest_seen_commit"],
                        in_working_tree=in_wt,
                        exposure_row=exp_row,
                    ),
                )
            )

        errors: list[ScanError] = []
        for edict in _safe_json_list(scan_row["errors_json"]):
            if not isinstance(edict, dict):
                continue
            errors.append(
                ScanError(
                    path=str(edict.get("path", "")),
                    error_type=str(edict.get("error_type", "error")),
                    message=str(edict.get("message", "")),
                    recoverable=bool(edict.get("recoverable", True)),
                )
            )

        # Always recompute severity counts from loaded findings so summary never diverges.
        summary = ScanSummary(
            files_discovered=int(scan_row["files_discovered"]),
            files_scanned=int(scan_row["files_scanned"]),
            files_skipped_binary=int(scan_row["files_skipped_binary"]),
            files_skipped_size=int(scan_row["files_skipped_size"]),
            files_skipped_excluded=int(scan_row["files_skipped_excluded"]),
            error_count=len(errors),
            findings_count=len(findings),
            findings_by_severity=count_findings_by_severity(findings),
            elapsed_seconds=float(scan_row["elapsed_seconds"]),
        )
        result = ScanResult(
            scan_id=str(scan_row["id"]),
            target_path=str(scan_row["repo_path"]),
            scope=scope,
            started_at=str(scan_row["started_at"]),
            completed_at=str(scan_row["completed_at"] or scan_row["started_at"]),
            findings=tuple(findings),
            errors=tuple(errors),
            summary=summary,
            cancelled=bool(scan_row["cancelled"]),
        )
        return result, tuple(exposures)

    def update_finding_status(
        self,
        scan_id: str,
        finding_code: str,
        status: FindingStatus,
        reason: str,
        *,
        reviewed_by: str = "",
        propagate_fingerprint: bool = False,
    ) -> int:
        """Persist human triage status on a stored finding (optionally across same fingerprint)."""
        is_suppressed = status in _SUPPRESSING_STATUSES
        cleaned_reason = reason.strip()
        if is_suppressed and not cleaned_reason:
            raise ValueError(
                f"Status '{status.value}' requires an explicit explanation reason."
            )
        supp_reason = cleaned_reason if is_suppressed else (cleaned_reason or None)
        reviewer = reviewed_by.strip() or None

        try:
            with closing(self._connect()) as conn:
                with conn:
                    if propagate_fingerprint:
                        target = conn.execute(
                            "SELECT repository_id, fingerprint FROM findings WHERE scan_id = ? AND finding_code = ?",
                            (scan_id, finding_code),
                        ).fetchone()
                        if target is None:
                            return 0
                        cur = conn.execute(
                            """
                            UPDATE findings
                            SET status = ?, suppressed = ?, suppression_reason = ?, reviewed_by = ?
                            WHERE repository_id = ? AND fingerprint = ?
                            """,
                            (
                                status.value,
                                int(is_suppressed),
                                supp_reason,
                                reviewer,
                                str(target["repository_id"]),
                                str(target["fingerprint"]),
                            ),
                        )
                        return int(cur.rowcount)

                    cur = conn.execute(
                        """
                        UPDATE findings
                        SET status = ?, suppressed = ?, suppression_reason = ?, reviewed_by = ?
                        WHERE scan_id = ? AND finding_code = ?
                        """,
                        (
                            status.value,
                            int(is_suppressed),
                            supp_reason,
                            reviewer,
                            scan_id,
                            finding_code,
                        ),
                    )
                    return int(cur.rowcount)
        except sqlite3.Error as exc:
            raise HistoryStoreError(
                f"Failed to update finding '{finding_code}' in scan '{scan_id}': {exc}"
            ) from exc


def _safe_json_list(raw: Any) -> list[Any]:
    if not raw:
        return []
    try:
        parsed = json.loads(str(raw))
    except (json.JSONDecodeError, TypeError):
        return []
    return parsed if isinstance(parsed, list) else []
