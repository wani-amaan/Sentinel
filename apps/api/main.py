"""FastAPI backend service exposing SENTINEL's real core scanning engine."""

from dataclasses import replace
import json
import os
from pathlib import Path
from typing import Any, Optional
import uuid

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from sentinel_api.database import (
    FindingRow,
    GitExposureRow,
    RepositoryRow,
    ScanRow,
    SettingRow,
    build_session_factory,
)
from sentinel_api.schemas import (
    FindingStatusUpdateRequest,
    RepositoryCreate,
    ScanCreateRequest,
    SettingUpdateRequest,
)
from sentinel_detectors.rules import RuleRegistry
from sentinel_engine import ScanConfig, SentinelScanner
from sentinel_git_analysis import (
    GitAnalysisError,
    GitCommitRef,
    GitExposure,
    analyze_git_history,
    enrich_findings_with_history,
    is_git_repository,
    scan_git_diff,
)
from sentinel_intelligence import (
    explain_finding_next_step,
    get_doc,
    list_docs,
    search_docs,
)
from sentinel_reporting import SupportedFormat, export_report
from sentinel_shared import (
    ConfidenceLevel,
    DetectionMethod,
    DetectionSignal,
    Finding,
    FindingStatus,
    FingerprintKeyManager,
    Location,
    SEVERITY_ORDER,
    ScanError,
    ScanResult,
    ScanScope,
    ScanSummary,
    Severity,
    VerificationStatus,
    utc_now_iso,
)


_SUPPRESSING_STATUSES = {
    FindingStatus.FALSE_POSITIVE.value,
    FindingStatus.ACCEPTED_RISK.value,
    FindingStatus.RESOLVED.value,
}

_DEFAULT_SETTINGS: dict[str, Any] = {
    "theme": "light",
    "default_max_file_bytes": 2 * 1024 * 1024,
    "default_fail_on": "high",
    "include_ast": True,
    "retention_days": 90,
}

_REPORT_MEDIA_TYPES = {
    SupportedFormat.JSON: ("application/json", "json"),
    SupportedFormat.SARIF: ("application/sarif+json", "sarif"),
    SupportedFormat.MARKDOWN: ("text/markdown; charset=utf-8", "md"),
    SupportedFormat.HTML: ("text/html; charset=utf-8", "html"),
}


def _default_db_path() -> Path:
    env_path = os.getenv("SENTINEL_DB_PATH")
    if env_path:
        return Path(env_path).resolve()
    return (Path.cwd() / ".sentinel" / "sentinel.db").resolve()


def _row_to_finding(row: FindingRow) -> Finding:
    raw_signals = json.loads(row.signals_json or "[]")
    signals = tuple(
        DetectionSignal(
            method=DetectionMethod(s["method"]),
            signal_id=s["signal_id"],
            label=s["label"],
            detail=s["detail"],
            weight=float(s["weight"]),
            metadata=s.get("metadata", {}),
        )
        for s in raw_signals
    )
    return Finding(
        finding_id=row.finding_code,
        fingerprint=row.fingerprint,
        rule_id=row.rule_id,
        title=row.title,
        provider=row.provider,
        category=row.category,
        severity=Severity(row.severity),
        confidence=ConfidenceLevel(row.confidence),
        confidence_score=row.confidence_score,
        redacted_value=row.redacted_value,
        location=Location(
            file_path=row.file_path,
            line_number=row.line_number,
            column_start=row.column_start,
            column_end=row.column_end,
            variable_name=row.variable_name,
            context_snippet=row.context_snippet,
        ),
        signals=signals,
        explanation=row.explanation,
        remediation=row.remediation,
        status=FindingStatus(row.status),
        verification_status=VerificationStatus(row.verification_status),
        first_seen_commit=row.first_seen_commit,
        latest_seen_commit=row.latest_seen_commit,
        in_working_tree=row.in_working_tree,
        suppressed=row.suppressed,
        suppression_reason=row.suppression_reason,
    )


def _row_to_exposure(row: GitExposureRow) -> GitExposure:
    commits = tuple(
        GitCommitRef(**c) for c in json.loads(row.affected_commits_json or "[]")
    )
    return GitExposure(
        fingerprint=row.fingerprint,
        rule_id=row.rule_id,
        first_seen_commit=row.first_seen_commit,
        first_seen_date=row.first_seen_date,
        first_seen_author=row.first_seen_author,
        latest_seen_commit=row.latest_seen_commit,
        latest_seen_date=row.latest_seen_date,
        affected_commits=commits,
        affected_branches=tuple(json.loads(row.affected_branches_json or "[]")),
        file_paths=tuple(json.loads(row.file_paths_json or "[]")),
        in_working_tree=row.in_working_tree,
        was_deleted=row.was_deleted,
        reappeared=row.reappeared,
        exposure_note=row.exposure_note,
    )


def _serialize_finding(row: FindingRow, repo_name: str = "") -> dict[str, Any]:
    finding = _row_to_finding(row)
    data = finding.to_dict()
    data["id"] = row.id
    data["scan_id"] = row.scan_id
    data["repository_id"] = row.repository_id
    data["repository_name"] = repo_name
    data["reviewed_by"] = row.reviewed_by
    data["created_at"] = row.created_at
    data["next_step"] = explain_finding_next_step(finding)
    return data


def _serialize_scan(row: ScanRow, repo_name: str = "") -> dict[str, Any]:
    return {
        "id": row.id,
        "repository_id": row.repository_id,
        "repository_name": repo_name,
        "scope": row.scope,
        "status": row.status,
        "started_at": row.started_at,
        "completed_at": row.completed_at,
        "cancelled": row.cancelled,
        "error_message": row.error_message,
        "summary": {
            "files_discovered": row.files_discovered,
            "files_scanned": row.files_scanned,
            "files_skipped_binary": row.files_skipped_binary,
            "files_skipped_size": row.files_skipped_size,
            "files_skipped_excluded": row.files_skipped_excluded,
            "error_count": row.error_count,
            "findings_count": row.findings_count,
            "findings_by_severity": json.loads(row.findings_by_severity_json or "{}"),
            "elapsed_seconds": round(row.elapsed_seconds, 4),
        },
        "errors": json.loads(row.errors_json or "[]"),
    }


def _load_effective_settings(db: Session) -> dict[str, Any]:
    settings = dict(_DEFAULT_SETTINGS)
    for row in db.scalars(select(SettingRow)):
        settings[row.key] = json.loads(row.value_json)
    return settings


def create_app(db_path: Optional[Path] = None) -> FastAPI:
    """Create a FastAPI app wired to a local SQLite database."""
    resolved_db = (db_path or _default_db_path()).resolve()
    engine, session_factory = build_session_factory(resolved_db)
    registry = RuleRegistry.load_from_directory()

    api = FastAPI(
        title="SENTINEL API",
        version="0.1.0",
        description="Local-first secret detection, repository security, and exposure intelligence API.",
    )
    api.state.db_engine = engine
    api.state.db_path = resolved_db

    api.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    @api.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "SENTINEL",
            "version": "0.1.0",
            "mode": "local_desktop",
            "local_first": True,
            "rules_loaded": len(registry.rules),
            "database_path": str(resolved_db),
        }

    @api.get("/api/overview")
    def overview(db: Session = Depends(get_db)) -> dict[str, Any]:
        repos = list(db.scalars(select(RepositoryRow).order_by(RepositoryRow.name)))
        scans = list(db.scalars(select(ScanRow).order_by(desc(ScanRow.started_at))))
        all_findings = list(db.scalars(select(FindingRow).order_by(desc(FindingRow.created_at))))
        exposures = list(db.scalars(select(GitExposureRow).order_by(desc(GitExposureRow.first_seen_date))))
        repo_names = {r.id: r.name for r in repos}

        active_findings = [f for f in all_findings if not f.suppressed]
        by_sev = {sev.value: 0 for sev in Severity}
        for f in active_findings:
            if f.severity in by_sev:
                by_sev[f.severity] += 1

        # Build honest trend points strictly from recorded scans.
        trend_by_day: dict[str, dict[str, Any]] = {}
        for scan in reversed(scans):
            day = scan.started_at[:10]
            bucket = trend_by_day.setdefault(
                day, {"date": day, "discovered": 0, "resolved": 0, "scans": 0}
            )
            bucket["discovered"] += scan.findings_count
            bucket["scans"] += 1
        for f in all_findings:
            if f.status == FindingStatus.RESOLVED.value:
                day = f.created_at[:10]
                bucket = trend_by_day.setdefault(
                    day, {"date": day, "discovered": 0, "resolved": 0, "scans": 0}
                )
                bucket["resolved"] += 1

        # Consistent per-repository comparison using active findings from latest scan.
        repo_comparison = []
        for repo in repos:
            repo_scans = [s for s in scans if s.repository_id == repo.id]
            latest = repo_scans[0] if repo_scans else None
            repo_active = [
                f for f in active_findings
                if f.repository_id == repo.id and (latest is None or f.scan_id == latest.id)
            ]
            repo_exps = [e for e in exposures if e.repository_id == repo.id]
            repo_comparison.append(
                {
                    "repository_id": repo.id,
                    "name": repo.name,
                    "is_git_repo": repo.is_git_repo,
                    "last_scanned_at": repo.last_scanned_at,
                    "latest_scope": latest.scope if latest else None,
                    "unresolved_critical": sum(1 for f in repo_active if f.severity == "critical"),
                    "unresolved_high": sum(1 for f in repo_active if f.severity == "high"),
                    "unresolved_total": len(repo_active),
                    "historical_exposures": len(repo_exps),
                }
            )

        urgent = [
            _serialize_finding(f, repo_names.get(f.repository_id, ""))
            for f in sorted(
                active_findings,
                key=lambda x: (-SEVERITY_ORDER[Severity(x.severity)], -x.confidence_score),
            )[:8]
        ]

        return {
            "repositories_count": len(repos),
            "scans_count": len(scans),
            "unresolved_count": len(active_findings),
            "suppressed_count": len(all_findings) - len(active_findings),
            "unresolved_by_severity": by_sev,
            "recent_scans": [
                _serialize_scan(s, repo_names.get(s.repository_id, "")) for s in scans[:6]
            ],
            "urgent_findings": urgent,
            "trend": list(trend_by_day.values()),
            "repository_comparison": repo_comparison,
            "recent_exposures": [
                {
                    **_row_to_exposure(e).to_dict(),
                    "id": e.id,
                    "repository_id": e.repository_id,
                    "repository_name": repo_names.get(e.repository_id, ""),
                }
                for e in exposures[:6]
            ],
        }

    @api.get("/api/repositories")
    def list_repositories(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
        repos = list(db.scalars(select(RepositoryRow).order_by(RepositoryRow.name)))
        scans = list(db.scalars(select(ScanRow).order_by(desc(ScanRow.started_at))))
        findings = list(db.scalars(select(FindingRow)))
        out = []
        for repo in repos:
            repo_scans = [s for s in scans if s.repository_id == repo.id]
            latest = repo_scans[0] if repo_scans else None
            active_in_latest = [
                f for f in findings
                if f.repository_id == repo.id
                and not f.suppressed
                and (latest is None or f.scan_id == latest.id)
            ]
            out.append(
                {
                    "id": repo.id,
                    "name": repo.name,
                    "path": repo.path,
                    "is_git_repo": repo.is_git_repo,
                    "created_at": repo.created_at,
                    "last_scanned_at": repo.last_scanned_at,
                    "scans_count": len(repo_scans),
                    "unresolved_findings": len(active_in_latest),
                    "unresolved_critical": sum(1 for f in active_in_latest if f.severity == "critical"),
                    "unresolved_high": sum(1 for f in active_in_latest if f.severity == "high"),
                    "latest_scan": _serialize_scan(latest, repo.name) if latest else None,
                }
            )
        return out

    @api.post("/api/repositories", status_code=201)
    def create_repository(payload: RepositoryCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
        target = Path(payload.path).expanduser().resolve()
        if not target.exists():
            raise HTTPException(status_code=400, detail=f"Path does not exist: {target}")
        if not target.is_dir():
            raise HTTPException(status_code=400, detail="Repository path must be a directory.")

        existing = db.scalar(select(RepositoryRow).where(RepositoryRow.path == str(target)))
        if existing is not None:
            raise HTTPException(status_code=409, detail="This repository path is already registered.")

        row = RepositoryRow(
            id=f"REP-{uuid.uuid4().hex[:10].upper()}",
            name=(payload.name or target.name).strip() or target.name,
            path=str(target),
            is_git_repo=is_git_repository(target),
            created_at=utc_now_iso(),
            last_scanned_at=None,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return {
            "id": row.id,
            "name": row.name,
            "path": row.path,
            "is_git_repo": row.is_git_repo,
            "created_at": row.created_at,
            "last_scanned_at": row.last_scanned_at,
            "scans_count": 0,
            "unresolved_findings": 0,
            "unresolved_critical": 0,
            "unresolved_high": 0,
            "latest_scan": None,
        }

    @api.delete("/api/repositories/{repo_id}")
    def delete_repository(repo_id: str, db: Session = Depends(get_db)) -> dict[str, str]:
        row = db.get(RepositoryRow, repo_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Repository not found.")
        db.delete(row)
        db.commit()
        return {"deleted": repo_id}

    @api.get("/api/scans")
    def list_scans(
        repository_id: Optional[str] = Query(default=None),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        stmt = select(ScanRow).order_by(desc(ScanRow.started_at))
        if repository_id:
            stmt = stmt.where(ScanRow.repository_id == repository_id)
        rows = list(db.scalars(stmt))
        repo_names = {r.id: r.name for r in db.scalars(select(RepositoryRow))}
        return [_serialize_scan(s, repo_names.get(s.repository_id, "")) for s in rows]

    @api.post("/api/scans", status_code=201)
    def run_scan(payload: ScanCreateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
        repo = db.get(RepositoryRow, payload.repository_id)
        if repo is None:
            raise HTTPException(status_code=404, detail="Repository not found.")
        target = Path(repo.path)
        if not target.exists():
            raise HTTPException(status_code=400, detail=f"Registered path no longer exists: {target}")

        try:
            scope = ScanScope(payload.scope.lower())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid scope: {payload.scope}") from exc

        settings = _load_effective_settings(db)
        key_mgr = FingerprintKeyManager.load_or_create(resolved_db.parent)
        scanner = SentinelScanner(
            registry=registry,
            key_manager=key_mgr,
            config=ScanConfig(
                max_file_bytes=int(settings.get("default_max_file_bytes", 2 * 1024 * 1024)),
                include_entropy_ast=payload.include_ast,
            ),
        )

        # Carry over human review status for matching HMAC fingerprints in this repo.
        prev_reviews: dict[str, FindingRow] = {}
        for prev in db.scalars(
            select(FindingRow)
            .where(FindingRow.repository_id == repo.id)
            .order_by(desc(FindingRow.created_at))
        ):
            if prev.fingerprint not in prev_reviews and prev.status != FindingStatus.NEEDS_INVESTIGATION.value:
                prev_reviews[prev.fingerprint] = prev

        exposures: tuple[GitExposure, ...] = ()
        try:
            if scope in (ScanScope.STAGED, ScanScope.UNSTAGED):
                diff_findings = scan_git_diff(scanner, target, staged=(scope == ScanScope.STAGED))
                now = utc_now_iso()
                by_sev = {sev.value: 0 for sev in Severity}
                for f in diff_findings:
                    by_sev[f.severity.value] += 1
                result = ScanResult(
                    scan_id=f"SCN-{uuid.uuid4().hex[:12].upper()}",
                    target_path=str(target),
                    scope=scope,
                    started_at=now,
                    completed_at=now,
                    findings=tuple(diff_findings),
                    errors=(),
                    summary=ScanSummary(
                        files_discovered=len({f.location.file_path for f in diff_findings}),
                        files_scanned=len({f.location.file_path for f in diff_findings}),
                        files_skipped_binary=0,
                        files_skipped_size=0,
                        files_skipped_excluded=0,
                        error_count=0,
                        findings_count=len(diff_findings),
                        findings_by_severity=by_sev,
                        elapsed_seconds=0.0,
                    ),
                )
            else:
                effective_scope = ScanScope.FULL if (payload.include_history or scope == ScanScope.FULL) else ScanScope.WORKING_TREE
                result = scanner.scan_path(target, scope=effective_scope)
                if effective_scope == ScanScope.FULL and repo.is_git_repo:
                    hist = analyze_git_history(
                        scanner,
                        target,
                        max_commits=payload.max_commits,
                        working_tree_fingerprints={f.fingerprint for f in result.findings},
                    )
                    exposures = hist.exposures
                    result = replace(
                        result,
                        findings=tuple(enrich_findings_with_history(result.findings, exposures)),
                    )
        except GitAnalysisError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        scan_row = ScanRow(
            id=result.scan_id,
            repository_id=repo.id,
            scope=result.scope.value,
            status="cancelled" if result.cancelled else "completed",
            started_at=result.started_at,
            completed_at=result.completed_at,
            files_discovered=result.summary.files_discovered,
            files_scanned=result.summary.files_scanned,
            files_skipped_binary=result.summary.files_skipped_binary,
            files_skipped_size=result.summary.files_skipped_size,
            files_skipped_excluded=result.summary.files_skipped_excluded,
            error_count=result.summary.error_count,
            findings_count=result.summary.findings_count,
            findings_by_severity_json=json.dumps(result.summary.findings_by_severity),
            errors_json=json.dumps([e.to_dict() for e in result.errors]),
            elapsed_seconds=result.summary.elapsed_seconds,
            cancelled=result.cancelled,
        )
        db.add(scan_row)
        db.flush()

        created_at = result.completed_at
        for finding in result.findings:
            prior = prev_reviews.get(finding.fingerprint)
            status_val = prior.status if prior else finding.status.value
            suppressed_val = bool(prior.suppressed) if prior else finding.suppressed
            reason_val = prior.suppression_reason if prior else finding.suppression_reason
            reviewer_val = prior.reviewed_by if prior else None

            db.add(
                FindingRow(
                    id=f"FND-{uuid.uuid4().hex[:12].upper()}",
                    scan_id=scan_row.id,
                    repository_id=repo.id,
                    finding_code=finding.finding_id,
                    fingerprint=finding.fingerprint,
                    rule_id=finding.rule_id,
                    title=finding.title,
                    provider=finding.provider,
                    category=finding.category,
                    severity=finding.severity.value,
                    confidence=finding.confidence.value,
                    confidence_score=finding.confidence_score,
                    redacted_value=finding.redacted_value,
                    file_path=finding.location.file_path,
                    line_number=finding.location.line_number,
                    column_start=finding.location.column_start,
                    column_end=finding.location.column_end,
                    variable_name=finding.location.variable_name,
                    context_snippet=finding.location.context_snippet,
                    signals_json=json.dumps([s.to_dict() for s in finding.signals]),
                    explanation=finding.explanation,
                    remediation=finding.remediation,
                    status=status_val,
                    verification_status=finding.verification_status.value,
                    first_seen_commit=finding.first_seen_commit,
                    latest_seen_commit=finding.latest_seen_commit,
                    in_working_tree=finding.in_working_tree,
                    suppressed=suppressed_val,
                    suppression_reason=reason_val,
                    reviewed_by=reviewer_val,
                    created_at=created_at,
                )
            )

        for exp in exposures:
            db.add(
                GitExposureRow(
                    id=f"EXP-{uuid.uuid4().hex[:12].upper()}",
                    scan_id=scan_row.id,
                    repository_id=repo.id,
                    fingerprint=exp.fingerprint,
                    rule_id=exp.rule_id,
                    first_seen_commit=exp.first_seen_commit,
                    first_seen_date=exp.first_seen_date,
                    first_seen_author=exp.first_seen_author,
                    latest_seen_commit=exp.latest_seen_commit,
                    latest_seen_date=exp.latest_seen_date,
                    affected_commits_json=json.dumps([c.to_dict() for c in exp.affected_commits]),
                    affected_branches_json=json.dumps(list(exp.affected_branches)),
                    file_paths_json=json.dumps(list(exp.file_paths)),
                    in_working_tree=exp.in_working_tree,
                    was_deleted=exp.was_deleted,
                    reappeared=exp.reappeared,
                    exposure_note=exp.exposure_note,
                )
            )

        repo.last_scanned_at = result.completed_at
        db.commit()
        db.refresh(scan_row)
        return _serialize_scan(scan_row, repo.name)

    @api.get("/api/findings")
    def list_findings(
        q: Optional[str] = Query(default=None),
        severity: Optional[str] = Query(default=None),
        status: Optional[str] = Query(default=None),
        repository_id: Optional[str] = Query(default=None),
        rule_id: Optional[str] = Query(default=None),
        scan_id: Optional[str] = Query(default=None),
        include_suppressed: bool = Query(default=True),
        sort: str = Query(default="severity"),
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=25, ge=1, le=200),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        stmt = select(FindingRow)
        if severity:
            stmt = stmt.where(FindingRow.severity == severity.lower())
        if status:
            stmt = stmt.where(FindingRow.status == status.lower())
        if repository_id:
            stmt = stmt.where(FindingRow.repository_id == repository_id)
        if rule_id:
            stmt = stmt.where(FindingRow.rule_id == rule_id)
        if scan_id:
            stmt = stmt.where(FindingRow.scan_id == scan_id)
        if not include_suppressed:
            stmt = stmt.where(FindingRow.suppressed.is_(False))

        rows = list(db.scalars(stmt))
        if q:
            needle = q.strip().lower()
            rows = [
                r for r in rows
                if needle in r.title.lower()
                or needle in r.file_path.lower()
                or needle in r.rule_id.lower()
                or needle in r.finding_code.lower()
                or needle in r.category.lower()
            ]

        if sort == "confidence":
            rows.sort(key=lambda r: (-r.confidence_score, r.file_path))
        elif sort == "file_path":
            rows.sort(key=lambda r: (r.file_path, r.line_number))
        elif sort == "newest":
            rows.sort(key=lambda r: r.created_at, reverse=True)
        else:
            rows.sort(key=lambda r: (-SEVERITY_ORDER[Severity(r.severity)], -r.confidence_score, r.file_path))

        total = len(rows)
        start = (page - 1) * page_size
        page_rows = rows[start : start + page_size]
        repo_names = {r.id: r.name for r in db.scalars(select(RepositoryRow))}

        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "items": [_serialize_finding(r, repo_names.get(r.repository_id, "")) for r in page_rows],
        }

    @api.get("/api/findings/{finding_id}")
    def get_finding(finding_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
        row = db.get(FindingRow, finding_id)
        if row is None:
            row = db.scalar(select(FindingRow).where(FindingRow.finding_code == finding_id).order_by(desc(FindingRow.created_at)))
        if row is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        repo = db.get(RepositoryRow, row.repository_id)
        payload = _serialize_finding(row, repo.name if repo else "")
        exp = db.scalar(
            select(GitExposureRow)
            .where(GitExposureRow.fingerprint == row.fingerprint, GitExposureRow.repository_id == row.repository_id)
            .order_by(desc(GitExposureRow.first_seen_date))
        )
        payload["git_exposure"] = _row_to_exposure(exp).to_dict() if exp else None
        return payload

    @api.patch("/api/findings/{finding_id}/status")
    def update_finding_status(
        finding_id: str,
        payload: FindingStatusUpdateRequest,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        row = db.get(FindingRow, finding_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        try:
            new_status = FindingStatus(payload.status.lower())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid status: {payload.status}") from exc

        cleaned_reason = payload.reason.strip()
        if new_status.value in _SUPPRESSING_STATUSES and not cleaned_reason:
            raise HTTPException(
                status_code=400,
                detail=f"Status '{new_status.value}' requires an explicit explanation reason.",
            )

        row.status = new_status.value
        row.suppressed = new_status.value in _SUPPRESSING_STATUSES
        row.suppression_reason = cleaned_reason if row.suppressed else None
        row.reviewed_by = payload.reviewed_by.strip() or None
        db.commit()
        db.refresh(row)
        repo = db.get(RepositoryRow, row.repository_id)
        return _serialize_finding(row, repo.name if repo else "")

    @api.get("/api/history")
    def list_history(
        repository_id: Optional[str] = Query(default=None),
        db: Session = Depends(get_db),
    ) -> list[dict[str, Any]]:
        stmt = select(GitExposureRow).order_by(desc(GitExposureRow.first_seen_date))
        if repository_id:
            stmt = stmt.where(GitExposureRow.repository_id == repository_id)
        rows = list(db.scalars(stmt))
        repo_names = {r.id: r.name for r in db.scalars(select(RepositoryRow))}
        return [
            {
                **_row_to_exposure(e).to_dict(),
                "id": e.id,
                "scan_id": e.scan_id,
                "repository_id": e.repository_id,
                "repository_name": repo_names.get(e.repository_id, ""),
            }
            for e in rows
        ]

    @api.get("/api/rules")
    def list_rules_api(provider: Optional[str] = Query(default=None)) -> list[dict[str, Any]]:
        return [r.to_metadata_dict() for r in registry.list_rules(provider=provider)]

    @api.get("/api/docs")
    def list_docs_api(q: Optional[str] = Query(default=None)) -> list[dict[str, Any]]:
        topics = search_docs(q) if q else list_docs()
        return [t.to_dict() for t in topics]

    @api.get("/api/docs/{topic_id}")
    def get_doc_api(topic_id: str) -> dict[str, Any]:
        topic = get_doc(topic_id)
        if topic is None:
            raise HTTPException(status_code=404, detail="Documentation topic not found.")
        return topic.to_dict()

    @api.get("/api/reports/{scan_id}")
    def download_report(
        scan_id: str,
        format: str = Query(default="html"),
        db: Session = Depends(get_db),
    ) -> Response:
        scan_row = db.get(ScanRow, scan_id)
        if scan_row is None:
            raise HTTPException(status_code=404, detail="Scan not found.")
        try:
            fmt = SupportedFormat(format.lower())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Format must be json, sarif, markdown, or html.") from exc

        repo = db.get(RepositoryRow, scan_row.repository_id)
        finding_rows = list(db.scalars(select(FindingRow).where(FindingRow.scan_id == scan_row.id)))
        exp_rows = list(db.scalars(select(GitExposureRow).where(GitExposureRow.scan_id == scan_row.id)))

        scan_result = ScanResult(
            scan_id=scan_row.id,
            target_path=repo.path if repo else "",
            scope=ScanScope(scan_row.scope),
            started_at=scan_row.started_at,
            completed_at=scan_row.completed_at or scan_row.started_at,
            findings=tuple(_row_to_finding(r) for r in finding_rows),
            errors=tuple(ScanError(**e) for e in json.loads(scan_row.errors_json or "[]")),
            summary=ScanSummary(
                files_discovered=scan_row.files_discovered,
                files_scanned=scan_row.files_scanned,
                files_skipped_binary=scan_row.files_skipped_binary,
                files_skipped_size=scan_row.files_skipped_size,
                files_skipped_excluded=scan_row.files_skipped_excluded,
                error_count=scan_row.error_count,
                findings_count=scan_row.findings_count,
                findings_by_severity=json.loads(scan_row.findings_by_severity_json or "{}"),
                elapsed_seconds=scan_row.elapsed_seconds,
            ),
            cancelled=scan_row.cancelled,
        )
        exposures = tuple(_row_to_exposure(e) for e in exp_rows)
        rendered = export_report(scan_result, fmt, exposures=exposures, rules=registry.rules)
        media_type, ext = _REPORT_MEDIA_TYPES[fmt]
        return PlainTextResponse(
            content=rendered,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="sentinel-{scan_row.id}.{ext}"'},
        )

    @api.get("/api/settings")
    def get_settings_api(db: Session = Depends(get_db)) -> dict[str, Any]:
        return _load_effective_settings(db)

    @api.put("/api/settings/{key}")
    def update_setting_api(
        key: str,
        payload: SettingUpdateRequest,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if key not in _DEFAULT_SETTINGS:
            raise HTTPException(status_code=400, detail=f"Unknown setting key: {key}")
        row = db.get(SettingRow, key)
        if row is None:
            row = SettingRow(
                key=key,
                value_json=json.dumps(payload.value),
                updated_at=utc_now_iso(),
            )
            db.add(row)
        else:
            row.value_json = json.dumps(payload.value)
            row.updated_at = utc_now_iso()
        db.commit()
        return _load_effective_settings(db)

    return api


app = create_app()
