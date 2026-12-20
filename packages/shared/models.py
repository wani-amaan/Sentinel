"""Core data models and enums shared across all SENTINEL layers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
from typing import Any


class Severity(str, Enum):
    """Potential security impact if an exposed credential is genuine."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class ConfidenceLevel(str, Enum):
    """How strongly available evidence suggests a genuine credential."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(str, Enum):
    """Human review lifecycle state, separate from raw detection evidence."""

    NEEDS_INVESTIGATION = "needs_investigation"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    RESOLVED = "resolved"


class VerificationStatus(str, Enum):
    """Optional provider-verification state; offline scans remain UNVERIFIED."""

    UNVERIFIED = "unverified"
    VALID = "valid"
    INVALID = "invalid"
    UNAVAILABLE = "unavailable"


class DetectionMethod(str, Enum):
    """Independent detection strategy that emitted a signal."""

    SIGNATURE = "signature"
    ENTROPY = "entropy"
    CONTEXT = "context"
    AST = "ast"


class ScanScope(str, Enum):
    """Repository target scope requested for a scan."""

    WORKING_TREE = "working_tree"
    STAGED = "staged"
    UNSTAGED = "unstaged"
    HISTORY = "history"
    FULL = "full"


class ExposureStatus(str, Enum):
    """Lifecycle classification distinguishing active exposure from Git history."""

    CURRENT_ONLY = "current_only"
    CURRENT_AND_HISTORICAL = "current_and_historical"
    HISTORICAL_DELETED = "historical_deleted"
    REAPPEARED = "reappeared"
    STAGED_INDEX = "staged_index"
    UNSTAGED_DIFF = "unstaged_diff"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFORMATIONAL: 0,
}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def stable_finding_id(
    fingerprint: str,
    rule_id: str,
    file_path: str,
    line_number: int,
) -> str:
    """Build a deterministic finding ID without ever accepting raw secret values."""
    normalized_path = file_path.replace("\\", "/")
    payload = f"{fingerprint}|{rule_id}|{normalized_path}|{line_number}".encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:16]
    return f"SNT-{digest.upper()}"


@dataclass(slots=True, frozen=True)
class DetectionSignal:
    """Single explainable piece of evidence contributing to a finding."""

    method: DetectionMethod
    signal_id: str
    label: str
    detail: str
    weight: float
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method.value,
            "signal_id": self.signal_id,
            "label": self.label,
            "detail": self.detail,
            "weight": round(self.weight, 3),
            "metadata": dict(self.metadata),
        }


@dataclass(slots=True, frozen=True)
class Location:
    """Source location and redacted surrounding snippet for a finding."""

    file_path: str
    line_number: int
    column_start: int
    column_end: int
    variable_name: str | None = None
    context_snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path.replace("\\", "/"),
            "line_number": self.line_number,
            "column_start": self.column_start,
            "column_end": self.column_end,
            "variable_name": self.variable_name,
            "context_snippet": self.context_snippet,
        }


@dataclass(slots=True, frozen=True)
class Finding:
    """Explainable, redacted credential finding with no raw secret field."""

    finding_id: str
    fingerprint: str
    rule_id: str
    title: str
    provider: str
    category: str
    severity: Severity
    confidence: ConfidenceLevel
    confidence_score: float
    redacted_value: str
    location: Location
    signals: tuple[DetectionSignal, ...]
    explanation: str
    remediation: str
    status: FindingStatus = FindingStatus.NEEDS_INVESTIGATION
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    first_seen_commit: str | None = None
    latest_seen_commit: str | None = None
    in_working_tree: bool = True
    suppressed: bool = False
    suppression_reason: str | None = None
    exposure_status: ExposureStatus | None = None

    def effective_exposure_status(self) -> ExposureStatus:
        """Return explicit exposure classification or infer honestly from metadata."""
        if self.exposure_status is not None:
            return self.exposure_status
        if self.first_seen_commit or self.latest_seen_commit:
            return (
                ExposureStatus.CURRENT_AND_HISTORICAL
                if self.in_working_tree
                else ExposureStatus.HISTORICAL_DELETED
            )
        return ExposureStatus.CURRENT_ONLY

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "title": self.title,
            "provider": self.provider,
            "category": self.category,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "confidence_score": round(max(0.0, min(1.0, self.confidence_score)), 3),
            "confidence_note": "Heuristic evidence score (not a calibrated probability).",
            "redacted_value": self.redacted_value,
            "location": self.location.to_dict(),
            "signals": [s.to_dict() for s in self.signals],
            "explanation": self.explanation,
            "remediation": self.remediation,
            "status": self.status.value,
            "verification_status": self.verification_status.value,
            "first_seen_commit": self.first_seen_commit,
            "latest_seen_commit": self.latest_seen_commit,
            "in_working_tree": self.in_working_tree,
            "exposure_status": self.effective_exposure_status().value,
            "suppressed": self.suppressed,
            "suppression_reason": self.suppression_reason,
        }


@dataclass(slots=True, frozen=True)
class ScanError:
    """Recoverable or fatal issue encountered while scanning."""

    path: str
    error_type: str
    message: str
    recoverable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path.replace("\\", "/"),
            "error_type": self.error_type,
            "message": self.message,
            "recoverable": self.recoverable,
        }


@dataclass(slots=True, frozen=True)
class ScanSummary:
    """Measured counts from a completed or cancelled scan."""

    files_discovered: int
    files_scanned: int
    files_skipped_binary: int
    files_skipped_size: int
    files_skipped_excluded: int
    error_count: int
    findings_count: int
    findings_by_severity: dict[str, int]
    elapsed_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_discovered": self.files_discovered,
            "files_scanned": self.files_scanned,
            "files_skipped_binary": self.files_skipped_binary,
            "files_skipped_size": self.files_skipped_size,
            "files_skipped_excluded": self.files_skipped_excluded,
            "error_count": self.error_count,
            "findings_count": self.findings_count,
            "findings_by_severity": dict(self.findings_by_severity),
            "elapsed_seconds": round(self.elapsed_seconds, 4),
        }


@dataclass(slots=True, frozen=True)
class ScanResult:
    """Top-level result returned by the core scanning engine."""

    scan_id: str
    target_path: str
    scope: ScanScope
    started_at: str
    completed_at: str
    findings: tuple[Finding, ...]
    errors: tuple[ScanError, ...]
    summary: ScanSummary
    cancelled: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target_path": self.target_path,
            "scope": self.scope.value,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "cancelled": self.cancelled,
            "summary": self.summary.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": [e.to_dict() for e in self.errors],
        }


def count_findings_by_severity(
    findings: tuple[Finding, ...] | list[Finding],
) -> dict[str, int]:
    """Compute severity counts exclusively from the provided findings collection."""
    counts: dict[str, int] = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
    }
    for item in findings:
        key = item.severity.value
        counts[key] = counts.get(key, 0) + 1
    return counts


def recompute_scan_summary(
    base: ScanSummary,
    findings: tuple[Finding, ...] | list[Finding],
    *,
    files_discovered: int | None = None,
    files_scanned: int | None = None,
    files_skipped_binary: int | None = None,
    files_skipped_size: int | None = None,
    files_skipped_excluded: int | None = None,
    error_count: int | None = None,
    elapsed_seconds: float | None = None,
) -> ScanSummary:
    """Rebuild a ScanSummary so findings_count and findings_by_severity never diverge."""
    finding_tuple = tuple(findings)
    return ScanSummary(
        files_discovered=base.files_discovered if files_discovered is None else files_discovered,
        files_scanned=base.files_scanned if files_scanned is None else files_scanned,
        files_skipped_binary=(
            base.files_skipped_binary if files_skipped_binary is None else files_skipped_binary
        ),
        files_skipped_size=(
            base.files_skipped_size if files_skipped_size is None else files_skipped_size
        ),
        files_skipped_excluded=(
            base.files_skipped_excluded
            if files_skipped_excluded is None
            else files_skipped_excluded
        ),
        error_count=base.error_count if error_count is None else error_count,
        findings_count=len(finding_tuple),
        findings_by_severity=count_findings_by_severity(finding_tuple),
        elapsed_seconds=base.elapsed_seconds if elapsed_seconds is None else elapsed_seconds,
    )


def rebuild_scan_result(
    base: ScanResult,
    *,
    findings: tuple[Finding, ...] | list[Finding] | None = None,
    errors: tuple[ScanError, ...] | list[ScanError] | None = None,
    scope: ScanScope | None = None,
    completed_at: str | None = None,
    cancelled: bool | None = None,
    files_discovered: int | None = None,
    files_scanned: int | None = None,
    files_skipped_binary: int | None = None,
    files_skipped_size: int | None = None,
    files_skipped_excluded: int | None = None,
    elapsed_seconds: float | None = None,
) -> ScanResult:
    """Return a consistent ScanResult whose summary is derived from findings and errors."""
    new_findings = base.findings if findings is None else tuple(findings)
    new_errors = base.errors if errors is None else tuple(errors)
    new_summary = recompute_scan_summary(
        base.summary,
        new_findings,
        files_discovered=files_discovered,
        files_scanned=files_scanned,
        files_skipped_binary=files_skipped_binary,
        files_skipped_size=files_skipped_size,
        files_skipped_excluded=files_skipped_excluded,
        error_count=len(new_errors),
        elapsed_seconds=elapsed_seconds,
    )
    return ScanResult(
        scan_id=base.scan_id,
        target_path=base.target_path,
        scope=base.scope if scope is None else scope,
        started_at=base.started_at,
        completed_at=base.completed_at if completed_at is None else completed_at,
        findings=new_findings,
        errors=new_errors,
        summary=new_summary,
        cancelled=base.cancelled if cancelled is None else cancelled,
    )
