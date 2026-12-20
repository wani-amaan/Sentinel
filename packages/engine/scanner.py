"""Core local filesystem scanner and multi-signal candidate correlator.

Combines independent signature, Shannon entropy, context, and Python AST
signals into explainable, redacted Finding objects.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import threading
import time
from typing import Callable
import uuid

from sentinel_detectors.context import ContextAnalysis, analyze_context
from sentinel_detectors.entropy import EntropyConfig, analyze_entropy
from sentinel_detectors.python_ast import PythonAstResult, analyze_python_source
from sentinel_detectors.rules import (
    ExclusionPolicy,
    RuleRegistry,
    SignatureDetector,
    SignatureMatch,
)
from sentinel_shared.models import (
    ConfidenceLevel,
    DetectionMethod,
    DetectionSignal,
    Finding,
    Location,
    SEVERITY_ORDER,
    ScanError,
    ScanResult,
    ScanScope,
    ScanSummary,
    Severity,
    stable_finding_id,
    utc_now_iso,
)
from sentinel_shared.security import FingerprintKeyManager, redact_line, redact_secret


ProgressCallback = Callable[[int, int, str], None]

_BASE_CONFIDENCE_SCORE: dict[ConfidenceLevel, float] = {
    ConfidenceLevel.HIGH: 0.72,
    ConfidenceLevel.MEDIUM: 0.52,
    ConfidenceLevel.LOW: 0.34,
}


@dataclass(slots=True, frozen=True)
class ScanConfig:
    """Runtime configuration for local repository scanning."""

    max_file_bytes: int = 2 * 1024 * 1024
    include_entropy_ast: bool = True
    follow_symlinks: bool = False
    entropy_config: EntropyConfig = field(default_factory=EntropyConfig)
    extra_excluded_dirs: frozenset[str] = frozenset()
    extra_excluded_extensions: frozenset[str] = frozenset()


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _score_to_confidence(score: float) -> ConfidenceLevel:
    if score >= 0.70:
        return ConfidenceLevel.HIGH
    if score >= 0.45:
        return ConfidenceLevel.MEDIUM
    return ConfidenceLevel.LOW


def _adjust_severity(
    base: Severity,
    ctx: ContextAnalysis,
    confidence: ConfidenceLevel,
) -> Severity:
    if ctx.is_production_path and not ctx.is_test_or_doc_path and confidence == ConfidenceLevel.HIGH:
        if base == Severity.MEDIUM:
            return Severity.HIGH
        if base == Severity.HIGH:
            return Severity.CRITICAL
    return base


def _build_explanation(
    title: str,
    signals: tuple[DetectionSignal, ...],
    severity: Severity,
    confidence: ConfidenceLevel,
    ctx: ContextAnalysis,
) -> str:
    signal_names = ", ".join(s.label for s in signals)
    parts = [
        f"Detected as {title} (severity={severity.value}, confidence={confidence.value}).",
        f"Contributing signals: {signal_names}.",
    ]
    if ctx.is_placeholder_value or ctx.has_benign_qualifier:
        parts.append(
            "Placeholder or example indicators lowered confidence, "
            "but the finding is kept visible so you can confirm it is not a real credential."
        )
    if ctx.is_test_or_doc_path:
        parts.append(
            "Appears inside a test, example, or documentation path; confirm no production value was reused."
        )
    return " ".join(parts)


class SentinelScanner:
    """Orchestrates safe file traversal, multi-method detection, and correlation."""

    def __init__(
        self,
        registry: RuleRegistry | None = None,
        key_manager: FingerprintKeyManager | None = None,
        config: ScanConfig | None = None,
    ) -> None:
        self._registry = registry or RuleRegistry.load_from_directory()
        self._signature_detector = SignatureDetector(self._registry)
        self._key_manager = key_manager or FingerprintKeyManager.ephemeral()
        self._config = config or ScanConfig()

    @property
    def registry(self) -> RuleRegistry:
        return self._registry

    def scan_path(
        self,
        target: str | Path,
        *,
        scope: ScanScope = ScanScope.WORKING_TREE,
        cancel_event: threading.Event | None = None,
        progress_callback: ProgressCallback | None = None,
    ) -> ScanResult:
        """Scan a local file or directory safely without modifying it."""
        start_perf = time.perf_counter()
        started_at = utc_now_iso()
        target_path = Path(target).resolve()

        if not target_path.exists():
            raise FileNotFoundError(f"Scan target does not exist: {target_path}")

        excluded_dirs = self._registry.exclusions.excluded_dirs | self._config.extra_excluded_dirs
        excluded_exts = self._registry.exclusions.excluded_extensions | self._config.extra_excluded_extensions

        files_to_scan: list[Path] = []
        skipped_excluded = 0
        errors: list[ScanError] = []
        cancelled = False

        if target_path.is_file():
            files_to_scan.append(target_path)
            root_dir = target_path.parent
        else:
            root_dir = target_path
            for dirpath, dirnames, filenames in os.walk(
                root_dir,
                followlinks=self._config.follow_symlinks,
            ):
                if cancel_event and cancel_event.is_set():
                    cancelled = True
                    break
                # Prune excluded directories in-place so os.walk never descends into them.
                kept_dirs: list[str] = []
                for dname in dirnames:
                    if dname in excluded_dirs:
                        skipped_excluded += 1
                    else:
                        kept_dirs.append(dname)
                dirnames[:] = sorted(kept_dirs)

                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if fpath.suffix.lower() in excluded_exts:
                        skipped_excluded += 1
                        continue
                    files_to_scan.append(fpath)

        discovered = len(files_to_scan)
        scanned = 0
        skipped_binary = 0
        skipped_size = 0
        findings: list[Finding] = []

        for idx, file_path in enumerate(files_to_scan, start=1):
            if cancel_event and cancel_event.is_set():
                cancelled = True
                break

            try:
                resolved = file_path.resolve()
                resolved.relative_to(root_dir)
            except ValueError:
                errors.append(
                    ScanError(
                        path=str(file_path),
                        error_type="PathTraversalBlocked",
                        message="Skipped path resolving outside the scan root directory.",
                        recoverable=True,
                    )
                )
                continue

            rel_path = (
                resolved.name
                if target_path.is_file()
                else str(resolved.relative_to(root_dir)).replace("\\", "/")
            )

            if progress_callback:
                progress_callback(idx, discovered, rel_path)

            try:
                stat = resolved.stat()
                if stat.st_size > self._config.max_file_bytes:
                    skipped_size += 1
                    continue

                with resolved.open("rb") as fh:
                    head = fh.read(4096)
                    if _is_binary_bytes(head):
                        skipped_binary += 1
                        continue
                    rest = fh.read()
                text = (head + rest).decode("utf-8", errors="replace")
            except OSError as exc:
                errors.append(
                    ScanError(
                        path=rel_path,
                        error_type=type(exc).__name__,
                        message=f"Could not read file: {exc.strerror or str(exc)}",
                        recoverable=True,
                    )
                )
                continue

            scanned += 1
            file_findings, ast_error = self.scan_text(text, rel_path)
            findings.extend(file_findings)
            if ast_error:
                errors.append(
                    ScanError(
                        path=rel_path,
                        error_type="PythonParseWarning",
                        message=ast_error,
                        recoverable=True,
                    )
                )

        findings.sort(
            key=lambda f: (
                -SEVERITY_ORDER[f.severity],
                -f.confidence_score,
                f.location.file_path,
                f.location.line_number,
            )
        )

        by_sev = {sev.value: 0 for sev in Severity}
        for finding in findings:
            by_sev[finding.severity.value] += 1

        summary = ScanSummary(
            files_discovered=discovered,
            files_scanned=scanned,
            files_skipped_binary=skipped_binary,
            files_skipped_size=skipped_size,
            files_skipped_excluded=skipped_excluded,
            error_count=len(errors),
            findings_count=len(findings),
            findings_by_severity=by_sev,
            elapsed_seconds=time.perf_counter() - start_perf,
        )

        return ScanResult(
            scan_id=f"SCN-{uuid.uuid4().hex[:12].upper()}",
            target_path=str(target_path),
            scope=scope,
            started_at=started_at,
            completed_at=utc_now_iso(),
            findings=tuple(findings),
            errors=tuple(errors),
            summary=summary,
            cancelled=cancelled,
        )

    def scan_text(self, text: str, rel_path: str) -> tuple[list[Finding], str | None]:
        """Run signatures, entropy, context, and Python AST on a single file body."""
        if not text:
            return [], None

        exclusions = self._registry.exclusions
        is_python = rel_path.lower().endswith(".py")
        ast_result: PythonAstResult | None = None
        if is_python and self._config.include_entropy_ast:
            ast_result = analyze_python_source(text)

        sig_matches = self._signature_detector.detect_in_text(text)

        # Deduplicate overlapping signature rules on identical (line, raw_value),
        # preferring the highest-specificity (non-generic) rule.
        deduped_sigs: dict[tuple[int, str], SignatureMatch] = {}
        for match in sig_matches:
            key = (match.line_number, match.raw_value)
            existing = deduped_sigs.get(key)
            if existing is None or _is_more_specific(match, existing):
                deduped_sigs[key] = match

        findings: list[Finding] = []
        covered_keys: set[tuple[int, str]] = set()

        for (line_no, raw_val), match in deduped_sigs.items():
            covered_keys.add((line_no, raw_val))
            finding = self._correlate_signature_match(
                match=match,
                rel_path=rel_path,
                exclusions=exclusions,
                ast_result=ast_result,
            )
            findings.append(finding)

        if ast_result is not None and self._config.include_entropy_ast:
            for cand in ast_result.candidates:
                key = (cand.line_number, cand.raw_value)
                if key in covered_keys:
                    continue
                if cand.line_number in ast_result.env_lookup_lines:
                    continue
                finding = self._correlate_ast_candidate(
                    cand_name=cand.variable_name,
                    raw_val=cand.raw_value,
                    line_no=cand.line_number,
                    col_start=cand.column_start,
                    col_end=cand.column_end,
                    line_text=cand.line_text,
                    construct_type=cand.construct_type,
                    is_concatenated=cand.is_concatenated,
                    rel_path=rel_path,
                    exclusions=exclusions,
                )
                findings.append(finding)

        parse_error = ast_result.parse_error if ast_result else None
        return findings, parse_error

    def _correlate_signature_match(
        self,
        *,
        match: SignatureMatch,
        rel_path: str,
        exclusions: ExclusionPolicy,
        ast_result: PythonAstResult | None,
    ) -> Finding:
        rule = match.rule
        ast_var = ast_result.assignment_names_by_line.get(match.line_number) if ast_result else None
        ctx = analyze_context(
            rel_path=rel_path,
            line_text=match.line_text,
            raw_value=match.raw_value,
            exclusions=exclusions,
            variable_name_override=ast_var,
        )
        ent = analyze_entropy(match.raw_value, config=self._config.entropy_config)

        signals: list[DetectionSignal] = [
            DetectionSignal(
                method=DetectionMethod.SIGNATURE,
                signal_id=f"sig.{rule.rule_id}",
                label=f"Signature match ({rule.provider})",
                detail=f"Matched rule '{rule.rule_id}' ({rule.title}).",
                weight=_BASE_CONFIDENCE_SCORE[rule.base_confidence],
                metadata={"rule_id": rule.rule_id, "provider": rule.provider},
            )
        ]

        score = _BASE_CONFIDENCE_SCORE[rule.base_confidence]

        if ent.exceeds_threshold:
            signals.append(
                DetectionSignal(
                    method=DetectionMethod.ENTROPY,
                    signal_id="ent.above_threshold",
                    label="High character diversity",
                    detail=ent.explanation,
                    weight=0.14,
                    metadata=ent.to_dict(),
                )
            )
            score += 0.14
        elif match.below_min_entropy:
            signals.append(
                DetectionSignal(
                    method=DetectionMethod.ENTROPY,
                    signal_id="ent.below_rule_minimum",
                    label="Low character diversity",
                    detail=ent.explanation,
                    weight=-0.22,
                    metadata=ent.to_dict(),
                )
            )
            score -= 0.22

        signals.extend(ctx.signals)
        score += ctx.confidence_delta

        if ast_result and match.line_number in ast_result.assignment_names_by_line:
            signals.append(
                DetectionSignal(
                    method=DetectionMethod.AST,
                    signal_id="ast.python_assignment",
                    label="Python AST literal context",
                    detail=(
                        f"Resolved inside Python expression assigned to "
                        f"'{ast_result.assignment_names_by_line[match.line_number]}'."
                    ),
                    weight=0.06,
                )
            )
            score += 0.06

        score = max(0.05, min(0.99, score))
        confidence = _score_to_confidence(score)
        severity = _adjust_severity(rule.default_severity, ctx, confidence)

        fingerprint = self._key_manager.fingerprint(match.raw_value, context=rule.rule_id)
        finding_id = stable_finding_id(fingerprint, rule.rule_id, rel_path, match.line_number)
        signal_tuple = tuple(signals)

        return Finding(
            finding_id=finding_id,
            fingerprint=fingerprint,
            rule_id=rule.rule_id,
            title=rule.title,
            provider=rule.provider,
            category=rule.category,
            severity=severity,
            confidence=confidence,
            confidence_score=score,
            redacted_value=redact_secret(match.raw_value),
            location=Location(
                file_path=rel_path,
                line_number=match.line_number,
                column_start=match.column_start,
                column_end=match.column_end,
                variable_name=ctx.variable_name,
                context_snippet=redact_line(match.line_text, match.raw_value),
            ),
            signals=signal_tuple,
            explanation=_build_explanation(rule.title, signal_tuple, severity, confidence, ctx),
            remediation=rule.remediation.strip() or "Rotate the credential if genuine and move it to environment configuration.",
        )

    def _correlate_ast_candidate(
        self,
        *,
        cand_name: str,
        raw_val: str,
        line_no: int,
        col_start: int,
        col_end: int,
        line_text: str,
        construct_type: str,
        is_concatenated: bool,
        rel_path: str,
        exclusions: ExclusionPolicy,
    ) -> Finding:
        ctx = analyze_context(
            rel_path=rel_path,
            line_text=line_text,
            raw_value=raw_val,
            exclusions=exclusions,
            variable_name_override=cand_name,
        )
        ent = analyze_entropy(raw_val, config=self._config.entropy_config)

        ast_detail = (
            f"Resolved via Python AST ({construct_type}) for sensitive name '{cand_name}'."
        )
        if is_concatenated:
            ast_detail += " Literal was reconstructed from string concatenation."

        signals: list[DetectionSignal] = [
            DetectionSignal(
                method=DetectionMethod.AST,
                signal_id=f"ast.{construct_type}",
                label="Python AST sensitive literal",
                detail=ast_detail,
                weight=0.38 if is_concatenated else 0.30,
                metadata={"construct_type": construct_type, "concatenated": is_concatenated},
            )
        ]
        score = 0.38 if is_concatenated else 0.30

        if ent.exceeds_threshold:
            signals.append(
                DetectionSignal(
                    method=DetectionMethod.ENTROPY,
                    signal_id="ent.above_threshold",
                    label="High character diversity",
                    detail=ent.explanation,
                    weight=0.18,
                    metadata=ent.to_dict(),
                )
            )
            score += 0.18

        signals.extend(ctx.signals)
        score += ctx.confidence_delta
        score = max(0.05, min(0.95, score))
        confidence = _score_to_confidence(score)
        severity = _adjust_severity(Severity.MEDIUM, ctx, confidence)

        rule_id = "ast.python.sensitive_literal"
        fingerprint = self._key_manager.fingerprint(raw_val, context=rule_id)
        finding_id = stable_finding_id(fingerprint, rule_id, rel_path, line_no)
        signal_tuple = tuple(signals)
        title = "Suspicious Hardcoded Credential Literal (AST)"

        return Finding(
            finding_id=finding_id,
            fingerprint=fingerprint,
            rule_id=rule_id,
            title=title,
            provider="generic",
            category="generic_secret",
            severity=severity,
            confidence=confidence,
            confidence_score=score,
            redacted_value=redact_secret(raw_val),
            location=Location(
                file_path=rel_path,
                line_number=line_no,
                column_start=col_start,
                column_end=col_end,
                variable_name=cand_name,
                context_snippet=redact_line(line_text, raw_val),
            ),
            signals=signal_tuple,
            explanation=_build_explanation(title, signal_tuple, severity, confidence, ctx),
            remediation=(
                "Verify whether this hardcoded value is a genuine credential. "
                "If so, rotate it and load it from an environment variable or secret store."
            ),
        )


def _is_more_specific(candidate: SignatureMatch, existing: SignatureMatch) -> bool:
    cand_generic = candidate.rule.provider == "generic"
    exist_generic = existing.rule.provider == "generic"
    if cand_generic != exist_generic:
        return not cand_generic
    return SEVERITY_ORDER[candidate.rule.default_severity] > SEVERITY_ORDER[existing.rule.default_severity]
