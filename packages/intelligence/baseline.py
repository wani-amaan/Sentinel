"""Baseline management and false-positive review tracking.

Stores only keyed HMAC fingerprints, rule identifiers, file paths, and human
review explanations — never raw credential values.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import json
from pathlib import Path
from typing import Iterable

from sentinel_shared.models import Finding, FindingStatus, utc_now_iso


_SUPPRESSING_STATUSES = frozenset(
    {
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.RESOLVED,
    }
)


@dataclass(slots=True, frozen=True)
class BaselineEntry:
    """Recorded human review decision for a keyed finding fingerprint."""

    fingerprint: str
    rule_id: str
    file_path: str
    status: FindingStatus
    reason: str
    reviewed_by: str
    recorded_at: str

    def to_dict(self) -> dict[str, str]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "file_path": self.file_path.replace("\\", "/"),
            "status": self.status.value,
            "reason": self.reason,
            "reviewed_by": self.reviewed_by,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> BaselineEntry:
        return cls(
            fingerprint=str(data["fingerprint"]),
            rule_id=str(data["rule_id"]),
            file_path=str(data["file_path"]),
            status=FindingStatus(str(data["status"])),
            reason=str(data["reason"]),
            reviewed_by=str(data.get("reviewed_by", "")),
            recorded_at=str(data.get("recorded_at", "")),
        )


class BaselineStore:
    """Loads, updates, applies, and persists reviewed finding baselines."""

    def __init__(self, entries: Iterable[BaselineEntry] = ()) -> None:
        self._entries: dict[str, BaselineEntry] = {
            e.fingerprint: e for e in entries
        }

    @property
    def entries(self) -> tuple[BaselineEntry, ...]:
        return tuple(sorted(self._entries.values(), key=lambda e: (e.rule_id, e.file_path)))

    def get(self, fingerprint: str) -> BaselineEntry | None:
        return self._entries.get(fingerprint)

    def record_decision(
        self,
        finding: Finding,
        status: FindingStatus,
        reason: str,
        *,
        reviewed_by: str = "",
    ) -> BaselineEntry:
        """Record a review status; suppressing statuses require an explicit reason."""
        cleaned_reason = reason.strip()
        if status in _SUPPRESSING_STATUSES and not cleaned_reason:
            raise ValueError(
                f"Status '{status.value}' requires an explicit explanation reason."
            )
        entry = BaselineEntry(
            fingerprint=finding.fingerprint,
            rule_id=finding.rule_id,
            file_path=finding.location.file_path,
            status=status,
            reason=cleaned_reason or "Status updated during review.",
            reviewed_by=reviewed_by.strip(),
            recorded_at=utc_now_iso(),
        )
        self._entries[entry.fingerprint] = entry
        return entry

    @classmethod
    def from_findings(
        cls,
        findings: Iterable[Finding],
        *,
        reason: str = "Acknowledged in repository baseline snapshot.",
        reviewed_by: str = "",
    ) -> BaselineStore:
        store = cls()
        for item in findings:
            store.record_decision(
                item,
                FindingStatus.ACCEPTED_RISK,
                reason,
                reviewed_by=reviewed_by,
            )
        return store

    def apply_to_findings(
        self,
        findings: Iterable[Finding],
    ) -> tuple[list[Finding], dict[str, int]]:
        """Attach baseline status without deleting suppressed findings."""
        updated: list[Finding] = []
        counts = {"total": 0, "suppressed": 0, "active": 0}
        for item in findings:
            counts["total"] += 1
            entry = self._entries.get(item.fingerprint)
            if entry is None:
                counts["active"] += 1
                updated.append(item)
                continue
            is_suppressed = entry.status in _SUPPRESSING_STATUSES
            if is_suppressed:
                counts["suppressed"] += 1
            else:
                counts["active"] += 1
            updated.append(
                replace(
                    item,
                    status=entry.status,
                    suppressed=is_suppressed,
                    suppression_reason=entry.reason if is_suppressed else None,
                )
            )
        return updated, counts

    def filter_new_findings(self, findings: Iterable[Finding]) -> list[Finding]:
        """Return only findings not suppressed in this baseline (for CI gates)."""
        applied, _ = self.apply_to_findings(findings)
        return [f for f in applied if not f.suppressed]

    def save(self, path: str | Path) -> Path:
        dest = Path(path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 1,
            "note": (
                "SENTINEL baseline stores keyed HMAC fingerprints only, "
                "never raw credential values."
            ),
            "generated_at": utc_now_iso(),
            "entries": [e.to_dict() for e in self.entries],
        }
        dest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return dest

    @classmethod
    def load(cls, path: str | Path) -> BaselineStore:
        src = Path(path)
        if not src.exists():
            return cls()
        data = json.loads(src.read_text(encoding="utf-8"))
        raw_entries = data.get("entries", [])
        return cls(BaselineEntry.from_dict(item) for item in raw_entries)
