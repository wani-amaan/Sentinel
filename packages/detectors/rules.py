"""Modular YAML rule loader and signature-based credential detector."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any

import yaml

from sentinel_detectors.entropy import analyze_entropy
from sentinel_shared.models import ConfidenceLevel, Severity


def default_rules_dir() -> Path:
    """Resolve the repository rules directory relative to this module."""
    return Path(__file__).resolve().parents[2] / "rules"


@dataclass(slots=True, frozen=True)
class RuleDefinition:
    """Validated, independently testable credential signature rule."""

    rule_id: str
    title: str
    provider: str
    category: str
    pattern: str
    compiled: re.Pattern[str]
    secret_group: int
    default_severity: Severity
    base_confidence: ConfidenceLevel
    multiline: bool = False
    min_entropy: float | None = None
    keywords: tuple[str, ...] = ()
    expected_context: tuple[str, ...] = ()
    false_positive_guidance: str = ""
    remediation: str = ""
    doc_reference: str = ""
    tags: tuple[str, ...] = ()

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "provider": self.provider,
            "category": self.category,
            "default_severity": self.default_severity.value,
            "base_confidence": self.base_confidence.value,
            "multiline": self.multiline,
            "min_entropy": self.min_entropy,
            "keywords": list(self.keywords),
            "expected_context": list(self.expected_context),
            "false_positive_guidance": self.false_positive_guidance.strip(),
            "remediation": self.remediation.strip(),
            "doc_reference": self.doc_reference,
            "tags": list(self.tags),
        }


@dataclass(slots=True, frozen=True)
class ExclusionPolicy:
    """Default directory, extension, and placeholder exclusion guidance."""

    excluded_dirs: frozenset[str] = frozenset()
    excluded_extensions: frozenset[str] = frozenset()
    placeholder_regexes: tuple[re.Pattern[str], ...] = ()
    test_path_indicators: tuple[str, ...] = ()

    def is_placeholder(self, value: str) -> bool:
        return any(rx.search(value) for rx in self.placeholder_regexes)

    def is_test_or_doc_path(self, rel_path: str) -> bool:
        normalized = f"/{rel_path.replace(chr(92), '/').lower()}"
        return any(indicator in normalized for indicator in self.test_path_indicators)


@dataclass(slots=True, frozen=True)
class SignatureMatch:
    """Raw in-memory match emitted by the signature detector.

    Never serialize raw_value directly to logs, reports, or API responses.
    """

    rule: RuleDefinition
    raw_value: str
    line_number: int
    column_start: int
    column_end: int
    line_text: str
    entropy_bits: float
    below_min_entropy: bool = False
    is_placeholder_like: bool = False
    extra_metadata: dict[str, Any] = field(default_factory=dict)


class RuleRegistry:
    """Loads, validates, and queries modular YAML rule definitions."""

    def __init__(
        self,
        rules: list[RuleDefinition],
        exclusions: ExclusionPolicy | None = None,
    ) -> None:
        self._rules = tuple(rules)
        self._by_id = {rule.rule_id: rule for rule in rules}
        self._exclusions = exclusions or ExclusionPolicy()

    @property
    def rules(self) -> tuple[RuleDefinition, ...]:
        return self._rules

    @property
    def exclusions(self) -> ExclusionPolicy:
        return self._exclusions

    def get(self, rule_id: str) -> RuleDefinition | None:
        return self._by_id.get(rule_id)

    def list_rules(
        self,
        *,
        provider: str | None = None,
        category: str | None = None,
        severity: Severity | None = None,
    ) -> list[RuleDefinition]:
        results: list[RuleDefinition] = []
        for rule in self._rules:
            if provider and rule.provider.lower() != provider.lower():
                continue
            if category and rule.category.lower() != category.lower():
                continue
            if severity and rule.default_severity != severity:
                continue
            results.append(rule)
        return results

    @classmethod
    def load_from_directory(cls, rules_dir: Path | None = None) -> RuleRegistry:
        base_dir = rules_dir or default_rules_dir()
        if not base_dir.exists():
            raise FileNotFoundError(f"Rules directory not found: {base_dir}")

        loaded: list[RuleDefinition] = []
        seen_ids: set[str] = set()

        for subdir in ("providers", "generic"):
            folder = base_dir / subdir
            if not folder.exists():
                continue
            for path in sorted(folder.glob("*.y*ml")):
                for rule in _load_rule_file(path):
                    if rule.rule_id in seen_ids:
                        raise ValueError(f"Duplicate rule id '{rule.rule_id}' in {path}")
                    seen_ids.add(rule.rule_id)
                    loaded.append(rule)

        exclusions_file = base_dir / "exclusions" / "defaults.yaml"
        exclusions = _load_exclusions(exclusions_file) if exclusions_file.exists() else ExclusionPolicy()
        return cls(loaded, exclusions=exclusions)


def _load_rule_file(path: Path) -> list[RuleDefinition]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Rule file {path} must define a YAML mapping.")

    default_provider = str(data.get("provider", path.stem)).strip()
    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ValueError(f"'rules' in {path} must be a list.")

    parsed: list[RuleDefinition] = []
    for entry in raw_rules:
        if not isinstance(entry, dict):
            raise ValueError(f"Each rule entry in {path} must be a mapping.")
        rule_id = str(entry["id"]).strip()
        title = str(entry["title"]).strip()
        provider = str(entry.get("provider", default_provider)).strip()
        category = str(entry["category"]).strip()
        pattern = str(entry["pattern"])
        multiline = bool(entry.get("multiline", False))
        flags = re.MULTILINE | re.DOTALL if multiline else 0
        try:
            compiled = re.compile(pattern, flags)
        except re.error as exc:
            raise ValueError(f"Invalid regex in rule '{rule_id}' ({path}): {exc}") from exc

        secret_group = int(entry.get("secret_group", 0))
        if secret_group < 0 or secret_group > compiled.groups:
            raise ValueError(
                f"Invalid secret_group={secret_group} for rule '{rule_id}' (regex has {compiled.groups} groups)."
            )

        min_entropy_raw = entry.get("min_entropy")
        min_entropy = float(min_entropy_raw) if min_entropy_raw is not None else None

        parsed.append(
            RuleDefinition(
                rule_id=rule_id,
                title=title,
                provider=provider,
                category=category,
                pattern=pattern,
                compiled=compiled,
                secret_group=secret_group,
                default_severity=Severity(str(entry["default_severity"]).lower()),
                base_confidence=ConfidenceLevel(str(entry["base_confidence"]).lower()),
                multiline=multiline,
                min_entropy=min_entropy,
                keywords=tuple(str(k) for k in entry.get("keywords", ())),
                expected_context=tuple(str(c) for c in entry.get("expected_context", ())),
                false_positive_guidance=str(entry.get("false_positive_guidance", "")),
                remediation=str(entry.get("remediation", "")),
                doc_reference=str(entry.get("doc_reference", "")),
                tags=tuple(str(t) for t in entry.get("tags", ())),
            )
        )
    return parsed


def _load_exclusions(path: Path) -> ExclusionPolicy:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Exclusions file {path} must define a YAML mapping.")
    patterns = tuple(re.compile(str(p)) for p in data.get("placeholder_patterns", ()))
    return ExclusionPolicy(
        excluded_dirs=frozenset(str(d) for d in data.get("excluded_dirs", ())),
        excluded_extensions=frozenset(str(e).lower() for e in data.get("excluded_extensions", ())),
        placeholder_regexes=patterns,
        test_path_indicators=tuple(str(t).lower() for t in data.get("test_path_indicators", ())),
    )


class SignatureDetector:
    """Applies single-line and multiline credential signature rules."""

    def __init__(self, registry: RuleRegistry) -> None:
        self._registry = registry
        self._single_line_rules = tuple(r for r in registry.rules if not r.multiline)
        self._multiline_rules = tuple(r for r in registry.rules if r.multiline)

    def detect_in_text(self, text: str) -> list[SignatureMatch]:
        """Run all loaded signature rules against text content."""
        if not text:
            return []

        matches: list[SignatureMatch] = []
        exclusions = self._registry.exclusions

        for line_number, line in enumerate(text.splitlines(), start=1):
            if len(line) > 20_000:
                # Avoid catastrophic scanning on gigantic minified lines.
                continue
            for rule in self._single_line_rules:
                for match in rule.compiled.finditer(line):
                    raw_val = match.group(rule.secret_group)
                    if not raw_val:
                        continue
                    ent = analyze_entropy(raw_val)
                    below_min = (
                        rule.min_entropy is not None
                        and ent.shannon_entropy < rule.min_entropy
                    )
                    matches.append(
                        SignatureMatch(
                            rule=rule,
                            raw_value=raw_val,
                            line_number=line_number,
                            column_start=match.start(rule.secret_group) + 1,
                            column_end=match.end(rule.secret_group) + 1,
                            line_text=line,
                            entropy_bits=ent.shannon_entropy,
                            below_min_entropy=below_min,
                            is_placeholder_like=exclusions.is_placeholder(raw_val),
                        )
                    )

        for rule in self._multiline_rules:
            for match in rule.compiled.finditer(text):
                raw_val = match.group(rule.secret_group)
                if not raw_val:
                    continue
                start_offset = match.start(rule.secret_group)
                line_number = text.count("\n", 0, start_offset) + 1
                line_start = text.rfind("\n", 0, start_offset) + 1
                line_end = text.find("\n", start_offset)
                first_line = text[line_start:] if line_end == -1 else text[line_start:line_end]
                ent = analyze_entropy(raw_val)
                matches.append(
                    SignatureMatch(
                        rule=rule,
                        raw_value=raw_val,
                        line_number=line_number,
                        column_start=(start_offset - line_start) + 1,
                        column_end=(start_offset - line_start) + len(first_line) + 1,
                        line_text=first_line,
                        entropy_bits=ent.shannon_entropy,
                        below_min_entropy=False,
                        is_placeholder_like=False,
                        extra_metadata={"multiline_length": len(raw_val)},
                    )
                )

        return matches
