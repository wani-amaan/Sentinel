"""Context-aware signal analysis for candidate credential matches.

Context adjusts detection confidence and provides explainable evidence. It
never automatically discards a suspicious credential simply because a path or
variable name contains words like 'test' or 'example'.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
import re

from sentinel_detectors.rules import ExclusionPolicy
from sentinel_shared.models import DetectionMethod, DetectionSignal


_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    (?:^|[\s,{])
    (?:export\s+)?
    ["']?([A-Za-z_][A-Za-z0-9_.\-]{1,64})["']?
    \s*[:=]\s*
    """
)

_ENV_REF_RE = re.compile(
    r"""(?i)(?:
        os\.getenv\s*\(
        | os\.environ(?:\.get\s*\(|\s*\[)
        | process\.env\.
        | ENV\s*\[
        | System\.getenv\s*\(
        | \$\{[A-Z0-9_]+\}
    )""",
    re.VERBOSE,
)

_SUSPICIOUS_NAME_TERMS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "secret_key",
    "secretkey",
    "access_token",
    "accesstoken",
    "auth_token",
    "authtoken",
    "client_secret",
    "private_key",
    "signing_key",
    "encryption_key",
    "db_password",
    "database_password",
    "password",
    "passwd",
    "webhook",
    "credential",
    "bearer",
    "secret",
    "token",
)

_BENIGN_NAME_QUALIFIERS: tuple[str, ...] = (
    "example",
    "demo",
    "placeholder",
    "sample",
    "dummy",
    "fake",
    "mock",
    "fixture",
    "template",
    "test",
)

_PROD_PATH_TERMS: tuple[str, ...] = (
    "prod",
    "production",
    "deploy",
    "deployment",
    "k8s",
    "kubernetes",
    "helm",
    "terraform",
    "secrets",
    "credentials",
)

_DOC_EXTENSIONS = frozenset({".md", ".rst", ".txt", ".adoc"})


@dataclass(slots=True, frozen=True)
class ContextAnalysis:
    """Explainable context signals derived from line text, path, and naming."""

    variable_name: str | None
    has_suspicious_name: bool
    has_benign_qualifier: bool
    is_test_or_doc_path: bool
    is_production_path: bool
    is_doc_file: bool
    is_comment: bool
    is_env_reference: bool
    is_placeholder_value: bool
    confidence_delta: float
    signals: tuple[DetectionSignal, ...]


def extract_variable_name(line: str) -> str | None:
    """Extract the most likely variable or config key assigned on a line."""
    match = _ASSIGNMENT_RE.search(line)
    if not match:
        return None
    return match.group(1)


def is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("#", "//", "/*", "*", "<!--", ";", "-- "))


def is_env_reference_line(line: str) -> bool:
    return bool(_ENV_REF_RE.search(line))


def analyze_context(
    rel_path: str,
    line_text: str,
    raw_value: str,
    exclusions: ExclusionPolicy,
    variable_name_override: str | None = None,
) -> ContextAnalysis:
    """Evaluate surrounding context without blindly suppressing findings."""
    normalized_path = rel_path.replace("\\", "/")
    lower_path = f"/{normalized_path.lower()}"
    suffix = PurePosixPath(normalized_path).suffix.lower()

    var_name = variable_name_override or extract_variable_name(line_text)
    lower_var = (var_name or "").lower().replace("-", "_")

    has_suspicious = any(term in lower_var for term in _SUSPICIOUS_NAME_TERMS)
    has_benign = any(term in lower_var for term in _BENIGN_NAME_QUALIFIERS)
    is_test_or_doc = exclusions.is_test_or_doc_path(normalized_path)
    is_doc = suffix in _DOC_EXTENSIONS
    path_parts = [p for p in lower_path.split("/") if p]
    filename = path_parts[-1] if path_parts else ""
    is_prod = (
        any(term in lower_path for term in _PROD_PATH_TERMS)
        or filename == ".env"
        or filename.startswith(".env.prod")
        or filename.startswith(".env.live")
    )
    comment = is_comment_line(line_text)
    env_ref = is_env_reference_line(line_text)
    placeholder_val = exclusions.is_placeholder(raw_value)

    signals: list[DetectionSignal] = []
    delta = 0.0

    if has_suspicious and var_name:
        signals.append(
            DetectionSignal(
                method=DetectionMethod.CONTEXT,
                signal_id="ctx.sensitive_variable_name",
                label="Sensitive identifier name",
                detail=f"Assigned to '{var_name}', a name commonly used for credentials.",
                weight=0.16,
                metadata={"variable_name": var_name},
            )
        )
        delta += 0.16

    if is_prod and not is_test_or_doc:
        signals.append(
            DetectionSignal(
                method=DetectionMethod.CONTEXT,
                signal_id="ctx.production_path",
                label="Sensitive file path",
                detail=f"Located in '{normalized_path}', which resembles runtime or deployment config.",
                weight=0.12,
                metadata={"file_path": normalized_path},
            )
        )
        delta += 0.12

    if has_benign and var_name:
        signals.append(
            DetectionSignal(
                method=DetectionMethod.CONTEXT,
                signal_id="ctx.benign_name_qualifier",
                label="Example/test identifier qualifier",
                detail=(
                    f"Identifier '{var_name}' includes a test/example qualifier. "
                    "Confidence is lowered, but the finding is retained for review."
                ),
                weight=-0.20,
                metadata={"variable_name": var_name},
            )
        )
        delta -= 0.20

    if placeholder_val:
        signals.append(
            DetectionSignal(
                method=DetectionMethod.CONTEXT,
                signal_id="ctx.placeholder_value",
                label="Placeholder-like value",
                detail="Value matches a common placeholder or synthetic pattern.",
                weight=-0.28,
            )
        )
        delta -= 0.28

    if is_test_or_doc:
        signals.append(
            DetectionSignal(
                method=DetectionMethod.CONTEXT,
                signal_id="ctx.test_or_doc_path",
                label="Test, fixture, or documentation path",
                detail=(
                    f"File '{normalized_path}' appears to be a test, example, or documentation file. "
                    "Verify no live credential was accidentally reused."
                ),
                weight=-0.16,
                metadata={"file_path": normalized_path},
            )
        )
        delta -= 0.16

    if comment:
        signals.append(
            DetectionSignal(
                method=DetectionMethod.CONTEXT,
                signal_id="ctx.comment_line",
                label="Commented line",
                detail="Match appears inside a comment; old credentials left in comments may still be valid.",
                weight=-0.06,
            )
        )
        delta -= 0.06

    if env_ref:
        signals.append(
            DetectionSignal(
                method=DetectionMethod.CONTEXT,
                signal_id="ctx.env_reference",
                label="Environment variable reference",
                detail="Line references an environment variable lookup rather than a bare literal.",
                weight=-0.22,
            )
        )
        delta -= 0.22

    return ContextAnalysis(
        variable_name=var_name,
        has_suspicious_name=has_suspicious,
        has_benign_qualifier=has_benign,
        is_test_or_doc_path=is_test_or_doc,
        is_production_path=is_prod,
        is_doc_file=is_doc,
        is_comment=comment,
        is_env_reference=env_ref,
        is_placeholder_value=placeholder_val,
        confidence_delta=delta,
        signals=tuple(signals),
    )
