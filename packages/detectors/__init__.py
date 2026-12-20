"""Independent detection strategies: signatures, entropy, context, and AST."""

from sentinel_detectors.context import ContextAnalysis, analyze_context, extract_variable_name
from sentinel_detectors.entropy import (
    CharsetType,
    EntropyAnalysis,
    EntropyConfig,
    analyze_entropy,
    char_frequencies,
    classify_charset,
    shannon_entropy,
)
from sentinel_detectors.python_ast import AstCandidate, PythonAstResult, analyze_python_source
from sentinel_detectors.rules import (
    ExclusionPolicy,
    RuleDefinition,
    RuleRegistry,
    SignatureDetector,
    SignatureMatch,
    default_rules_dir,
)

__all__ = [
    "AstCandidate",
    "CharsetType",
    "ContextAnalysis",
    "EntropyAnalysis",
    "EntropyConfig",
    "ExclusionPolicy",
    "PythonAstResult",
    "RuleDefinition",
    "RuleRegistry",
    "SignatureDetector",
    "SignatureMatch",
    "analyze_context",
    "analyze_entropy",
    "analyze_python_source",
    "char_frequencies",
    "classify_charset",
    "default_rules_dir",
    "extract_variable_name",
    "shannon_entropy",
]
