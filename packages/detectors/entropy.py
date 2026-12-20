"""Mathematically accurate Shannon entropy and character-set analysis.

Formula: H(X) = -sum(P(x) * log2(P(x)))

Important: High entropy is a supporting signal, never standalone proof that a
string is a genuine credential. UUIDs, SHA digests, and encoded assets can
also exhibit high entropy.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import Enum
import math
import string


_HEX_CHARS = frozenset(string.hexdigits)
_NUMERIC_CHARS = frozenset(string.digits)
_ALNUM_CHARS = frozenset(string.ascii_letters + string.digits)
_BASE64_CHARS = frozenset(string.ascii_letters + string.digits + "+/=")
_BASE64URL_CHARS = frozenset(string.ascii_letters + string.digits + "-_=")


class CharsetType(str, Enum):
    """Character-set classification used to select appropriate thresholds."""

    EMPTY = "empty"
    NUMERIC = "numeric"
    HEX = "hex"
    ALPHANUMERIC = "alphanumeric"
    BASE64 = "base64"
    BASE64URL = "base64url"
    PRINTABLE_SYMBOL = "printable_symbol"
    LOW_DIVERSITY = "low_diversity"


_ALPHABET_SIZES: dict[CharsetType, int] = {
    CharsetType.EMPTY: 1,
    CharsetType.NUMERIC: 10,
    CharsetType.HEX: 16,
    CharsetType.ALPHANUMERIC: 62,
    CharsetType.BASE64: 64,
    CharsetType.BASE64URL: 64,
    CharsetType.PRINTABLE_SYMBOL: 95,
    CharsetType.LOW_DIVERSITY: 1,
}


@dataclass(slots=True, frozen=True)
class EntropyConfig:
    """Configurable thresholds and length safeguards for entropy analysis."""

    min_length: int = 16
    short_sample_length: int = 20
    hex_threshold: float = 3.0
    base64_threshold: float = 4.3
    base64url_threshold: float = 4.3
    alphanumeric_threshold: float = 3.8
    printable_symbol_threshold: float = 4.2
    numeric_threshold: float = 2.8

    def threshold_for(self, charset: CharsetType) -> float:
        mapping = {
            CharsetType.HEX: self.hex_threshold,
            CharsetType.BASE64: self.base64_threshold,
            CharsetType.BASE64URL: self.base64url_threshold,
            CharsetType.ALPHANUMERIC: self.alphanumeric_threshold,
            CharsetType.PRINTABLE_SYMBOL: self.printable_symbol_threshold,
            CharsetType.NUMERIC: self.numeric_threshold,
        }
        return mapping.get(charset, self.alphanumeric_threshold)


@dataclass(slots=True, frozen=True)
class EntropyAnalysis:
    """Detailed statistical result for a candidate string."""

    length: int
    unique_chars: int
    shannon_entropy: float
    max_possible_entropy: float
    normalized_entropy: float
    charset: CharsetType
    threshold_used: float
    exceeds_threshold: bool
    is_short_sample: bool
    explanation: str

    def to_dict(self) -> dict[str, object]:
        return {
            "length": self.length,
            "unique_chars": self.unique_chars,
            "shannon_entropy": round(self.shannon_entropy, 4),
            "max_possible_entropy": round(self.max_possible_entropy, 4),
            "normalized_entropy": round(self.normalized_entropy, 4),
            "charset": self.charset.value,
            "threshold_used": round(self.threshold_used, 3),
            "exceeds_threshold": self.exceeds_threshold,
            "is_short_sample": self.is_short_sample,
            "explanation": self.explanation,
        }


def char_frequencies(text: str) -> dict[str, int]:
    """Return raw character counts for a candidate string."""
    return dict(Counter(text))


def shannon_entropy(text: str) -> float:
    """Calculate exact Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return 0.0 if entropy == 0.0 else entropy


def classify_charset(text: str) -> CharsetType:
    """Classify the dominant alphabet of a string for threshold selection."""
    if not text:
        return CharsetType.EMPTY

    chars = set(text)
    if len(chars) <= 2:
        return CharsetType.LOW_DIVERSITY
    if chars <= _NUMERIC_CHARS:
        return CharsetType.NUMERIC
    if chars <= _HEX_CHARS:
        return CharsetType.HEX
    if chars <= _ALNUM_CHARS:
        return CharsetType.ALPHANUMERIC
    if chars <= _BASE64_CHARS:
        return CharsetType.BASE64
    if chars <= _BASE64URL_CHARS:
        return CharsetType.BASE64URL
    return CharsetType.PRINTABLE_SYMBOL


def analyze_entropy(
    candidate: str,
    config: EntropyConfig | None = None,
) -> EntropyAnalysis:
    """Compute Shannon entropy, charset class, and statistical caveats."""
    cfg = config or EntropyConfig()
    length = len(candidate)
    if length == 0:
        return EntropyAnalysis(
            length=0,
            unique_chars=0,
            shannon_entropy=0.0,
            max_possible_entropy=0.0,
            normalized_entropy=0.0,
            charset=CharsetType.EMPTY,
            threshold_used=0.0,
            exceeds_threshold=False,
            is_short_sample=True,
            explanation="Empty string has zero entropy.",
        )

    charset = classify_charset(candidate)
    unique_chars = len(set(candidate))
    entropy = shannon_entropy(candidate)
    alphabet_size = _ALPHABET_SIZES.get(charset, 62)
    max_possible = math.log2(max(1, min(length, alphabet_size)))
    normalized = (entropy / max_possible) if max_possible > 0 else 0.0
    threshold = cfg.threshold_for(charset)
    is_short_sample = length < cfg.short_sample_length
    meets_min_length = length >= cfg.min_length
    exceeds = (
        meets_min_length
        and charset != CharsetType.LOW_DIVERSITY
        and entropy >= threshold
    )

    explanation = _build_explanation(
        length=length,
        unique_chars=unique_chars,
        entropy=entropy,
        charset=charset,
        threshold=threshold,
        meets_min_length=meets_min_length,
        is_short_sample=is_short_sample,
        exceeds=exceeds,
    )

    return EntropyAnalysis(
        length=length,
        unique_chars=unique_chars,
        shannon_entropy=entropy,
        max_possible_entropy=max_possible,
        normalized_entropy=min(1.0, normalized),
        charset=charset,
        threshold_used=threshold,
        exceeds_threshold=exceeds,
        is_short_sample=is_short_sample,
        explanation=explanation,
    )


def _build_explanation(
    *,
    length: int,
    unique_chars: int,
    entropy: float,
    charset: CharsetType,
    threshold: float,
    meets_min_length: bool,
    is_short_sample: bool,
    exceeds: bool,
) -> str:
    base = (
        f"Shannon entropy is {entropy:.2f} bits/char across {length} chars "
        f"({unique_chars} unique, charset={charset.value}, threshold={threshold:.2f})."
    )
    if charset == CharsetType.LOW_DIVERSITY:
        return f"{base} Character diversity is too low to treat as random credential material."
    if not meets_min_length:
        return f"{base} Candidate is shorter than the minimum length so entropy is not flagged."
    caveat = (
        " Short sample warning: entropy fluctuates more on strings under 20 characters."
        if is_short_sample
        else ""
    )
    verdict = (
        " Exceeds randomness threshold as a supporting signal (not standalone proof of a secret)."
        if exceeds
        else " Below the configured threshold for this character set."
    )
    return f"{base}{verdict}{caveat}"
